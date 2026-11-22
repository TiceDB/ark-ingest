#!/usr/bin/env python3
"""Hostile-Elasticsearch ingest test for upstream Arkime capture and ark-ingest (see bench/ES-STRESS.md).

One `scenario` call: start a temporary ES 8.15 container (never the user's :9200), `db.pl init` one prefix per
tool x workload, then for each run: write the config, start the tool, apply the scenario's fault on a timeline
while it runs, wait for it to exit, heal ES and count the docs exactly (refresh + scroll every `_id`).
Results are appended as JSON lines to --out; `table` renders them as markdown.

Scenarios (fault applied while each tool runs):
  baseline   healthy ES (2 GB heap): control run
  starved    512 MB heap, --cpus 0.5, thread_pool.write.size=1 queue_size=10 -> 429s / slow bulks
  starved16  the same ES, ark-ingest with esMaxInflightBulks=16 (default 4 never overflows the queue of 10)
  restart    `docker restart` of ES N s into the run (connection refused for ~20-40 s)
  toxi       toxiproxy in front of ES: 2 s (+-1 s) latency all run, connection resets 30% for 10 s, 20 s blackhole
  watermark  disk flood-stage watermark forced -> index.blocks.read_only_allow_delete on every index for 30 s
  writeblock index.blocks.write on the sessions indices for 30 s (item 403 FORBIDDEN, as ES 7 / OpenSearch flood stage)
  mapping    an extra template maps one field so that a known subset of docs is rejected (400 mapper_parsing)

  es_stress.py scenario NAME [--tools arkime,ours] [--workloads scan,mixed] [--out F]
  es_stress.py table F
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ARKIME = os.environ.get('ARKIME', '/home/ubuntu/arkime')
DATA = os.environ.get('DATA', '/home/ubuntu/bench-data')
BIN = {'arkime': f'{ARKIME}/capture/capture', 'ours': os.environ.get('OURS', f'{ROOT}/target/release/ark-ingest')}
EXPECTED = {'scan': 500000, 'mixed': 280000}
IMAGE = 'docker.elastic.co/elasticsearch/elasticsearch:8.15.0'
TOXI_IMAGE = 'ghcr.io/shopify/toxiproxy:2.9.0'
ES_NAME, ES_PORT = 'ark-stress-es', 9311
TOXI_NAME, TOXI_API, TOXI_PORT = 'ark-stress-toxi', 18474, 9312
LOGDIR = os.environ.get('STRESS_LOGDIR', '/home/ubuntu/bench-logs/es-stress')
# The mapping scenario: an ingest pipeline (index.default_pipeline via an extra template) turns source.port into a
# string for every doc with source.port % 500 == 0, so exactly those docs fail with a 400 document_parsing_exception
# (a real mapping conflict: text into a long field) and everything else must land.
CONFLICT_PIPELINE = {'processors': [{'script': {
    'if': 'ctx.source?.port != null && ctx.source.port % 500 == 0',
    'source': "ctx.source.port = 'conflict-' + ctx.source.port"}}]}
CONFLICT_QUERY = {'terms': {'source.port': list(range(0, 65536, 500))}}


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, file=sys.stderr, flush=True)


def http(method, url, body=None, timeout=60):
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    req = urllib.request.Request(url, data=data, method=method, headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors='replace')


def sh(*cmd, check=True, **kw):
    return subprocess.run(list(cmd), check=check, text=True, capture_output=True, **kw)


def docker(*a, check=True):
    return sh('sudo', 'docker', *a, check=check)


# ------------------------------------------------------------------------------------------------ ES lifecycle

def es_url():
    return f'http://127.0.0.1:{ES_PORT}'


def wait_es(timeout=300):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s, b = http('GET', es_url() + '/_cluster/health?wait_for_status=yellow&timeout=5s', timeout=10)
            if s == 200 and b.get('status') in ('yellow', 'green'):
                return time.time() - t0
        except Exception:  # noqa: BLE001
            pass
        st = docker('inspect', '-f', '{{.State.Status}}', ES_NAME, check=False).stdout.strip()
        if st == 'exited':
            raise SystemExit('ES container exited: ' + docker('logs', '--tail', '5', ES_NAME, check=False).stdout[-1500:])
        time.sleep(1)
    raise SystemExit('ES did not come up')


def es_up(starved):
    es_down()
    heap, mem = ('512m', '1g') if starved else ('1536m', '2560m')
    args = ['run', '-d', '--name', ES_NAME, '-p', f'127.0.0.1:{ES_PORT}:9200', '-m', mem,
            '-e', 'discovery.type=single-node', '-e', 'xpack.security.enabled=false',
            '-e', f'ES_JAVA_OPTS=-Xms{heap} -Xmx{heap}', '-e', 'action.destructive_requires_name=false',
            '-e', 'cluster.info.update.interval=10s']
    if starved:
        args += ['--cpus', '0.5', '-e', 'thread_pool.write.size=1', '-e', 'thread_pool.write.queue_size=10']
    docker(*args, IMAGE)
    log(f'ES {ES_NAME} up in {wait_es():.0f}s (heap {heap}, starved={starved})')


def es_down():
    docker('rm', '-f', ES_NAME, check=False)


def toxi_up():
    toxi_down()
    docker('run', '-d', '--name', TOXI_NAME, '--network', 'host', TOXI_IMAGE, '-host', '127.0.0.1', '-port', str(TOXI_API))
    for _ in range(30):
        try:
            if http('GET', f'http://127.0.0.1:{TOXI_API}/version')[0] == 200:
                break
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    s, b = http('POST', f'http://127.0.0.1:{TOXI_API}/proxies',
                {'name': 'es', 'listen': f'127.0.0.1:{TOXI_PORT}', 'upstream': f'127.0.0.1:{ES_PORT}', 'enabled': True})
    assert s in (200, 201), b


def toxi_down():
    docker('rm', '-f', TOXI_NAME, check=False)


def toxic(name, typ, attrs, stream='downstream', toxicity=1.0):
    s, b = http('POST', f'http://127.0.0.1:{TOXI_API}/proxies/es/toxics',
                {'name': name, 'type': typ, 'stream': stream, 'toxicity': toxicity, 'attributes': attrs})
    assert s in (200, 201), b


def untoxic(name):
    http('DELETE', f'http://127.0.0.1:{TOXI_API}/proxies/es/toxics/{name}')


def db_init(prefix):
    t0 = time.time()
    r = subprocess.run(['perl', 'db.pl', '--prefix', prefix, es_url(), 'init'], cwd=f'{ARKIME}/db', input='INIT\n',
                       text=True, capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f'db.pl init {prefix} failed: {r.stdout[-2000:]} {r.stderr[-2000:]}')
    log(f'db.pl init {prefix} {time.time() - t0:.0f}s')


# ------------------------------------------------------------------------------------------------ faults

class Fault(threading.Thread):
    """Runs the scenario's fault timeline while the tool runs. `events` records what happened when."""

    def __init__(self, scenario, proc, t0, prefix):
        super().__init__(daemon=True)
        self.scenario, self.proc, self.t0, self.prefix = scenario, proc, t0, prefix
        self.events = []
        self.stop = threading.Event()

    def ev(self, what):
        self.events.append(f'{time.time() - self.t0:.1f}s {what}')
        log('fault:', what)

    def sleep(self, until):
        """Sleep until t0+until; False if the tool exited first."""
        while time.time() - self.t0 < until:
            if self.proc.poll() is not None or self.stop.is_set():
                return False
            time.sleep(0.2)
        return True

    def run(self):
        getattr(self, 'f_' + self.scenario, lambda: None)()

    def f_restart(self):
        if not self.sleep(12):
            return self.ev('tool finished before the restart')
        self.ev('docker restart')
        docker('restart', '-t', '5', ES_NAME)
        self.ev('container restarted')
        self.ev(f'ES healthy again after {wait_es():.0f}s more')

    def f_toxi(self):
        toxic('lat', 'latency', {'latency': 2000, 'jitter': 1000})
        self.ev('latency 2000+-1000 ms (downstream) on')
        if not self.sleep(10):
            return
        toxic('reset', 'reset_peer', {'timeout': 500}, toxicity=0.3)
        toxic('reset_up', 'reset_peer', {'timeout': 500}, stream='upstream', toxicity=0.3)
        self.ev('reset_peer toxicity 0.3 on')
        if not self.sleep(20):
            return
        untoxic('reset')
        untoxic('reset_up')
        self.ev('reset_peer off')
        if not self.sleep(25):
            return
        toxic('hole', 'timeout', {'timeout': 0})
        toxic('hole_up', 'timeout', {'timeout': 0}, stream='upstream')
        self.ev('blackhole on')
        time.sleep(20)
        untoxic('hole')
        untoxic('hole_up')
        self.ev('blackhole off')

    def f_watermark(self):
        if not self.sleep(8):
            return self.ev('tool finished before the watermark')
        wm = {f'cluster.routing.allocation.disk.watermark.{k}': '1000tb' for k in ('low', 'high', 'flood_stage')}
        s, b = http('PUT', es_url() + '/_cluster/settings', {'persistent': wm})
        self.ev(f'flood_stage watermark forced (HTTP {s})')
        t_block = None
        while t_block is None and time.time() - self.t0 < 120:
            s, b = http('GET', es_url() + '/_all/_settings/index.blocks.read_only_allow_delete?expand_wildcards=all')
            if s == 200 and any(v.get('settings') for v in b.values()):
                t_block = time.time()
                self.ev(f'read_only_allow_delete block on {sum(1 for v in b.values() if v.get("settings"))} indices')
            else:
                time.sleep(0.5)
        if t_block:
            while time.time() - t_block < 30:
                time.sleep(0.5)
        self.heal()
        self.ev('watermark released, block removed')

    def f_writeblock(self):
        """index.blocks.write on the sessions indices: item 403 FORBIDDEN/8 cluster_block_exception, the status
        ES 7 and OpenSearch also use for the flood-stage block."""
        if not self.sleep(8):
            return self.ev('tool finished before the block')
        s, b = http('PUT', f'{es_url()}/{self.prefix}_sessions3-*/_settings', {'index.blocks.write': True})
        self.ev(f'index.blocks.write=true on {self.prefix}_sessions3-* (HTTP {s})')
        time.sleep(30)
        s, b = http('PUT', f'{es_url()}/{self.prefix}_sessions3-*/_settings', {'index.blocks.write': None})
        self.ev(f'write block removed (HTTP {s})')

    @staticmethod
    def heal():
        wm = {f'cluster.routing.allocation.disk.watermark.{k}': None for k in ('low', 'high', 'flood_stage')}
        http('PUT', es_url() + '/_cluster/settings', {'persistent': wm})
        http('PUT', es_url() + '/_all/_settings?expand_wildcards=all', {'index.blocks.read_only_allow_delete': None})


# ------------------------------------------------------------------------------------------------ counting

def count_ids(prefix):
    """(docs, unique ids, sha256 of the sorted ids) over <prefix>_sessions3-*."""
    pat = f'{prefix}_sessions3-*'
    http('POST', f'{es_url()}/{pat}/_refresh', timeout=300)
    s, b = http('GET', f'{es_url()}/{pat}/_count', timeout=300)
    docs = b.get('count', 0) if s == 200 else 0
    ids = []
    s, b = http('POST', f'{es_url()}/{pat}/_search?scroll=2m&size=10000',
                {'_source': False, 'sort': ['_doc'], 'query': {'match_all': {}}}, timeout=300)
    while s == 200 and b['hits']['hits']:
        ids.extend(h['_id'] for h in b['hits']['hits'])
        sid = b['_scroll_id']
        s, b = http('POST', f'{es_url()}/_search/scroll', {'scroll': '2m', 'scroll_id': sid}, timeout=300)
    uniq = sorted(set(ids))
    return docs, len(ids), uniq, hashlib.sha256('\n'.join(uniq).encode()).hexdigest()[:16]


def count_query(prefix, q):
    s, b = http('POST', f'{es_url()}/{prefix}_sessions3-*/_count', {'query': q}, timeout=300)
    return b.get('count', 0) if s == 200 else None


# ------------------------------------------------------------------------------------------------ one run

def write_conf(tool, url, prefix, rundir):
    src = open(f'{HERE}/conf/{tool}-es.ini').read()
    src = re.sub(r'(?m)^elasticsearch=.*$', f'elasticsearch={url}', src)
    src = re.sub(r'(?m)^prefix=.*$', f'prefix={prefix}', src)
    if tool == 'ours':
        src += f'deadLetterDir={rundir}/deadletter\n'
    path = f'{rundir}/{tool}.ini'
    with open(path, 'w') as f:
        f.write(src)
    return path


def run_one(scenario, tool, workload, prefix, ingest_url, out):
    rundir = f'{LOGDIR}/{scenario}-{tool}-{workload}-{int(time.time())}'
    os.makedirs(rundir, exist_ok=True)
    conf = write_conf(tool, ingest_url, prefix, rundir)
    pcap = f'{DATA}/{workload}.pcap'
    cmd = [BIN[tool], '-c', conf, '-n', 'stress', '-r', pcap]
    sj = f'{rundir}/stats.json'
    if tool == 'ours':
        cmd += ['--stats-json', sj]
        if scenario == 'starved16':  # more concurrent bulks than the write queue holds -> 429s
            cmd += ['-o', 'esMaxInflightBulks=16']
    if scenario == 'mapping':
        s, b = http('PUT', f'{es_url()}/_ingest/pipeline/stress_conflict', CONFLICT_PIPELINE)
        assert s == 200, b
        tmpl = {'index_patterns': [f'{prefix}_sessions3-*'], 'order': 1000,
                'settings': {'index.default_pipeline': 'stress_conflict'}}
        s, b = http('PUT', f'{es_url()}/_template/{prefix}_stress_conflict', tmpl)
        assert s == 200, b
    log(f'run {scenario} {tool} {workload} -> {rundir}')
    logf = open(f'{rundir}/stderr.log', 'w')
    t0 = time.time()
    p = subprocess.Popen(cmd, cwd=f'{ARKIME}/tests', stdout=logf, stderr=subprocess.STDOUT)
    f = Fault(scenario, p, t0, prefix)
    f.start()
    rc = p.wait()
    wall = time.time() - t0
    f.stop.set()
    f.join()
    logf.close()
    if scenario == 'watermark':
        Fault.heal()
    if scenario == 'writeblock':
        http('PUT', f'{es_url()}/{prefix}_sessions3-*/_settings', {'index.blocks.write': None})
    if scenario == 'toxi':
        for n in ('lat', 'reset', 'reset_up', 'hole', 'hole_up'):
            untoxic(n)
    wait_es()
    docs, ids_seen, uniq_ids, idsha = count_ids(prefix)
    uniq = len(uniq_ids)
    landed = set(uniq_ids) if scenario == 'mapping' else None
    expected = EXPECTED[workload]
    res = {'scenario': scenario, 'tool': tool, 'workload': workload, 'prefix': prefix, 'expected': expected,
           'indexed': docs, 'unique_ids': uniq, 'lost': expected - uniq, 'duplicates': ids_seen - uniq,
           'rc': rc, 'wall_s': round(wall, 1), 'events': f.events, 'ids_sha': idsha, 'rundir': rundir, 'ts': int(t0)}
    text = open(f'{rundir}/stderr.log', errors='replace').read()
    if tool == 'ours' and os.path.exists(sj):
        st = json.load(open(sj))
        for k in ('docs_built', 'docs_ok', 'docs_dup', 'docs_dead_lettered', 'bulks', 'retries', 'exit_code'):
            res['ours_' + k] = st.get(k)
    dl_lines, dl_ids, dl_types = 0, set(), {}
    if os.path.isdir(f'{rundir}/deadletter'):
        for fn in os.listdir(f'{rundir}/deadletter'):
            with open(f'{rundir}/deadletter/{fn}') as fh:
                for ln in fh:
                    if ln.strip():
                        d = json.loads(ln)
                        dl_lines += 1
                        dl_ids.add(d['id'])
                        k = f"{d['status']} {(d.get('error') or {}).get('type')}"
                        dl_types[k] = dl_types.get(k, 0) + 1
        res['deadletter_types'] = dl_types
        res['ids_plus_deadletter_sha'] = hashlib.sha256('\n'.join(sorted(set(uniq_ids) | dl_ids)).encode()).hexdigest()[:16]
        res['deadletter_unique_ids'] = len(dl_ids)
    res['deadletter_docs'] = dl_lines
    res['log_retry_lines'] = len(re.findall(r'(?m)^.*(retrying|retry in|Retry|Bulk issue|FORBIDDEN|dead-lettered).*$', text))
    res['log_bulk_issue'] = text.count('Bulk issue')
    res['log_forbidden'] = text.count('FORBIDDEN')
    if scenario == 'mapping':
        # landed docs are exactly the ones the pipeline leaves alone; the rejected ones must be dead-lettered
        res['landed_conflicting'] = count_query(prefix, CONFLICT_QUERY)
        res['deadletter_ids_landed'] = len(dl_ids & landed) if landed is not None else None
        # a dead-lettered doc is accounted for (exit 4 + file), not lost
        res['lost_unaccounted'] = expected - uniq - len(dl_ids)
    print(json.dumps(res), flush=True)
    with open(out, 'a') as fo:
        fo.write(json.dumps(res) + '\n')
    return res


def scenario(a):
    name = a.name
    tools, workloads = a.tools.split(','), a.workloads.split(',')
    if name == 'starved16':  # an ark-ingest option; upstream's run is the `starved` one
        tools = [t for t in tools if t == 'ours']
    os.makedirs(LOGDIR, exist_ok=True)
    es_up(starved=name.startswith('starved'))
    try:
        ingest = es_url()
        if name == 'toxi':
            toxi_up()
            ingest = f'http://127.0.0.1:{TOXI_PORT}'
        for w in workloads:
            for t in tools:
                prefix = f'st{name[:4]}{t[0]}{w[:2]}'
                db_init(prefix)
                run_one(name, t, w, prefix, ingest, a.out)
    finally:
        if not a.keep:
            toxi_down()
            es_down()


def table(a):
    """Markdown table; the latest row per (scenario, tool, workload). `same ids` compares ark-ingest's sorted _id set
    (+ dead-lettered ids) with its baseline run (ids are deterministic); upstream's ids are random per run."""
    rows = {}
    for ln in open(a.file):
        if ln.strip():
            r = json.loads(ln)
            rows[(r['scenario'], r['tool'], r['workload'])] = r
    ref = {w: r['ids_sha'] for (sc, t, w), r in rows.items() if sc == 'baseline' and t == 'ours'}
    print('| scenario | pcap | tool | expected | indexed | lost | dup | dead-lettered | exit | retries / bulk errors | same ids | wall s |')
    print('|---|---|---|---|---|---|---|---|---|---|---|---|')
    for r in rows.values():
        ours = r['tool'] == 'ours'
        if ours:
            retries = f"{r.get('ours_retries')} retries, {r.get('ours_docs_dup')} 409"
            sha = r.get('ids_plus_deadletter_sha', r['ids_sha'])
            same = 'yes' if ref.get(r['workload']) == sha else ('?' if r['workload'] not in ref else 'NO')
        else:
            retries = f"{r['log_bulk_issue']} 'Bulk issue' logs" + (f", {r['log_forbidden']} FORBIDDEN" if r['log_forbidden'] else '')
            same = 'n/a'
        lost = r['lost']
        if r.get('lost_unaccounted') is not None and r['deadletter_docs']:
            lost = f"{lost:,} ({r['lost_unaccounted']:,} unaccounted)"
        else:
            lost = f'{lost:,}'
        print(f"| {r['scenario']} | {r['workload']} | {'ark-ingest' if ours else 'upstream'} | {r['expected']:,} | "
              f"{r['indexed']:,} | {lost} | {r['duplicates']} | {r['deadletter_docs']:,} | {r['rc']} | {retries} | "
              f"{same} | {r['wall_s']} |")


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest='cmd', required=True)
    s = sp.add_parser('scenario')
    s.add_argument('name', choices=['baseline', 'starved', 'starved16', 'restart', 'toxi', 'watermark', 'writeblock', 'mapping'])
    s.add_argument('--tools', default='arkime,ours')
    s.add_argument('--workloads', default='scan,mixed')
    s.add_argument('--out', default=f'{HERE}/es-stress-results.jsonl')
    s.add_argument('--keep', action='store_true', help='leave the containers running')
    s.set_defaults(fn=scenario)
    t = sp.add_parser('table')
    t.add_argument('file')
    t.set_defaults(fn=table)
    sp.add_parser('down').set_defaults(fn=lambda a: (toxi_down(), es_down()))
    a = ap.parse_args()
    a.fn(a)


if __name__ == '__main__':
    main()
