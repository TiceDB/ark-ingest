#!/usr/bin/env python3
"""Stock-viewer UX with thousands of Arkime nodes (node = interface, PLAN §4.14 / risk "Capture Stats
with thousands of nodes"). Populates a temporary prefix with what N interfaces leave behind after a
day of hourly ingest, starts the stock viewer image against it and times the APIs behind the Capture
Stats, Capture Graphs, ES Nodes and Sessions pages.

  nodes_ux.py --es http://localhost:9201 [--nodes 3000] [--prefix wkux] [--keep] [--scale]

Per node: one `stats` doc (5 % of the nodes "current", the rest last updated 1-24 h ago like hourly
batches), `dstats` slots the worker's stats thread writes while a lease runs (~5 min per hour:
120 slots of the 60 s interval, 240 of the 600 s one = 10 days of hourly batches), 24 hourly `files`
docs and 10 sessions (cloned from a real ark-ingest document) spread over the last 24 h.
Everything lives under <prefix>_ (db.pl init / deleted by exact index name afterwards).

--scale applies the docs/DEPLOY.md §4 "thousands of nodes" setup and checks it against ES:
scripts/viewer-scale.sh dstats + parliament, ark-ingest `dstatsNode=fleet` (the per-interface dstats
go to a scratch <prefix>_dstatsraw index only to compute the expected sums; the `fleet` pseudo-node
is built with ark-ingest's own scripted upsert (src/esout.rs AGG_SCRIPT) by 30 simulated writers of
100 interfaces each) and `noLockPcap=true` (files locked=0). A second stock viewer with
prefix=<prefix>_parl_ serves Parliament. Total/Average must equal the ES sums exactly.
Then `viewer-scale.sh groups auto` (run twice: idempotent) splits the nodes into groups of <= 1000, one stock
viewer per group (its env file) and a stock Parliament with one cluster per group viewer: every node must be
in exactly one group, every group viewer's retention column must cover all its nodes, and Parliament must
count every node (arkimeNodes + outOfDate issues) with the exact fleet deltaBPS.
"""
import argparse, json, os, random, statistics, subprocess, sys, time
import requests
from requests.auth import HTTPDigestAuth

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ARKIME = os.environ.get('ARKIME_DIR', '/home/ubuntu/arkime')
BIN = os.environ.get('ARK_INGEST', f'{REPO}/target/release/ark-ingest')
VIEWER_IMAGE = os.environ.get('VIEWER_IMAGE', 'arkime-viewer:latest')
NODE = os.environ.get('NODE', '/home/ubuntu/node22/bin/node')
AUTH = HTTPDigestAuth('admin', 'admin')


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def bulk(es, lines):
    for i in range(0, len(lines), 4000):
        body = '\n'.join(lines[i:i + 4000]) + '\n'
        r = requests.post(f'{es}/_bulk', data=body, headers={'Content-Type': 'application/x-ndjson'}).json()
        if r.get('errors'):
            bad = [x for x in r['items'] if list(x.values())[0].get('error')][:2]
            raise RuntimeError(f'bulk errors: {bad}')


def stats_doc(node, t, iv, rnd):
    pk = rnd.randint(10_000, 2_000_000)
    by = pk * rnd.randint(200, 900)
    ses = pk // rnd.randint(20, 80)
    return {
        'ver': '5.8.0-ark-ingest', 'nodeName': node, 'hostname': 'worker-small-abc', 'interval': iv, 'currentTime': t,
        'usedSpaceM': 0, 'freeSpaceM': 500000, 'freeSpaceP': 50.0, 'monitoring': rnd.randint(0, 40),
        'memory': 300_000_000, 'memoryP': 15.0, 'cpu': rnd.randint(100, 9000), 'diskQueue': 0, 'esQueue': 0,
        'packetQueue': 0, 'fragsQueue': 0, 'frags': 0, 'needSave': 0, 'closeQueue': 0,
        'totalPackets': pk * 30, 'totalK': by * 30 // 1000, 'totalSessions': ses * 30, 'totalDropped': 0,
        'tcpSessions': ses // 2, 'udpSessions': ses // 3, 'icmpSessions': 3, 'sctpSessions': 0, 'espSessions': 0,
        'otherSessions': 1, 'deltaPackets': pk, 'deltaBytes': by, 'deltaWrittenBytes': by, 'deltaUnwrittenBytes': 0,
        'deltaSessions': ses, 'deltaSessionBytes': ses * 1100, 'deltaDropped': 0, 'deltaFragsDropped': 0,
        'deltaOverloadDropped': 0, 'deltaESDropped': 0, 'deltaDupDropped': 0, 'esHealthMS': 0,
        'deltaMS': iv * 1000, 'startTime': t - 3600,
    }


def session_templates():
    out = subprocess.run([BIN, '--tests', '-c', f'{REPO}/oracle/compare.ini', '-n', 'tmpl', '-r',
                          f'{ARKIME}/tests/pcap/http-simple-get.pcap', '-r', f'{ARKIME}/tests/pcap/dns-mx.pcap'],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=f'{ARKIME}/tests').stdout
    return [s['body'] for s in json.loads(out)['sessions3']]


def agg_script():
    """AGG_SCRIPT / AGG_SUM_FIELDS exactly as ark-ingest sends them (src/esout.rs)."""
    src = open(f'{REPO}/src/esout.rs').read()
    a = src.index('pub const AGG_SCRIPT: &str = "') + len('pub const AGG_SCRIPT: &str = "')
    script = src[a:src.index('";', a)].replace('\\\n', '')
    b = src.index('const AGG_SUM_FIELDS: &[&str] = &[')
    fields = [x.strip().strip('"') for x in src[b:src.index('];', b)].split('= &[', 1)[1].split(',') if x.strip()]
    return script, fields


def agg_lines(prefix, name, contribs, iv, script, fields):
    """bulk scripted upserts of one writer's per-slot sums into <name>-<slot>-<iv> (as write_aggregate)"""
    out = []
    for t, d in sorted(contribs.items()):
        d = dict(d, ver='5.8.0-ark-ingest', hostname='worker-small-abc', nodeName=name, interval=iv, currentTime=t, deltaMS=iv * 1000)
        out += [json.dumps({'update': {'_index': f'{prefix}_dstats', '_id': f'{name}-{(t // iv) % 1440}-{iv}', 'retry_on_conflict': 50}}),
                json.dumps({'scripted_upsert': True, 'upsert': {}, 'script': {'lang': 'painless', 'source': script, 'params': {'d': d, 'add': fields}}})]
    return out


def populate(es, prefix, n, now, scale=False):
    rnd = random.Random(7)
    nodes = [f'if-ux{i:04d}' for i in range(n)]
    tmpls = session_templates()
    log(f'populating {n} nodes')
    lines = []
    cur = set(rnd.sample(range(n), max(1, n // 20)))
    for i, node in enumerate(nodes):
        t = now - (rnd.randint(0, 120) if i in cur else rnd.randint(3600, 86400))
        lines += [json.dumps({'index': {'_index': f'{prefix}_stats', '_id': node}}), json.dumps(stats_doc(node, t, 1, rnd))]
    bulk(es, lines)
    # dstats: the worker writes <node>-<(now/iv)%1440>-<iv> every iv seconds while a lease runs.
    # --scale: those per-interface docs only feed <prefix>_dstatsraw (the expected sums); ark-ingest with
    # dstatsNode=fleet adds each writer's deltas into the aligned slots of the `fleet` pseudo-node.
    total = 0
    raw_index = f'{prefix}_dstatsraw' if scale else f'{prefix}_dstats'
    script, fields = agg_script() if scale else (None, None)
    writer = {}  # (iv, aligned t) -> summed fields of the current writer (100 interfaces)
    for i, node in enumerate(nodes):
        lines = []
        minute = rnd.randint(0, 59)
        pts = [(60, (now // 3600 - h) * 3600 + (minute + m) * 60) for h in range(24) for m in range(5)]  # 5 slots/batch, 24 h
        pts += [(600, (now // 3600 - h) * 3600 + minute * 60) for h in range(240)]  # one slot per batch, 10 days
        for iv, t in pts:
            if t > now:
                continue
            doc = stats_doc(node, t, iv, rnd)
            if scale:
                doc['alignedTime'] = t // iv * iv
                w = writer.setdefault((iv, t // iv * iv), {})
                for f in fields:
                    w[f] = w.get(f, 0) + doc[f]
            lines += [json.dumps({'index': {'_index': raw_index, '_id': f'{node}-{(t // iv) % 1440}-{iv}'}}), json.dumps(doc)]
        if scale and (i % 100 == 99 or i == n - 1):  # one writer = 100 interfaces
            for iv in (60, 600):
                lines += agg_lines(prefix, 'fleet', {t: d for (v, t), d in writer.items() if v == iv}, iv, script, fields)
            writer = {}
        total += len(lines) // 2
        bulk(es, lines)
        if i % 500 == 499:
            log(f'  dstats: {i + 1} nodes, {total} docs')
    if scale:  # the fleet stats doc ark-ingest keeps next to the per-interface ones
        lines = [json.dumps({'index': {'_index': f'{prefix}_stats', '_id': 'fleet'}}),
                 json.dumps(dict(stats_doc('fleet', now - 1, 2, rnd), writers=n // 20))]
        bulk(es, lines)
    # files + sessions
    lines = []
    for i, node in enumerate(nodes):
        for h in range(24):
            t = (now // 3600 - h) * 3600
            lines += [json.dumps({'index': {'_index': f'{prefix}_files', '_id': f'{node}-{100 + h}'}}),
                      json.dumps({'num': 100 + h, 'name': f'/data/incoming/{node}/{t}.pcap', 'first': t, 'node': node,
                                  'filesize': 3_000_000, 'locked': 0 if scale else 1, 'scheme': 'file', 'lastTimestamp': t + 3500,
                                  'finishTimestamp': t + 3600})]
        for j in range(10):
            b = json.loads(json.dumps(tmpls[j % len(tmpls)]))
            t = (now - rnd.randint(60, 86400)) * 1000
            d = t - b['firstPacket']
            for k in ('firstPacket', 'lastPacket'):
                b[k] += d
            b['packetRange'] = {'gte': b['firstPacket'], 'lte': b['lastPacket']}
            b['@timestamp'] = t
            b['node'] = node
            b['fileId'] = [100 + j]
            b.pop('rootId', None)
            day = time.strftime('%y%m%d', time.gmtime(t / 1000))
            lines += [json.dumps({'index': {'_index': f'{prefix}_sessions3-{day}', '_id': f'{day}-ux{i:04d}x{j}'}}), json.dumps(b)]
        if len(lines) > 20000:
            bulk(es, lines)
            lines = []
    bulk(es, lines)
    kinds = ('stats', 'dstats', 'files', 'sessions3-*') + (('dstatsraw',) if scale else ())
    for x in kinds:
        requests.post(f'{es}/{prefix}_{x}/_refresh')
    cnt = {x: requests.get(f'{es}/{prefix}_{x}/_count').json().get('count') for x in kinds}
    log('populated', cnt)
    return nodes, cnt


def start_viewer(es, prefix, port, d, extra='', env_file=None):
    os.makedirs(d, exist_ok=True)
    with open(f'{d}/config.ini', 'w') as f:
        f.write(f'[default]\nelasticsearch={es}\nprefix={prefix}_\npcapDir=/tmp\nviewHost=0.0.0.0\nviewPort={port}\n'
                f'isLocalViewRegExp=.*\nfreeSpaceG=0\npasswordSecret=uxtest\nserverSecret=uxtest\n{extra}')
    name = f'ark-ux-viewer-{port}'
    subprocess.run(['sudo', 'docker', 'rm', '-f', name], capture_output=True)
    subprocess.run(['sudo', 'docker', 'run', '-d', '--name', name, '--network', 'host', '-v', f'{d}/config.ini:/opt/arkime/etc/config.ini:ro']
                   + (['--env-file', env_file] if env_file else [])
                   + [VIEWER_IMAGE, '/opt/arkime/bin/docker.sh', 'viewer'] + ([] if env_file else ['--add-admin']),
                   check=True, capture_output=True)
    url = f'http://127.0.0.1:{port}'
    for _ in range(120):
        try:
            if requests.get(f'{url}/api/user', auth=HTTPDigestAuth('admin', 'admin'), timeout=2).ok:
                return name, url
        except requests.RequestException:
            pass
        time.sleep(1)
    raise RuntimeError('viewer did not start: ' + subprocess.run(['sudo', 'docker', 'logs', name], capture_output=True, text=True).stdout[-2000:])


def timed(url, path, params=None, n=3):
    """median seconds over n calls, the last JSON reply"""
    ts, j = [], None
    for _ in range(n):
        t0 = time.time()
        r = requests.get(f'{url}{path}', params=params, auth=HTTPDigestAuth('admin', 'admin'), timeout=300)
        ts.append(time.time() - t0)
        r.raise_for_status()
        j = r.json()
    return statistics.median(ts), j, len(r.content)


ES_URL = PREFIX = None


def measure(url, nodes, now):
    res = {}

    def rec(name, path, params=None, n=3, note=lambda j: ''):
        t, j, size = timed(url, path, params, n)
        res[name] = {'seconds': round(t, 3), 'bytes': size, 'note': note(j)}
        log(f'{name:42s} {t * 1000:8.0f} ms {size / 1024:9.0f} KiB  {res[name]["note"]}')
        return j

    day = {'start': now - 86400, 'stop': now, 'step': 60}
    rec('stats (Capture Stats, length 200)', '/api/stats', {'length': 200, 'start': 0},
        note=lambda j: f"recordsTotal={j.get('recordsTotal')} filtered={j.get('recordsFiltered')} rows={len(j.get('data', []))}")
    rec('stats hide=old', '/api/stats', {'length': 200, 'hide': 'old'},
        note=lambda j: f"filtered={j.get('recordsFiltered')}")
    rec('stats length 5000 (all)', '/api/stats', {'length': 5000},
        note=lambda j: f"rows={len(j.get('data', []))} with retention={sum(1 for x in j.get('data', []) if x.get('retention'))}")
    rec('dstats one node 60s/24h', '/api/dstats', dict(day, nodeName=nodes[0], interval=60, name='deltaPackets'),
        note=lambda j: f"points={len(j) if isinstance(j, list) else j}")
    rec('dstats Total 60s/24h', '/api/dstats', dict(day, nodeName='Total', interval=60, name='deltaPackets'),
        note=lambda j: f"nonzero points={sum(1 for x in j if x) if isinstance(j, list) else j}")
    rec('dstats Total 600s/10d', '/api/dstats', {'start': now - 864000, 'stop': now, 'step': 600, 'nodeName': 'Total',
                                                  'interval': 600, 'name': 'deltaPackets'},
        note=lambda j: f"sum={sum(j) if isinstance(j, list) else j}")
    # Capture Graphs page: one dstats request per node of the page (200 default)
    t0 = time.time()
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(6) as ex:  # a browser runs ~6 requests per host in parallel
        list(ex.map(lambda nd: requests.get(f'{url}/api/dstats', params=dict(day, nodeName=nd, interval=60, name='deltaPackets'),
                                            auth=HTTPDigestAuth('admin', 'admin'), timeout=300).raise_for_status(), nodes[:200]))
    res['Capture Graphs page (200 x dstats, 6 parallel)'] = {'seconds': round(time.time() - t0, 3)}
    log(f'{"Capture Graphs page (200 x dstats, 6 par.)":42s} {(time.time() - t0) * 1000:8.0f} ms')
    # upstream /api/dstats Total/Average asks for size 100000 > the default index.max_result_window
    # (10000): the request fails ({}). With the window raised it works but sums at most 100000 points.
    requests.put(f'{ES_URL}/{PREFIX}_dstats/_settings', json={'index': {'max_result_window': 100000}})
    rec('dstats Total 60s/24h (window 100000)', '/api/dstats', dict(day, nodeName='Total', interval=60, name='deltaPackets'),
        note=lambda j: f"nonzero points={sum(1 for x in j if x) if isinstance(j, list) else j} sum={sum(j) if isinstance(j, list) else 0}")
    rec('dstats Total 600s/10d (window 100000)', '/api/dstats', {'start': now - 864000, 'stop': now, 'step': 600, 'nodeName': 'Total',
                                                                'interval': 600, 'name': 'deltaPackets'},
        note=lambda j: f"sum={sum(j) if isinstance(j, list) else j}")
    exp = requests.post(f'{ES_URL}/{PREFIX}_dstats/_search', json={'size': 0, 'track_total_hits': True, 'query': {'bool': {'filter': [
        {'term': {'interval': 60}}, {'range': {'currentTime': {'gte': str(now - 86400), 'lte': str(now)}}}]}},
        'aggs': {'s': {'sum': {'field': 'deltaPackets'}}}}).json()
    log(f"  expected Total 60s/24h sum={int(exp['aggregations']['s']['value'])} over {exp['hits']['total']['value']} docs")
    res['expected Total 60s/24h'] = {'sum': int(exp['aggregations']['s']['value']), 'docs': exp['hits']['total']['value']}
    rec('esstats (ES Nodes)', '/api/esstats', note=lambda j: f"es nodes={j.get('recordsTotal')}")
    rec('parliament', '/api/parliament', note=lambda j: f"nodes={len(j.get('results', j.get('data', [])) if isinstance(j, dict) else j)}")
    rec('sessions 24h length 50', '/api/sessions', {'date': 24, 'length': 50},
        note=lambda j: f"recordsFiltered={j.get('recordsFiltered')}")
    rec('sessions 24h one node', '/api/sessions', {'date': 24, 'length': 50, 'expression': f'node == {nodes[1]}'},
        note=lambda j: f"recordsFiltered={j.get('recordsFiltered')}")
    rec('spiview node field 24h', '/api/spiview', {'date': 24, 'spi': 'node:100'},
        note=lambda j: f"node values={len(j.get('spi', {}).get('node', {}).get('buckets', []))}")
    rec('sessions 24h node wildcard', '/api/sessions', {'date': 24, 'length': 50, 'expression': 'node == if-ux00*'},
        note=lambda j: f"recordsFiltered={j.get('recordsFiltered')}")
    return res


def es_sum(index, iv, start, stop, field='deltaPackets', tfield='currentTime'):
    q = {'size': 0, 'track_total_hits': True, 'query': {'bool': {'filter': [
        {'term': {'interval': iv}}, {'range': {tfield: {'gte': str(start), 'lte': str(stop)}}}]}},
        'aggs': {'s': {'sum': {'field': field}}}}
    r = requests.post(f'{ES_URL}/{index}/_search', json=q).json()
    return int(r['aggregations']['s']['value']), r['hits']['total']['value']


def check_writers(es, prefix, W):
    """the real ark-ingest path: 4 interfaces x 3 runs as concurrent processes with dstatsNode=fleet;
    the fleet dstats of every interval must hold exactly the packets read (deltas flushed at exit)"""
    import glob
    from concurrent.futures import ThreadPoolExecutor
    W.es_prefix_init(prefix)
    pcaps = sorted(glob.glob(f'{ARKIME}/tests/pcap/*.pcap'))[:40]

    def run(node):
        read = 0
        for _ in range(3):
            out = subprocess.run([BIN, '-c', f'{REPO}/oracle/compare.ini', '-n', node, '-o', f'elasticsearch={es}', '-o', f'prefix={prefix}_',
                                  '-o', 'dstatsNode=fleet', '-o', 'dstatsIntervals=1;60', '-o', 'noLockPcap=true']
                                 + [x for f in pcaps for x in ('-r', f)], capture_output=True, text=True, cwd=f'{ARKIME}/tests').stderr
            read += int(out.rsplit('packets_read=', 1)[1].split()[0])
        return read

    try:
        with ThreadPoolExecutor(4) as ex:
            read = sum(ex.map(run, [f'if-rw{i}' for i in range(4)]))
        requests.post(f'{es}/{prefix}_dstats,{prefix}_files/_refresh')
        got = {iv: es_sum(f'{prefix}_dstats', iv, 0, int(time.time()) + 60) for iv in (1, 60)}
        locked = requests.post(f'{es}/{prefix}_files/_count', json={'query': {'term': {'locked': 1}}}).json()['count']
        ok = all(v[0] == read for v in got.values()) and locked == 0
        log(f'{"PASS" if ok else "FAIL"} ark-ingest writers: {read} packets read by 12 processes; fleet dstats sums '
            f'{ {iv: v[0] for iv, v in got.items()} } over { {iv: v[1] for iv, v in got.items()} } docs; locked files={locked}')
        return ok
    finally:
        W.es_prefix_delete(prefix)


def measure_scale(url, purl, nodes, now):
    """--scale: exact Total/Average, Parliament through the filtered prefix, retention column"""
    res, ok = {}, True

    def check(name, cond, note):
        nonlocal ok
        ok &= bool(cond)
        res[name] = {'ok': bool(cond), 'note': note}
        log(f'{"PASS" if cond else "FAIL"} {name}: {note}')

    def get(u, path, params=None):
        t0 = time.time()
        r = requests.get(f'{u}{path}', params=params, auth=HTTPDigestAuth('admin', 'admin'), timeout=300)
        r.raise_for_status()
        return r.json(), time.time() - t0

    for iv, span in ((60, 86400), (600, 864000)):
        start, stop = now - span, now
        raw, rawdocs = es_sum(f'{PREFIX}_dstatsraw', iv, start, stop, tfield='alignedTime')
        agg, aggdocs = es_sum(f'{PREFIX}_dstats', iv, start, stop)
        for f in ('deltaPackets', 'deltaBytes'):
            exp = es_sum(f'{PREFIX}_dstatsraw', iv, start, stop, f, 'alignedTime')[0]
            for nn in ('Total', 'Average', 'fleet'):
                j, t = get(url, '/api/dstats', {'start': start, 'stop': stop, 'step': iv, 'interval': iv, 'nodeName': nn, 'name': f})
                got = sum(j) if isinstance(j, list) else j
                check(f'dstats {nn} {f} {iv}s/{span // 3600}h', got == exp,
                      f'viewer {got} == ES sum over {rawdocs} per-interface docs {exp} ({aggdocs} fleet docs, {t * 1000:.0f} ms)')
        check(f'fleet docs {iv}s = per-interface sum', agg == raw, f'{agg} == {raw}')
    j, t = get(url, '/api/stats', {'length': 5000})
    ret = [x['nodeName'] for x in j['data'] if x.get('retention')]
    # apiStats.js getStats: terms {field: 'node', size: 1000} over locked=0 files -> at most 1000 nodes
    check('retention column', len(ret) == min(1000, len(nodes)),
          f'{len(ret)} of {len(j["data"])} rows have retention (files terms agg size 1000: at most 1000 nodes, '
          f'first {ret[:1]} last {ret[-1:]}), {t * 1000:.0f} ms')
    j, t = get(url, '/api/stats', {'length': 50, 'filter': 'fleet$'})
    check('Capture Graphs fleet row', [x['nodeName'] for x in j['data']] == ['fleet'], f'filter fleet$ -> {[x["nodeName"] for x in j["data"]]}')
    j, t = get(url, '/api/parliament')
    check('main viewer /api/parliament (stock cap)', len(j['data']) == min(1000, len(nodes) + 1), f'{len(j["data"])} of {j["recordsTotal"]} stats docs')
    j, t = get(purl, '/api/parliament')
    d = {x['nodeName']: x for x in j['data']}
    check('Parliament viewer /api/parliament', list(d) == ['fleet'] and j['recordsTotal'] == 1 and d['fleet']['deltaPacketsPerSec'] > 0,
          f'nodes={list(d)} recordsTotal={j["recordsTotal"]} esNodes={len(j.get("esNodes", []))} '
          f'deltaPacketsPerSec={d.get("fleet", {}).get("deltaPacketsPerSec")} ({t * 1000:.0f} ms)')
    res['ok'] = ok
    return res


def start_parliament(es, prefix, port, d):
    """stock Parliament from the Arkime checkout (ARKIME_DIR, NODE): the 6.0 image rewrites the whole issues
    file on every setIssue (fixed in Arkime 6.9.0, #4325) and stalls for minutes with 3000 outOfDate issues.
    Users + its config doc <prefix>parliament/parliament live in the same ES."""
    os.makedirs(d, exist_ok=True)
    with open(f'{d}/parliament.ini', 'w') as f:
        f.write(f'[parliament]\nusersElasticsearch={es}\nusersPrefix={prefix}_\nauthMode=digest\npasswordSecret=uxtest\n'
                f'port={port}\nparliamentHost=127.0.0.1\nfile={d}/parliament.json\n')
    if os.path.exists(f'{d}/parliament.issues.json'):
        os.remove(f'{d}/parliament.issues.json')
    proc = subprocess.Popen([NODE, 'parliament.js', '-c', f'{d}/parliament.ini'], cwd=f'{ARKIME}/parliament',
                            stdout=open(f'{d}/parliament.log', 'w'), stderr=subprocess.STDOUT)
    url = f'http://127.0.0.1:{port}'
    for _ in range(120):
        try:
            if requests.get(f'{url}/parliament/api/parliament', auth=AUTH, timeout=2).ok:
                return proc, url
        except requests.RequestException:
            pass
        time.sleep(1)
    proc.kill()
    raise RuntimeError('parliament did not start: ' + open(f'{d}/parliament.log').read()[-2000:])


def measure_groups(es, prefix, gviewers, parl_url, nodes, outofdate):
    """viewer-scale.sh groups: every node in exactly one group viewer (<= 1000 each), every group viewer's
    retention column covers all its nodes, stock Parliament sees every node across the groups"""
    res, ok = {}, True

    def check(name, cond, note):
        nonlocal ok
        ok &= bool(cond)
        res[name] = {'ok': bool(cond), 'note': note}
        log(f'{"PASS" if cond else "FAIL"} {name}: {note}')

    def get(u, path, params=None):
        t0 = time.time()
        r = requests.get(f'{u}{path}', params=params, auth=AUTH, timeout=300)
        r.raise_for_status()
        return r.json(), time.time() - t0

    hits = requests.post(f'{es}/{prefix}_stats/_search', json={'size': 10000, '_source': ['nodeName', 'currentTime', 'deltaBytes', 'deltaMS']}).json()['hits']['hits']
    allstats = {h['_id']: h['_source'] for h in hits}
    seen, times = {}, {}
    for g, url in gviewers:
        j, t = get(url, '/api/parliament')
        names = [x['nodeName'] for x in j['data']]
        times[f'vg{g} /api/parliament'] = round(t, 3)
        for nm in names:
            seen.setdefault(nm, []).append(g)
        check(f'vg{g} /api/parliament complete', len(names) == j['recordsTotal'] <= 1000 and len(names) > 0,
              f'{len(names)} rows == recordsTotal {j["recordsTotal"]} <= 1000 ({t * 1000:.0f} ms)')
        j, t = get(url, '/api/stats', {'length': 5000})
        times[f'vg{g} /api/stats length 5000'] = round(t, 3)
        rows = [x for x in j['data'] if x['nodeName'] in set(nodes)]
        noret = [x['nodeName'] for x in rows if not x.get('retention')]
        check(f'vg{g} retention column', len(rows) > 0 and not noret and len(rows) == sum(1 for nm in names if nm != 'fleet'),
              f'{len(rows) - len(noret)} of {len(rows)} interface rows have retention > 0 (missing {noret[:3]}), {t * 1000:.0f} ms')
    check('groups partition all stats docs', set(seen) == set(allstats) and all(len(v) == 1 for v in seen.values()),
          f'{len(seen)} distinct nodes over {len(gviewers)} group viewers == {len(allstats)} stats docs, '
          f'{sum(1 for v in seen.values() if len(v) > 1)} in more than one group')
    # stock Parliament: polls every 10 s; an issue is listed from its second sighting on
    now = time.time()
    exp_cur = {n for n, x in allstats.items() if now - x['currentTime'] <= outofdate}
    exp_old = set(allstats) - exp_cur
    exp_bps = sum(int(x['deltaBytes'] * 1000.0 / x['deltaMS']) for x in allstats.values())
    t0 = time.time()
    while True:
        st, ts = get(parl_url, '/parliament/api/parliament/stats')
        iss, ti = get(parl_url, '/parliament/api/issues')
        cl = {k: v for k, v in st['results'].items() if k.startswith(f'{prefix}_vg')}
        old = {(i['cluster'], i['node']) for i in iss.get('issues', []) if i['type'] == 'outOfDate' and i.get('clusterId', '').startswith(f'{prefix}_vg')}
        cur = sum(v.get('arkimeNodes', 0) for v in cl.values())
        if (len(cl) == len(gviewers) and cur == len(exp_cur) and len(old) >= len(exp_old)) or time.time() - t0 > 120:
            break
        time.sleep(5)
    res['Parliament first complete poll after start (s)'] = round(time.time() - t0, 1)
    times['parliament /api/parliament/stats'] = round(ts, 3)
    times['parliament /api/issues'] = round(ti, 3)
    oldnodes = [n for _, n in old]
    check('Parliament clusters', len(cl) == len(gviewers) and all(not v.get('statsError') and not v.get('healthError') for v in cl.values()),
          f'{len(cl)} clusters {sorted(v["title"] for v in cl.values())}')
    check('Parliament current nodes (arkimeNodes)', cur == len(exp_cur),
          f'sum arkimeNodes {cur} == {len(exp_cur)} stats docs updated in the last {outofdate} s '
          f'(per cluster {[v.get("arkimeNodes") for v in cl.values()]})')
    check('Parliament outOfDate issues', set(oldnodes) == exp_old and len(oldnodes) == len(exp_old),
          f'{len(oldnodes)} outOfDate issues == {len(exp_old)} older stats docs; current + outOfDate = {cur + len(oldnodes)} of {len(allstats)} nodes')
    bps = sum(v.get('deltaBPS', 0) for v in cl.values())
    check('Parliament deltaBPS', bps == exp_bps, f'sum over clusters {bps} == sum over all {len(allstats)} stats docs {exp_bps}')
    for k, v in times.items():
        log(f'  {k:40s} {v * 1000:8.0f} ms')
    res['times'] = times
    res['ok'] = ok
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--es', default='http://localhost:9201')
    ap.add_argument('--nodes', type=int, default=3000)
    ap.add_argument('--prefix', default='wkux')
    ap.add_argument('--port', type=int, default=8125)
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--out', default=None)
    ap.add_argument('--scale', action='store_true', help='apply and verify the docs/DEPLOY.md §4 thousands-of-nodes setup')
    a = ap.parse_args()
    assert a.prefix.isalnum() and a.prefix.islower()
    sys.path.insert(0, f'{REPO}/tests/worker')
    os.environ['ES_URL'] = a.es
    import wtest as W
    W.ES = a.es
    W.es_prefix_init(a.prefix)
    now = int(time.time())
    names = []
    res = {}
    try:
        nodes, cnt = populate(a.es, a.prefix, a.nodes, now, a.scale)
        global ES_URL, PREFIX
        ES_URL, PREFIX = a.es, a.prefix
        if a.scale:
            vs = [f'{REPO}/scripts/viewer-scale.sh', '--es', a.es, '--prefix', f'{a.prefix}_']
            subprocess.run(vs + ['dstats'], check=True)
            subprocess.run(vs + ['parliament', f'{a.prefix}_parl_', 'fleet'], check=True)
        name, url = start_viewer(a.es, a.prefix, a.port, f'/var/tmp/ark-ux/{a.prefix}')
        names.append(name)
        if a.scale:
            pname, purl = start_viewer(a.es, f'{a.prefix}_parl', a.port + 1, f'/var/tmp/ark-ux/{a.prefix}parl',
                                       f'usersPrefix={a.prefix}_\nusersElasticsearch={a.es}\n')
            names.append(pname)
            res = measure_scale(url, purl, nodes, now)
            # all nodes: one stock viewer per group of <= 1000 nodes + stock Parliament (docs/DEPLOY.md §4)
            gdir = f'/var/tmp/ark-ux/{a.prefix}groups'
            subprocess.run(['rm', '-rf', gdir])
            t0 = time.time()
            subprocess.run(vs + ['groups', 'auto', '--url', f'http://127.0.0.1:{a.port // 10 + 1}{{N}}', '--out', gdir], check=True)
            res['groups script (s)'] = round(time.time() - t0, 2)
            t0 = time.time()
            subprocess.run(vs + ['groups', 'auto', '--url', f'http://127.0.0.1:{a.port // 10 + 1}{{N}}', '--out', gdir], check=True)
            res['groups script re-run (s)'] = round(time.time() - t0, 2)
            envs = sorted(f for f in os.listdir(gdir) if f.endswith('.env'))
            assert 0 < len(envs) <= 10, envs
            gviewers = []
            for f in envs:
                g = int(f[len('viewer-vg'):-len('.env')])
                gname, gurl = start_viewer(a.es, a.prefix, (a.port // 10 + 1) * 10 + g, f'{gdir}/vg{g}', env_file=f'{gdir}/{f}')
                names.append(gname)
                gviewers.append((g, gurl))
            outofdate = 1800  # synthetic "current" nodes are < 2 min old, the others >= 1 h
            requests.post(f'{a.es}/{a.prefix}_parliament/_update/parliament?refresh=true',
                          json={'doc': {'settings': {'general': {'outOfDate': outofdate, 'esQueryTimeout': 60}}}}).raise_for_status()
            pproc, parl = start_parliament(a.es, a.prefix, a.port + 25, f'/var/tmp/ark-ux/{a.prefix}parliament')
            try:
                gres = measure_groups(a.es, a.prefix, gviewers, parl, nodes, outofdate)
            finally:
                pproc.send_signal(2)
                pproc.wait(30)
            # the main viewer still searches every node
            t, j, _ = timed(url, '/api/sessions', {'date': 48, 'length': 50})
            t2, j2, _ = timed(url, '/api/spiview', {'date': 48, 'spi': 'node:5000'})
            nv = len(j2.get('spi', {}).get('node', {}).get('buckets', []))
            sok = j.get('recordsFiltered') == 10 * len(nodes) and nv == len(nodes)
            log(f'{"PASS" if sok else "FAIL"} main viewer sessions: recordsFiltered={j.get("recordsFiltered")} ({t * 1000:.0f} ms), '
                f'spiview node values={nv} ({t2 * 1000:.0f} ms)')
            gres['main viewer sessions all nodes'] = {'ok': sok, 'sessions_s': round(t, 3), 'spiview_s': round(t2, 3)}
            res['groups'] = gres
            res['ok'] &= gres['ok'] and sok
            res['ok'] &= check_writers(a.es, f'{a.prefix}rw', W)
        else:
            res = measure(url, nodes, now)
        out = {'nodes': a.nodes, 'docs': cnt, 'results': res}
        if a.out:
            json.dump(out, open(a.out, 'w'), indent=1)
    finally:
        for name in names:
            lg = subprocess.run(['sudo', 'docker', 'logs', name], capture_output=True, text=True)
            errs = [l for l in (lg.stdout + lg.stderr).splitlines() if 'ERROR' in l or 'Error' in l]
            log(f'{name} log: {len(errs)} error lines', *errs[:3])
            subprocess.run(['sudo', 'docker', 'rm', '-f', name], capture_output=True)
        if not a.keep:
            W.es_prefix_delete(a.prefix)
    if a.scale and not res.get('ok'):
        sys.exit(1)


if __name__ == '__main__':
    main()
