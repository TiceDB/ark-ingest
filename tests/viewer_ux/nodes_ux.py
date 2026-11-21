#!/usr/bin/env python3
"""Stock-viewer UX with thousands of Arkime nodes (node = interface, PLAN §4.14 / risk "Capture Stats
with thousands of nodes"). Populates a temporary prefix with what N interfaces leave behind after a
day of hourly ingest, starts the stock viewer image against it and times the APIs behind the Capture
Stats, Capture Graphs, ES Nodes and Sessions pages.

  nodes_ux.py --es http://localhost:9201 [--nodes 3000] [--prefix wkux] [--keep]

Per node: one `stats` doc (5 % of the nodes "current", the rest last updated 1-24 h ago like hourly
batches), `dstats` slots the worker's stats thread writes while a lease runs (~5 min per hour:
120 slots of the 60 s interval, 240 of the 600 s one = 10 days of hourly batches), 24 hourly `files`
docs and 10 sessions (cloned from a real ark-ingest document) spread over the last 24 h.
Everything lives under <prefix>_ (db.pl init / deleted by exact index name afterwards).
"""
import argparse, json, os, random, statistics, subprocess, sys, time
import requests
from requests.auth import HTTPDigestAuth

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ARKIME = os.environ.get('ARKIME_DIR', '/home/ubuntu/arkime')
BIN = os.environ.get('ARK_INGEST', f'{REPO}/target/release/ark-ingest')
VIEWER_IMAGE = os.environ.get('VIEWER_IMAGE', 'arkime-viewer:latest')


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


def populate(es, prefix, n, now):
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
    # dstats: the worker writes <node>-<(now/iv)%1440>-<iv> every iv seconds while a lease runs
    total = 0
    for i, node in enumerate(nodes):
        lines = []
        minute = rnd.randint(0, 59)
        for h in range(24):  # 60 s interval: 5 slots per hourly batch, last 24 h
            for m in range(5):
                t = (now // 3600 - h) * 3600 + (minute + m) * 60
                lines += [json.dumps({'index': {'_index': f'{prefix}_dstats', '_id': f'{node}-{(t // 60) % 1440}-60'}}),
                          json.dumps(stats_doc(node, t, 60, rnd))]
        for h in range(240):  # 600 s interval: one slot per hourly batch, 10 days
            t = (now // 3600 - h) * 3600 + minute * 60
            lines += [json.dumps({'index': {'_index': f'{prefix}_dstats', '_id': f'{node}-{(t // 600) % 1440}-600'}}),
                      json.dumps(stats_doc(node, t, 600, rnd))]
        total += len(lines) // 2
        bulk(es, lines)
        if i % 500 == 499:
            log(f'  dstats: {i + 1} nodes, {total} docs')
    # files + sessions
    lines = []
    for i, node in enumerate(nodes):
        for h in range(24):
            t = (now // 3600 - h) * 3600
            lines += [json.dumps({'index': {'_index': f'{prefix}_files', '_id': f'{node}-{100 + h}'}}),
                      json.dumps({'num': 100 + h, 'name': f'/data/incoming/{node}/{t}.pcap', 'first': t, 'node': node,
                                  'filesize': 3_000_000, 'locked': 1, 'scheme': 'file', 'lastTimestamp': t + 3500,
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
    for x in ('stats', 'dstats', 'files', 'sessions3-*'):
        requests.post(f'{es}/{prefix}_{x}/_refresh')
    cnt = {x: requests.get(f'{es}/{prefix}_{x}/_count').json().get('count') for x in ('stats', 'dstats', 'files', 'sessions3-*')}
    log('populated', cnt)
    return nodes, cnt


def start_viewer(es, prefix, port, d):
    os.makedirs(d, exist_ok=True)
    with open(f'{d}/config.ini', 'w') as f:
        f.write(f'[default]\nelasticsearch={es}\nprefix={prefix}_\npcapDir=/tmp\nviewHost=0.0.0.0\nviewPort={port}\n'
                'isLocalViewRegExp=.*\nfreeSpaceG=0\npasswordSecret=uxtest\nserverSecret=uxtest\n')
    name = f'ark-ux-viewer-{port}'
    subprocess.run(['sudo', 'docker', 'rm', '-f', name], capture_output=True)
    subprocess.run(['sudo', 'docker', 'run', '-d', '--name', name, '--network', 'host', '-v', f'{d}/config.ini:/opt/arkime/etc/config.ini:ro',
                    VIEWER_IMAGE, '/opt/arkime/bin/docker.sh', 'viewer', '--add-admin'], check=True, capture_output=True)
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--es', default='http://localhost:9201')
    ap.add_argument('--nodes', type=int, default=3000)
    ap.add_argument('--prefix', default='wkux')
    ap.add_argument('--port', type=int, default=8125)
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--out', default=None)
    a = ap.parse_args()
    assert a.prefix.isalnum() and a.prefix.islower()
    sys.path.insert(0, f'{REPO}/tests/worker')
    os.environ['ES_URL'] = a.es
    import wtest as W
    W.ES = a.es
    W.es_prefix_init(a.prefix)
    now = int(time.time())
    name = None
    try:
        nodes, cnt = populate(a.es, a.prefix, a.nodes, now)
        name, url = start_viewer(a.es, a.prefix, a.port, f'/var/tmp/ark-ux/{a.prefix}')
        global ES_URL, PREFIX
        ES_URL, PREFIX = a.es, a.prefix
        res = measure(url, nodes, now)
        out = {'nodes': a.nodes, 'docs': cnt, 'results': res}
        if a.out:
            json.dump(out, open(a.out, 'w'), indent=1)
    finally:
        if name:
            lg = subprocess.run(['sudo', 'docker', 'logs', name], capture_output=True, text=True)
            errs = [l for l in (lg.stdout + lg.stderr).splitlines() if 'ERROR' in l or 'Error' in l]
            log(f'viewer log: {len(errs)} error lines', *errs[:3])
            subprocess.run(['sudo', 'docker', 'rm', '-f', name], capture_output=True)
        if not a.keep:
            W.es_prefix_delete(a.prefix)


if __name__ == '__main__':
    main()
