#!/usr/bin/env python3
"""Run one ingest command and measure parser and Elasticsearch cost.

Parser side (via GNU time): wall seconds, user/sys CPU seconds, peak RSS (max over the process tree).
Optional memory cap: --memmax LIMIT runs the command in a transient systemd scope with
MemoryMax=LIMIT MemorySwapMax=0 (GNU time stays outside the scope, so a kill is still recorded).
Elasticsearch side (ES runs in the docker container --es-container / $ES_CONTAINER, URL $ES):
  - container CPU seconds during the run and until ES is idle again (cgroup cpu.stat usage_usec delta)
  - bytes received by the container (eth0 rx delta = bulk traffic incl. HTTP overhead)
  - node-level _bulk request count delta
  - for indices matching --index-pattern: docs, store bytes, indexing time (ms), index ops
--stats-json PATH merges ark-ingest's --stats-json accounting (prefix ours_).
Results are appended as one JSON line to --out.

Example:
  ES=http://localhost:9201 ES_CONTAINER=bench-es measure.py --label arkime-es-mixed-t1 \
      --index-pattern 'bencha_sessions3-*' --out results.jsonl -- capture -c bench.ini -n bench -r mixed.pcap
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

ES = os.environ.get('ES', 'http://localhost:9200')
LOGDIR = os.environ.get('BENCH_LOGDIR', '/tmp')


def es(path, method='GET'):
    req = urllib.request.Request(ES + path, method=method)
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.loads(r.read() or b'{}')


def container_paths(name):
    cid = subprocess.check_output(['sudo', 'docker', 'inspect', '-f', '{{.Id}}', name], text=True).strip()
    pid = subprocess.check_output(['sudo', 'docker', 'inspect', '-f', '{{.State.Pid}}', name], text=True).strip()
    return f'/sys/fs/cgroup/system.slice/docker-{cid}.scope/cpu.stat', f'/proc/{pid}/net/dev'


def es_cpu_usec(cpu_stat):
    with open(cpu_stat) as f:
        for line in f:
            if line.startswith('usage_usec'):
                return int(line.split()[1])
    return 0


def es_rx_bytes(net_dev):
    out = subprocess.check_output(['sudo', 'cat', net_dev], text=True)
    for line in out.splitlines():
        if line.strip().startswith('eth0:'):
            return int(line.split(':', 1)[1].split()[0])
    return 0


def node_bulk_ops():
    try:
        s = es('/_nodes/_local/stats/indices/bulk')
        n = next(iter(s['nodes'].values()))
        return n['indices']['bulk']['total_operations']
    except Exception:  # noqa: BLE001
        return 0


def settle(cpu_stat, idle_frac=0.05, max_wait=90):
    """Wait until the ES container uses < idle_frac of one core for 2 consecutive seconds."""
    quiet, t0 = 0, time.time()
    prev = es_cpu_usec(cpu_stat)
    while time.time() - t0 < max_wait and quiet < 2:
        time.sleep(1)
        cur = es_cpu_usec(cpu_stat)
        quiet = quiet + 1 if (cur - prev) < idle_frac * 1e6 else 0
        prev = cur


def index_stats(pattern):
    try:
        es(f'/{pattern}/_refresh', 'POST')
        s = es(f'/{pattern}/_stats/docs,store,indexing?expand_wildcards=all')
    except Exception:  # noqa: BLE001
        return {'docs': 0, 'store_bytes': 0, 'index_time_ms': 0, 'index_ops': 0, 'indices': 0}
    p = s['_all']['primaries']
    if 'docs' not in p:
        return {'docs': 0, 'store_bytes': 0, 'index_time_ms': 0, 'index_ops': 0, 'indices': 0}
    return {'docs': p['docs']['count'], 'store_bytes': p['store']['size_in_bytes'],
            'index_time_ms': p['indexing']['index_time_in_millis'], 'index_ops': p['indexing']['index_total'],
            'indices': len(s.get('indices', {}))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--label', required=True)
    ap.add_argument('--index-pattern', default='')
    ap.add_argument('--es-container', default=os.environ.get('ES_CONTAINER', 'arkime-elasticsearch'))
    ap.add_argument('--out', default='results.jsonl')
    ap.add_argument('--input', default='', help='input file(s) size accounting, comma separated')
    ap.add_argument('--packets', type=int, default=0, help='input packet count (for packets/s)')
    ap.add_argument('--memmax', default='', help='run inside a systemd scope with MemoryMax=this')
    ap.add_argument('--stats-json', default='', help="ark-ingest --stats-json file to merge (ours_*)")
    ap.add_argument('--meta', action='append', default=[], help='key=value added to the record')
    ap.add_argument('--log-grep', default=r'_bulk.*(timeout| 0/0 )|ERROR|Retry|dropping',
                    help='regex; matching stderr lines are counted (log_match_lines)')
    ap.add_argument('cmd', nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == '--' else a.cmd
    if a.memmax:
        cmd = ['sudo', 'systemd-run', '--scope', '-q', '-p', f'MemoryMax={a.memmax}', '-p', 'MemorySwapMax=0',
               f'--uid={os.getuid()}', f'--gid={os.getgid()}', '-E', f'HOME={os.environ.get("HOME", "/")}',
               '-E', f'PATH={os.environ.get("PATH", "")}', '--working-directory', os.getcwd()] + cmd
    if a.stats_json and os.path.exists(a.stats_json):
        os.unlink(a.stats_json)

    use_es = bool(a.index_pattern)
    if use_es:
        cpu_stat, net_dev = container_paths(a.es_container)
        cpu0, rx0, bulk0 = es_cpu_usec(cpu_stat), es_rx_bytes(net_dev), node_bulk_ops()
    tf = f'{LOGDIR}/measure-{os.getpid()}.time'
    logf = f'{LOGDIR}/{a.label}-{int(time.time())}.log'
    t0 = time.time()
    rc = subprocess.call(['/usr/bin/time', '-f', '%e %U %S %M', '-o', tf] + cmd, stdout=subprocess.DEVNULL,
                         stderr=open(logf, 'w'))
    wall = time.time() - t0
    with open(tf) as f:
        line = f.read().strip().splitlines()[-1]
    os.unlink(tf)
    e, u, s, m = line.split()
    res = {'label': a.label, 'rc': rc, 'wall_s': round(wall, 3), 'user_s': float(u), 'sys_s': float(s),
           'cpu_s': round(float(u) + float(s), 3), 'max_rss_mb': round(int(m) / 1024, 1), 'ts': int(t0)}
    for kv in a.meta:
        k, v = kv.split('=', 1)
        res[k] = int(v) if v.isdigit() else v
    if a.memmax:
        res['memmax'] = a.memmax
        res['killed'] = rc in (137, -9) or rc >= 128
    rx = re.compile(a.log_grep)
    with open(logf, errors='replace') as f:
        res['log_match_lines'] = sum(1 for ln in f if rx.search(ln))
    res['log'] = logf
    if a.input:
        size = sum(os.path.getsize(p) for p in a.input.split(','))
        res['input_mb'] = round(size / 1e6, 1)
        res['mb_per_s'] = round(size / 1e6 / wall, 2)
    if a.packets:
        res['packets'] = a.packets
        res['kpkts_per_s'] = round(a.packets / wall / 1e3, 1)
    if a.stats_json and os.path.exists(a.stats_json):
        with open(a.stats_json) as f:
            sj = json.load(f)
        for k in ('docs_built', 'docs_ok', 'docs_dup', 'docs_dead_lettered', 'bulks', 'retries',
                  'bytes_sent_uncompressed', 'bytes_sent_compressed', 'balanced', 'packets_read', 'exit_code'):
            if k in sj:
                res['ours_' + k] = sj[k]
    if use_es:
        res['es_tool_done_s'] = round(time.time() - t0, 1)
        settle(cpu_stat)
        st = index_stats(a.index_pattern)
        settle(cpu_stat)
        res.update({'es_cpu_s': round((es_cpu_usec(cpu_stat) - cpu0) / 1e6, 2),
                    'es_rx_mb': round((es_rx_bytes(net_dev) - rx0) / 1e6, 2),
                    'es_bulk_requests': node_bulk_ops() - bulk0})
        res.update({'es_' + k: v for k, v in st.items()})
    print(json.dumps(res), flush=True)
    with open(a.out, 'a') as f:
        f.write(json.dumps(res) + '\n')
    sys.exit(0)


if __name__ == '__main__':
    main()
