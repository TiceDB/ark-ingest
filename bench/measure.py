#!/usr/bin/env python3
"""Run one ingest command and measure parser and Elasticsearch cost.

Parser side (via GNU time): wall seconds, user/sys CPU seconds, peak RSS.
Elasticsearch side (ES runs in the docker container --es-container):
  - container CPU seconds consumed during the run (cgroup cpu.stat usage_usec delta)
  - bytes received by the container (eth0 rx delta = bulk traffic incl. HTTP overhead)
  - for indices matching --index-pattern: docs, store bytes, indexing time (ms), index ops
Results are appended as one JSON line to --out.

Example:
  measure.py --label arkime-mixed --index-pattern 'bencha_sessions3-*' --out results.jsonl -- \
      /home/ubuntu/arkime/capture/capture -c bench.ini -n bench -r mixed.pcap
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

ES = os.environ.get('ES', 'http://localhost:9200')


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


def index_stats(pattern):
    try:
        es(f'/{pattern}/_refresh', 'POST')
        s = es(f'/{pattern}/_stats/docs,store,indexing?expand_wildcards=all')
    except Exception:  # noqa: BLE001
        return {'docs': 0, 'store_bytes': 0, 'index_time_ms': 0, 'index_ops': 0, 'indices': 0}
    p = s['_all']['primaries']
    return {'docs': p['docs']['count'], 'store_bytes': p['store']['size_in_bytes'],
            'index_time_ms': p['indexing']['index_time_in_millis'], 'index_ops': p['indexing']['index_total'],
            'indices': len(s.get('indices', {}))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--label', required=True)
    ap.add_argument('--index-pattern', default='')
    ap.add_argument('--es-container', default='arkime-elasticsearch')
    ap.add_argument('--out', default='results.jsonl')
    ap.add_argument('--input', default='', help='input file(s) size accounting, comma separated')
    ap.add_argument('cmd', nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == '--' else a.cmd

    use_es = bool(a.index_pattern)
    if use_es:
        cpu_stat, net_dev = container_paths(a.es_container)
        cpu0, rx0 = es_cpu_usec(cpu_stat), es_rx_bytes(net_dev)
    tf = f'/tmp/measure-{os.getpid()}.time'
    t0 = time.time()
    rc = subprocess.call(['/usr/bin/time', '-f', '%e %U %S %M', '-o', tf] + cmd, stdout=subprocess.DEVNULL,
                         stderr=open(f'/tmp/measure-{os.getpid()}.log', 'w'))
    wall = time.time() - t0
    with open(tf) as f:
        line = f.read().strip().splitlines()[-1]
    e, u, s, m = line.split()
    res = {'label': a.label, 'rc': rc, 'wall_s': round(wall, 3), 'user_s': float(u), 'sys_s': float(s),
           'cpu_s': round(float(u) + float(s), 3), 'max_rss_mb': round(int(m) / 1024, 1)}
    if a.input:
        size = sum(os.path.getsize(p) for p in a.input.split(','))
        res['input_mb'] = round(size / 1e6, 1)
        res['mb_per_s'] = round(size / 1e6 / wall, 1)
    if use_es:
        st = index_stats(a.index_pattern)
        time.sleep(2)
        res.update({'es_cpu_s': round((es_cpu_usec(cpu_stat) - cpu0) / 1e6, 2),
                    'es_rx_mb': round((es_rx_bytes(net_dev) - rx0) / 1e6, 2)})
        res.update({'es_' + k: v for k, v in st.items()})
    print(json.dumps(res))
    with open(a.out, 'a') as f:
        f.write(json.dumps(res) + '\n')
    sys.exit(rc)


if __name__ == '__main__':
    main()
