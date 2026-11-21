#!/usr/bin/env python3
"""Minimal coordinator worker for the e2e harness: lease streams, run ark-ingest for each lease with
the leased node and index group, report the files done. Stops when no lease is granted.

  lease-worker.py --coordinator http://127.0.0.1:8391 --cmd '<ark-ingest> -c cfg {node} {group} {rfiles}'

`{node}` -> `-n <node>`, `{group}` -> `--index-group <group_no>` (empty in shared mode),
`{rfiles}` -> `-r <path>` for every leased file.
"""
import argparse
import json
import shlex
import subprocess
import sys
import urllib.request


def call(base, path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method='POST',
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=60) as r:
        t = r.read()
        return json.loads(t) if t else {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--coordinator', required=True)
    ap.add_argument('--cmd', required=True)
    ap.add_argument('--worker-id', default='e2e-worker')
    ap.add_argument('--class', dest='klass', default='standard')
    a = ap.parse_args()
    base = a.coordinator.rstrip('/')
    rc = 0
    while True:
        leases = call(base, '/v1/lease', {'worker_id': a.worker_id, 'class': a.klass, 'capacity': 1})
        leases = leases.get('leases', leases) if isinstance(leases, dict) else leases
        if not leases:
            return rc
        for l in leases:
            group = f"--index-group {l['group_no']}" if l.get('group_no') is not None else ''
            rfiles = ' '.join(f'-r {shlex.quote(f["path"])}' for f in l['files'])
            cmd = a.cmd.replace('{node}', f"-n {shlex.quote(l['node'])}").replace('{group}', group) \
                .replace('{rfiles}', rfiles)
            print(f"lease {l['stream']} node={l['node']} group={l.get('group_no')} "
                  f"index_prefix={l['sessions_index_prefix']} files={len(l['files'])}: {cmd}", flush=True)
            ok = subprocess.call(cmd, shell=True) == 0 if l['files'] else True
            rc |= 0 if ok else 1
            st = 'done' if ok else 'failed'
            call(base, f"/v1/lease/{l['stream']}/complete",
                 {'gen': l['gen'], 'worker_id': a.worker_id, 'state': 'waiting',
                  'files': [{'file_id': f['file_id'], 'status': st} for f in l['files']]})


if __name__ == '__main__':
    sys.exit(main())
