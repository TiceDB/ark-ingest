#!/usr/bin/env python3
"""Phase 7 check on kind: 20 interfaces x 3 hourly files through the real worker pods, one worker pod
killed mid-run, then: every file done, every stream finalized, ES sessions identical to a single local
worker run of the unsplit files, and the stock viewer returns the sessions.

  ES prefix: wkkind (init with db.pl first). Cluster: deploy/kind/up.sh with
  EXTRA_HELM_ARGS="--set elasticsearch.prefix=wkkind_ --set coordinator.config.scanner.enabled=false ..."
"""
import glob, os, random, shutil, subprocess, sys, time
import requests
from requests.auth import HTTPDigestAuth
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wtest as W

NS = os.environ.get('NAMESPACE', 'ark')
CTX = f"kind-{os.environ.get('CLUSTER', 'ark')}"
DATA = os.environ.get('ARK_KIND_DATA', '/var/lib/ark-kind/data')
KUBE = os.path.expanduser('~/.kube/kind-ark.yaml')
PREFIX = 'wkkind'
TAG = os.environ.get('KIND_TAG', 'q')


def k(*a, **kw):
    return subprocess.run(['kubectl', '--kubeconfig', KUBE, '--context', CTX, '-n', NS, *a], text=True, capture_output=True, **kw)


def pf(target, local, remote):
    p = subprocess.Popen(['kubectl', '--kubeconfig', KUBE, '--context', CTX, '-n', NS, 'port-forward', target, f'{local}:{remote}'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    return p


def main():
    n_if, files_per = 20, 3
    d = f'{W.DATA}/kind-{TAG}'  # content differs per tag (the ledger dedups globally)
    base_mb = 120 * (ord(TAG) - ord('q')) % 360
    os.makedirs(d, exist_ok=True)
    ifs = []
    for i in range(n_if):
        src = f'{d}/if{i:02d}.pcap'
        if not os.path.exists(src):
            W.sh(sys.executable, W.MK, 'slice', '/home/ubuntu/bench-data/mixed.pcap', src, '6', str(base_mb + i * 6))
            W.sh(sys.executable, W.MK, 'split', src, f'{d}/if{i:02d}-p', str(files_per))
        ifs.append((f'{TAG}{i:02d}', src, sorted(glob.glob(f'{d}/if{i:02d}-p*.pcap'))))
    # ground truth: one local worker with the cluster's worker config, unsplit files
    cfg = k('exec', 'deploy/ark-ingest-worker-standard', '--', 'sh', '-c', 'cat $ARK_CONFIG').stdout
    cfg = '\n'.join(l for l in cfg.splitlines() if not l.startswith(('elasticsearch=', 'prefix=', 'pcapDir=', 'deadLetterDir=')))
    ref = W.Env('kindref', 'wkkref', base_ini=cfg)
    try:
        for name, src, _ in ifs:
            ref.submit(name, src, final=True)
        ref.start_worker('ref', streams=4)
        ref.wait_idle([n for n, _, _ in ifs], timeout=900)
        want = {}
        for s in W.es_docs('wkkref').values():
            want.setdefault(s['node'], {})[len(want.get(s['node'], {}))] = s
    finally:
        ref.cleanup()
    cport = W.free_port()
    cpf = pf('svc/ark-ingest-coordinator', cport, 8090)
    url = f'http://127.0.0.1:{cport}'
    ok = True
    try:
        for name, _, parts in ifs:
            dst = f'{DATA}/incoming/{name}'
            subprocess.run(['sudo', 'install', '-d', '-o', '10001', '-g', '10001', dst], check=True)
            for h, p in enumerate(parts):
                target = f'{dst}/2026112{h}-{h:02d}00.pcap'
                subprocess.run(['sudo', 'install', '-o', '10001', '-g', '10001', '-m', '644', p, target], check=True)
                r = requests.post(f'{url}/v1/files', json={'interface': name, 'path': f'/data/incoming/{name}/{os.path.basename(target)}',
                                                           'final': h == len(parts) - 1})
                assert r.status_code in (200, 201), r.text
        W.log('kind: 60 files registered')
        victim, t0 = None, time.time()
        while victim is None and time.time() - t0 < 120:
            pods = [l.split()[0] for l in k('get', 'pod', '-l', 'ark-ingest/class=standard', '--no-headers').stdout.splitlines()]
            for p in pods:
                lg = k('logs', p).stdout
                last = lg.rsplit(f'INFO - lease {TAG}', 1)
                if len(last) == 2 and 'batch complete' not in last[1]:
                    victim = p  # inside a lease of this run
                    break
            time.sleep(0.2)
        W.log(f'kind: killing {victim} (force, no grace)')
        k('delete', 'pod', victim, '--grace-period=0', '--force')
        t0 = time.time()
        while time.time() - t0 < 1800:
            files = requests.get(f'{url}/v1/files?limit=10000').json()['files']
            names = {n for n, _, _ in ifs}
            mine = [f for f in files if f['interface'] in names and f['status'] != 'skipped_duplicate']
            ifaces = [requests.get(f'{url}/v1/interfaces/{n}').json().get('stream', {}) for n, _, _ in ifs]
            if all(f['status'] == 'done' for f in mine) and len(mine) == n_if * files_per and \
                    all(s.get('state') == 'finalized' and not s.get('lease_owner') for s in ifaces):
                break
            time.sleep(5)
        W.log(f'kind: idle after {time.time() - t0:.0f}s')
        files = requests.get(f'{url}/v1/files?limit=10000').json()['files']
        bad = [(f['file_id'], f['interface'], f['status']) for f in files if f['interface'] in {n for n, _, _ in ifs} and f['status'] not in ('done', 'skipped_duplicate')]
        ok &= W.check('kind/ledger', not bad, f'{len(files)} files, bad={bad}')
        got = W.es_docs(PREFIX)
        lost = extra = 0
        for name, _, _ in ifs:
            node = f'if-{name}'
            a = W.norm_content(want.get(node, {}))
            b = W.norm_content({i: s for i, s in got.items() if s['node'] == node})
            x, y = W.diff_multisets(a, b, n=1)
            lost, extra = lost + x, extra + y
        ok &= W.check('kind/sessions', lost == 0 and extra == 0, f'docs={len(got)} want={sum(len(v) for v in want.values())} lost={lost} extra={extra}')
        # viewer: sessions visible through the stock viewer API
        vport = W.free_port()
        vpf = pf('svc/ark-ingest-viewer', vport, 8005)
        try:
            r = requests.get(f'http://127.0.0.1:{vport}/api/sessions', params={'date': -1, 'length': 1, 'expression': f'node == if-{TAG}00'},
                             auth=HTTPDigestAuth('admin', 'admin'), timeout=60)
            j = r.json()
            n00 = sum(1 for s in got.values() if s['node'] == f'if-{TAG}00')
            ok &= W.check('kind/viewer', r.ok and j.get('recordsFiltered') == n00, f'viewer recordsFiltered={j.get("recordsFiltered")} es={n00}')
            sid = j['data'][0]['id'] if j.get('data') else None
            if sid:
                pr = requests.get(f'http://127.0.0.1:{vport}/api/sessions/pcap/sessions.pcap', params={'ids': sid, 'date': -1},
                                  auth=HTTPDigestAuth('admin', 'admin'), timeout=60)
                ok &= W.check('kind/viewer-pcap', pr.ok and len(pr.content) > 24, f'pcap bytes={len(pr.content)}')
        finally:
            vpf.terminate()
        logs = k('logs', '-l', 'app.kubernetes.io/component=worker', '--tail=-1', '--prefix').stdout
        W.log('kind: worker log summary: restored=%d completed=%d fenced=%d' % (logs.count('restored'), logs.count('batch complete'), logs.count('fenced')))
        ok &= W.check('kind/killed-mid-lease', victim is not None, f'victim={victim}')
    finally:
        cpf.terminate()
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
