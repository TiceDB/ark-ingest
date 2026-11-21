#!/usr/bin/env python3
"""PLAN Phase 7 DoD scale run on kind: 200 interfaces with hourly-style files found by the path
scanner, two KEDA-scaled worker classes, random worker pod kills, a scale-to-zero period of the small
class and a stock viewer, compared with a local single-process reference.

  scaletest.py data            generate the inputs (/var/tmp/ark-scale/data, ~250 MB)
  scaletest.py up              db.pl init of the ES prefix + deploy/kind/up.sh (KEDA, viewer, 2 classes)
  scaletest.py run             the test (needs `up`); timings and pod counts -> /var/tmp/ark-scale/result.json
  scaletest.py down            delete the cluster, the ES prefixes and the data

Environment: ES_URL (from the host, default http://localhost:9201: use a throw-away ES, not a production
one), ES_POD_URL (as seen from pods, default http://<kind gateway>:<port of ES_URL>), IMAGE_TAG (dev).

Phases of `run`:
  1. phase 1: 100 `small` (s000..s099) + 100 `standard` (t000..t099) interfaces, 2 hourly files each,
     copied into /data/incoming/<if>/ (scanner registration, no manifest); 6 random worker pods are
     force-deleted (no grace) while leases run. Streams finalize by max-wait (90 s).
  2. idle: no new files -> `worker-small` scales to 0 (KEDA cooldown) after the finalize leases.
  3. phase 2: one more file for each small interface -> small scales 0 -> N again, drains, finalizes,
     scales back to 0.
  Checks: every ledger row done, no dead letters / done_with_errors, per interface the ES documents
  equal (content multiset, ids unique) a local `ark-ingest worker` run of the same files with the same
  batch boundaries, and the stock viewer returns the sessions (and a pcap) of sampled interfaces.
"""
import glob, json, os, random, subprocess, sys, threading, time
import requests
from requests.auth import HTTPDigestAuth

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
ES = os.environ.setdefault('ES_URL', 'http://localhost:9201')
sys.path.insert(0, HERE)
import wtest as W  # noqa: E402

WORK = os.environ.get('SCALE_DIR', '/var/tmp/ark-scale')
DATA = f'{WORK}/data'
KDATA = os.environ.get('ARK_KIND_DATA', '/var/lib/ark-kind/data')
NS, CTX = 'ark', 'kind-ark'
KUBE = os.path.expanduser('~/.kube/kind-ark.yaml')
PREFIX = 'wkscale'
N_SMALL = N_STD = 100
SMALL = [f's{i:03d}' for i in range(N_SMALL)]
STD = [f't{i:03d}' for i in range(N_STD)]
MIXED = '/home/ubuntu/bench-data/mixed.pcap'
FILE_KB = 500  # per hourly file
MAXWAIT = 90


def k(*a):
    return subprocess.run(['kubectl', '--kubeconfig', KUBE, '--context', CTX, '-n', NS, *a], text=True, capture_output=True)


def files_of(iface):
    return sorted(glob.glob(f'{DATA}/{iface}/*.pcap'))


def cmd_data():
    """One streaming pass over mixed.pcap: interface n gets the n-th 1 MB of the capture as two
    0.5 MB hourly files (distinct content: the ledger dedups by fingerprint); phase 2 (small class
    only): consecutive 0.5 MB slices starting at 250 MB (later packet times)."""
    import struct
    out = []  # (start_byte, end_byte, path)
    for n, iface in enumerate(SMALL + STD):
        for j in range(2):
            out.append((n * 1_000_000 + j * 500_000, n * 1_000_000 + (j + 1) * 500_000, f'{DATA}/{iface}/20261121-{10 + j:02d}00.pcap'))
    for n, iface in enumerate(SMALL):
        out.append((250_000_000 + n * 500_000, 250_000_000 + (n + 1) * 500_000, f'{DATA}/phase2/{iface}/20261121-1500.pcap'))
    if all(os.path.exists(p) for _, _, p in out):
        W.log('data: present')
        return
    with open(MIXED, 'rb') as f:
        hdr = f.read(24)
        assert struct.unpack('<I', hdr[:4])[0] == 0xa1b2c3d4
        pos, i, cur, last_ts = 0, 0, None, 0
        while i < len(out):
            rh = f.read(16)
            if len(rh) < 16:
                break
            s_, us, cl, ol = struct.unpack('<IIII', rh)
            body = f.read(cl)
            assert s_ * 1_000_000 + us >= last_ts, 'mixed.pcap must be time ordered'
            last_ts = s_ * 1_000_000 + us
            while i < len(out) and pos >= out[i][1]:
                cur.close()
                cur, i = None, i + 1
            if i < len(out) and pos >= out[i][0]:
                if cur is None:
                    os.makedirs(os.path.dirname(out[i][2]), exist_ok=True)
                    cur = open(out[i][2], 'wb')
                    cur.write(hdr)
                cur.write(rh + body)
            pos += 16 + cl
        if cur:
            cur.close()
    tot = sum(os.path.getsize(p) for _, _, p in out)
    W.log(f'data: {len(out)} files, {tot / 1e6:.0f} MB')


def values_file():
    ifs = {i: {'class': 'small'} for i in SMALL}
    ifs.update({i: {'class': 'standard'} for i in STD})
    v = {
        'elasticsearch': {'prefix': f'{PREFIX}_'},
        'coordinator': {'config': {
            'interfaces': ifs,
            'leases': {'ttlSeconds': 30, 'allowLowerClasses': False},
            'maxWait': {'defaultSeconds': MAXWAIT, 'minSeconds': 30, 'checkIntervalSeconds': 5},
            'scanner': {'enabled': True, 'scanIntervalSeconds': 10, 'readyQuietSeconds': 3},
        }},
        'worker': {
            'terminationGracePeriodSeconds': 30,
            'classes': {
                'small': {'streamsPerWorker': 8, 'resources': {'requests': {'cpu': '20m', 'memory': '64Mi'},
                                                               'limits': {'cpu': '500m', 'memory': '384Mi'}},
                          'keda': {'minReplicaCount': 0, 'maxReplicaCount': 3, 'targetBytesPerReplica': '40Mi'}},
                'standard': {'streamsPerWorker': 4, 'resources': {'requests': {'cpu': '20m', 'memory': '64Mi'},
                                                                  'limits': {'cpu': '1', 'memory': '512Mi'}},
                             'keda': {'minReplicaCount': 1, 'maxReplicaCount': 2, 'targetBytesPerReplica': '40Mi'}},
            },
        },
        'keda': {'advanced': {'horizontalPodAutoscalerConfig': {'behavior': {'scaleDown': {
            'stabilizationWindowSeconds': 30, 'policies': [{'type': 'Pods', 'value': 2, 'periodSeconds': 30}]}}}}},
    }
    p = f'{WORK}/values-scale.json'
    os.makedirs(WORK, exist_ok=True)
    json.dump(v, open(p, 'w'))
    return p


def es_pod_url():
    if os.environ.get('ES_POD_URL'):
        return os.environ['ES_POD_URL']
    gw = subprocess.run(['sudo', 'docker', 'network', 'inspect', 'kind', '-f', '{{range .IPAM.Config}}{{.Gateway}} {{end}}'],
                        capture_output=True, text=True).stdout.split()
    gw = [g for g in gw if g.count('.') == 3][0]
    return f'http://{gw}:{ES.rsplit(":", 1)[1].rstrip("/")}'


def cmd_up():
    W.es_prefix_init(PREFIX)
    subprocess.run(['sudo', 'rm', '-rf', f'{KDATA}/incoming', f'{KDATA}/arkime'], check=True)
    subprocess.run(['sudo', 'docker', 'network', 'create', 'kind'], capture_output=True)  # for the gateway lookup
    env = dict(os.environ, WITH_KEDA='1', WITH_VIEWER='1', SKIP_VERIFY='1', KEDA_COOLDOWN='60',
               ES_URL=es_pod_url(), EXTRA_HELM_ARGS=f'-f {values_file()}')
    subprocess.run([f'{REPO}/deploy/kind/up.sh'], env=env, check=True)


def cmd_down():
    subprocess.run([f'{REPO}/deploy/kind/down.sh'], check=False)
    W.es_prefix_delete(PREFIX)
    W.es_prefix_delete(PREFIX + 'ref')
    subprocess.run(['sudo', 'rm', '-rf', WORK], check=False)


class PodWatch(threading.Thread):
    """Samples ready/desired replicas per class every 3 s."""

    def __init__(self):
        super().__init__(daemon=True)
        self.samples, self.stop = [], False

    def counts(self):
        out = {}
        r = k('get', 'deploy', '-l', 'app.kubernetes.io/component=worker', '-o', 'json')
        for d in json.loads(r.stdout or '{"items":[]}')['items']:
            cl = d['metadata']['labels'].get('ark-ingest/class')
            out[cl] = (d['spec'].get('replicas', 0), d['status'].get('readyReplicas', 0) or 0)
        return out

    def run(self):
        while not self.stop:
            try:
                self.samples.append((time.time(), self.counts()))
            except Exception:
                pass
            time.sleep(3)


def place(iface, path, name):
    dst = f'{KDATA}/incoming/{iface}'
    subprocess.run(['sudo', 'install', '-d', '-o', '10001', '-g', '10001', dst], check=True)
    # copy under a name the scanner ignores, then rename (atomic arrival like a producer would do)
    subprocess.run(['sudo', 'install', '-o', '10001', '-g', '10001', '-m', '644', path, f'{dst}/.{name}.part'], check=True)
    subprocess.run(['sudo', 'mv', f'{dst}/.{name}.part', f'{dst}/{name}'], check=True)


def wait(cond, timeout, what, every=3):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = cond()
        if v:
            return time.time() - t0
        time.sleep(every)
    raise RuntimeError(f'timeout waiting for {what}')


def reference(cfg):
    """Local single-process run with the same batch boundaries: phase-1 files (final), then the
    phase-2 file of small interfaces as a new stream (final)."""
    ref = W.Env('scaleref', PREFIX + 'ref', base_ini=cfg)
    try:
        t0 = time.time()
        for iface in SMALL + STD:
            fs = files_of(iface)
            for j, p in enumerate(fs):
                ref.submit(iface, p, final=j == len(fs) - 1)
        ref.start_worker('ref', streams=4)
        ref.wait_idle(SMALL + STD, timeout=3600)
        for iface in SMALL:
            ref.submit(iface, f'{DATA}/phase2/{iface}/20261121-1500.pcap', final=True)
        ref.wait_idle(SMALL + STD, timeout=3600)
        ref.kill('ref', 15)
        W.log(f'reference: {time.time() - t0:.0f}s')
        want = {}
        for s in W.es_docs(PREFIX + 'ref').values():
            want.setdefault(s['node'], []).append(s)
        want = {node: content_hashes(docs) for node, docs in want.items()}
        json.dump(want, open(f'{WORK}/reference.json', 'w'))
        return want
    finally:
        ref.cleanup()


def content_hashes(docs):
    import hashlib
    return sorted(hashlib.sha1(x.encode()).hexdigest() for x in W.norm_content(dict(enumerate(docs))))


def cached_reference(cfg):
    if os.path.exists(f'{WORK}/reference.json'):
        return json.load(open(f'{WORK}/reference.json'))
    return reference(cfg)


def checks(url, n, want, res, get, files, rnd):
    ok = True
    fl = files()
    bad = [(f['file_id'], f['interface'], f['status'], f.get('error')) for f in fl if f['status'] not in ('done', 'skipped_duplicate')]
    ok &= W.check('scale/ledger', not bad and len(fl) == n + len(SMALL), f'{len(fl)} files, bad={bad[:5]}')
    dl = k('exec', 'deploy/ark-pg', '--', 'psql', '-U', 'arkingest', '-d', 'arkingest', '-Atc',
           'SELECT count(*), COALESCE(sum(count),0) FROM deadletters').stdout.strip()
    ok &= W.check('scale/deadletters', dl == '0|0', f'deadletters rows|docs = {dl}')
    got = W.es_docs(PREFIX)  # asserts no _id in two indices
    lost = extra = 0
    per_if = {}
    for iface in SMALL + STD:
        node = f'if-{iface}'
        a = want.get(node, [])
        b = content_hashes([s for s in got.values() if s['node'] == node])
        x, y = W.diff_multisets(a, b, n=1)
        lost, extra = lost + x, extra + y
        per_if[node] = len(b)
    ids_ok = len(got) == sum(per_if.values())
    ok &= W.check('scale/docs', lost == 0 and extra == 0 and ids_ok,
                  f'docs={len(got)} reference={res["reference_docs"]} lost={lost} extra={extra}')
    res['docs'] = len(got)
    # viewer
    vport = W.free_port()
    vpf = subprocess.Popen(['kubectl', '--kubeconfig', KUBE, '--context', CTX, '-n', NS, 'port-forward', 'svc/ark-ingest-viewer',
                            f'{vport}:8005'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait(lambda: subprocess.run(['curl', '-s', '-o', '/dev/null', f'http://127.0.0.1:{vport}/'], capture_output=True).returncode == 0,
         120, 'viewer port-forward', every=1)
    try:
        vok = 0
        sample = rnd.sample(SMALL, 5) + rnd.sample(STD, 5)
        for iface in sample:
            r = requests.get(f'http://127.0.0.1:{vport}/api/sessions', params={'date': -1, 'length': 1, 'expression': f'node == if-{iface}'},
                             auth=HTTPDigestAuth('admin', 'admin'), timeout=60)
            j = r.json()
            good = r.ok and j.get('recordsFiltered') == per_if[f'if-{iface}']
            if good and j.get('data'):
                pr = requests.get(f'http://127.0.0.1:{vport}/api/sessions/pcap/sessions.pcap', params={'ids': j['data'][0]['id'], 'date': -1},
                                  auth=HTTPDigestAuth('admin', 'admin'), timeout=60)
                good = pr.ok and len(pr.content) > 40
            vok += good
        ok &= W.check('scale/viewer', vok == len(sample), f'{vok}/{len(sample)} sampled interfaces: session count + pcap OK')
    finally:
        vpf.terminate()
    logs = k('logs', '-l', 'app.kubernetes.io/component=worker', '--tail=-1', '--prefix', '--max-log-requests', '10').stdout
    res['worker_log'] = {'restored': logs.count('restored'), 'batch_complete': logs.count('batch complete'), 'fenced': logs.count('fenced')}
    return ok


def cmd_check():
    """Only the final checks, against the running cluster (e.g. after the runner was interrupted)."""
    cfg = k('get', 'cm', 'ark-ingest-ingest', '-o', 'jsonpath={.data.config\\.ini}').stdout
    cfg = '\n'.join(l for l in cfg.splitlines() if not l.startswith(('elasticsearch=', 'prefix=', 'pcapDir=', 'deadLetterDir=')))
    want = cached_reference(cfg)
    res = {'reference_docs': sum(len(v) for v in want.values())}
    cport = W.free_port()
    cpf = subprocess.Popen(['kubectl', '--kubeconfig', KUBE, '--context', CTX, '-n', NS, 'port-forward', 'svc/ark-ingest-coordinator',
                            f'{cport}:8090'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f'http://127.0.0.1:{cport}'
    try:
        wait(lambda: subprocess.run(['curl', '-sf', '-o', '/dev/null', f'{url}/healthz'], capture_output=True).returncode == 0, 120, 'pf', every=1)
        get = lambda path, key=None: requests.get(f'{url}{path}', timeout=60).json()[key] if key else requests.get(f'{url}{path}', timeout=60).json()
        files = lambda: get('/v1/files?limit=10000', 'files')
        ok = checks(url, 2 * len(SMALL + STD), want, res, get, files, random.Random(5))
    finally:
        cpf.terminate()
    W.log('check result:', json.dumps(res)[:2000])
    sys.exit(0 if ok else 1)


def cmd_run():
    res = {'interfaces': len(SMALL + STD), 'events': []}
    ev = lambda name, **kw: (res['events'].append(dict(name=name, t=round(time.time() - T0, 1), **kw)), W.log(name, kw))
    cfg = k('get', 'cm', 'ark-ingest-ingest', '-o', 'jsonpath={.data.config\\.ini}').stdout
    cfg = '\n'.join(l for l in cfg.splitlines() if not l.startswith(('elasticsearch=', 'prefix=', 'pcapDir=', 'deadLetterDir=')))
    if os.path.exists(f'{WORK}/reference.json'):
        os.remove(f'{WORK}/reference.json')
    want = reference(cfg)
    res['reference_docs'] = sum(len(v) for v in want.values())
    cport = W.free_port()
    cpf = subprocess.Popen(['kubectl', '--kubeconfig', KUBE, '--context', CTX, '-n', NS, 'port-forward', 'svc/ark-ingest-coordinator',
                            f'{cport}:8090'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f'http://127.0.0.1:{cport}'
    wait(lambda: subprocess.run(['curl', '-sf', '-o', '/dev/null', f'{url}/healthz'], capture_output=True).returncode == 0,
         120, 'coordinator port-forward', every=1)
    pods = PodWatch()
    global T0
    T0 = time.time()
    pods.start()
    ok = True
    try:
        def get(path, key=None):
            for _ in range(60):  # the coordinator may answer 5xx while Postgres is briefly unreachable
                try:
                    r = requests.get(f'{url}{path}', timeout=60)
                    if r.ok:
                        return r.json()[key] if key else r.json()
                    W.log('coordinator', r.status_code, r.text[:200])
                except requests.RequestException as e:
                    W.log('coordinator', e)
                time.sleep(5)
            raise RuntimeError(f'coordinator {path} keeps failing')
        st = lambda: get('/v1/status')
        files = lambda: get('/v1/files?limit=10000', 'files')

        def streams_idle(ifaces):
            js = get('/v1/interfaces', 'interfaces')
            m = {i['id']: i['stream'] for i in js}
            return all(m.get(i, {}).get('state') == 'finalized' and not m[i].get('lease_owner')
                       and not m[i].get('finalize_requested') and m[i].get('backlog_files') == 0 for i in ifaces)

        # ---- phase 1
        ev('phase1 start', small=pods.counts().get('small'), standard=pods.counts().get('standard'))
        n = 0
        for iface in SMALL + STD:
            for p in files_of(iface):
                place(iface, p, os.path.basename(p))
                n += 1
        ev('phase1 files placed', files=n)
        # random force-kills of worker pods (both classes) while the scanner registers and workers ingest
        kills = []
        rnd = random.Random(11)
        time.sleep(15)
        while len(kills) < 6:
            s = st()
            busy = sum(v['files'] for v in s['backlog'].values())
            registered = sum(v['files'] for v in s['files_by_status'].values())
            if busy == 0 and registered >= n:
                break
            cand = [l.split()[0] for l in k('get', 'pod', '-l', 'app.kubernetes.io/component=worker', '--no-headers',
                                             '--field-selector=status.phase=Running').stdout.splitlines()]
            if cand:
                v = rnd.choice(cand)
                k('delete', 'pod', v, '--grace-period=0', '--force')
                kills.append(v)
                ev('killed pod', pod=v, backlog_files=busy, registered=registered)
            time.sleep(rnd.uniform(4, 10))
        wait(lambda: len([f for f in files() if f['status'] != 'skipped_duplicate']) >= n, 600, 'registration')
        ev('phase1 registered')
        res['kills'] = kills
        dt = wait(lambda: all(f['status'] in ('done', 'skipped_duplicate') for f in files()), 3600, 'phase1 files done')
        ev('phase1 files done')
        wait(lambda: streams_idle(SMALL + STD), 1800, 'phase1 finalized')
        ev('phase1 finalized (max-wait)')
        # ---- idle: small scales to zero
        wait(lambda: pods.counts().get('small', (1, 1))[0] == 0 and pods.counts().get('small', (1, 1))[1] == 0, 900, 'small -> 0')
        ev('small scaled to 0', standard=pods.counts().get('standard'))
        time.sleep(30)
        # ---- phase 2: new files for the small class
        for iface in SMALL:
            place(iface, f'{DATA}/phase2/{iface}/20261121-1500.pcap', '20261121-1500.pcap')
        ev('phase2 files placed', files=len(SMALL))
        wait(lambda: pods.counts().get('small', (0, 0))[1] >= 1, 600, 'small 0 -> 1')
        ev('small scaled up', small=pods.counts().get('small'))
        wait(lambda: len([f for f in files() if f['status'] != 'skipped_duplicate']) >= n + len(SMALL)
             and all(f['status'] in ('done', 'skipped_duplicate') for f in files()), 1800, 'phase2 done')
        ev('phase2 files done')
        wait(lambda: streams_idle(SMALL + STD), 1800, 'phase2 finalized')
        ev('phase2 finalized')
        wait(lambda: pods.counts().get('small', (1, 1))[0] == 0, 900, 'small -> 0 again')
        ev('small scaled to 0 again')
        ok &= checks(url, n, want, res, get, files, rnd)
    finally:
        pods.stop = True
        cpf.terminate()
        mx = {}
        for _, c in pods.samples:
            for cl, (d, r) in c.items():
                mx[cl] = max(mx.get(cl, 0), r)
        res['max_ready_replicas'] = mx
        res['pod_timeline'] = [(round(t - T0), c) for t, c in pods.samples[::5]]
        res['ok'] = ok
        json.dump(res, open(f'{WORK}/result.json', 'w'), indent=1)
        W.log('result:', json.dumps({x: res.get(x) for x in ('events', 'max_ready_replicas', 'docs', 'reference_docs', 'kills', 'worker_log')})[:3000])
    sys.exit(0 if ok else 1)


T0 = time.time()

if __name__ == '__main__':
    {'data': cmd_data, 'up': cmd_up, 'run': cmd_run, 'check': cmd_check, 'down': cmd_down}[sys.argv[1]]()
