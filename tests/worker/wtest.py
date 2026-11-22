#!/usr/bin/env python3
"""Worker integration tests (PLAN §5 Phase 6 DoD) against the local Postgres + ES with a real
coordinator and `ark-ingest worker` processes.

  wtest.py [--keep] [--only split,chaos,...] [--kills N]

Every test uses its own Postgres schema (wk_<name>) and its own ES prefix (initialised with db.pl,
deleted by exact index name afterwards unless --keep). Data and logs: /var/tmp/ark-wtest/.

The pg* tests (pgsplit, pgpart, pgchaos) run the Arkime 7 layout: the cluster db (files, stats, dstats,
fields, sequence) in Postgres (PG_CLUSTER_URL, tables <prefix>_*, dropped afterwards), the sessions in ES
initialised with the dev7 db.pl (ARKIME7_DIR, schema 90), inputs partly multi-section pcapng kept in place
with one files doc per section.
"""
import argparse, glob, hashlib, json, os, random, shutil, signal, socket, subprocess, sys, time
import requests

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.environ.get('ARK_INGEST', f'{REPO}/target/release/ark-ingest')
COORD = os.environ.get('ARK_COORDINATOR', f'{REPO}/crates/coordinator/target/release/ark-coordinator')
ES = os.environ.get('ES_URL', 'http://localhost:9200')
PG = os.environ.get('PG_URL', 'postgres://arkingest:arkingest@localhost/arkingest')
ARKIME = os.environ.get('ARKIME_DIR', '/home/ubuntu/arkime')
ARKIME7 = os.environ.get('ARKIME7_DIR', '/home/ubuntu/arkime-dev7')
PG_CLUSTER = os.environ.get('PG_CLUSTER_URL', PG)
WORK = os.environ.get('WTEST_DIR', '/var/tmp/ark-wtest')
DATA = f'{WORK}/data'
MK = f'{REPO}/tests/worker/mkdata.py'
KEEP = False
RESULTS = {}


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


# ----------------------------------------------------------------------------------- ES

def es_prefix_init(prefix, arkime=None):
    """db.pl init for <prefix>_ (wipes that prefix only)."""
    es_prefix_delete(prefix)
    for attempt in range(4):
        r = subprocess.run(f'cd {arkime or ARKIME}/db && echo INIT | perl db.pl --prefix {prefix} {ES} init', shell=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode == 0:
            return
        log(f'db.pl init {prefix} failed (attempt {attempt}): {r.stdout[-300:]}')
        time.sleep(3)
    raise RuntimeError(f'db.pl init {prefix} failed')


def es_prefix_delete(prefix):
    assert prefix.isalnum() and prefix.islower()
    r = requests.get(f'{ES}/_cat/indices/{prefix}_*?h=index&expand_wildcards=all')
    for idx in r.text.split():
        if idx.startswith(prefix + '_'):
            requests.delete(f'{ES}/{idx}')
    r = requests.get(f'{ES}/_cat/templates/{prefix}_*?h=name')
    for t in r.text.split():
        if t.startswith(prefix + '_'):
            if requests.delete(f'{ES}/_index_template/{t}').status_code != 200:
                requests.delete(f'{ES}/_template/{t}')


def es_docs(prefix, node=None):
    """All session docs: {_id: _source} (search_after on _id, checked against the total)."""
    requests.post(f'{ES}/{prefix}_sessions3-*/_refresh')
    for attempt in range(12):
        q = {'query': {'term': {'node': node}}} if node else {'query': {'match_all': {}}}
        c = requests.post(f'{ES}/{prefix}_sessions3-*/_count', json=q).json()
        if 'count' not in c:
            log('es_docs count error', str(c)[:200])
            time.sleep(3)
            continue
        total = c['count']
        out = {}
        dup = None
        r = requests.post(f'{ES}/{prefix}_sessions3-*/_search?scroll=2m', json=dict(q, size=2000, sort=['_doc'])).json()
        while True:
            hits = r.get('hits', {}).get('hits', [])
            if not hits:
                if 'error' in r:
                    log('es_docs error', str(r)[:300])
                break
            for h in hits:
                if h['_id'] in out:
                    dup = h['_id']
                out[h['_id']] = h['_source']
            sid = r['_scroll_id']
            r = requests.post(f'{ES}/_search/scroll', json={'scroll': '2m', 'scroll_id': sid}).json()
            if 'error' in r:
                requests.delete(f'{ES}/_search/scroll', json={'scroll_id': sid})
        if r.get('_scroll_id'):
            requests.delete(f'{ES}/_search/scroll', json={'scroll_id': r['_scroll_id']})
        assert dup is None, f'duplicate _id {dup} in two indices'
        if len(out) == total:
            return out
        log(f'es_docs {prefix} {node}: got {len(out)} of {total}, retrying')
        time.sleep(5)
    raise RuntimeError('es_docs incomplete')


def es_files(prefix):
    requests.post(f'{ES}/{prefix}_files/_refresh')
    r = requests.post(f'{ES}/{prefix}_files/_search', json={'size': 10000}).json()
    return {(h['_source']['node'], h['_source']['num']): h['_source'] for h in r.get('hits', {}).get('hits', [])}


# ------------------------------------------------------------------- Postgres cluster db

def pg_q(sql):
    return subprocess.run(['psql', PG_CLUSTER, '-qAt', '-c', sql], check=True, stdout=subprocess.PIPE, text=True).stdout


def pg_cluster_drop(prefix):
    assert prefix.isalnum()
    for t in pg_q(f"SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND left(tablename, {len(prefix) + 1}) = '{prefix}_'").split():
        pg_q(f'DROP TABLE IF EXISTS "{t}"')


def pg_files(prefix):
    """(node, num) -> files doc; a pcapng section's name gets '#<first IDB offset>' (section identity)."""
    out = {}
    for line in pg_q(f'SELECT doc::text FROM {prefix}_files').splitlines():
        d = json.loads(line)
        out[(d['node'], d['num'])] = d
    return out


def section_named(files):
    out = {}
    for k, d in files.items():
        d = dict(d)
        if d.get('interfaceOffsets'):
            d['name'] = f"{d['name']}#{d['interfaceOffsets'][0]}"
        out[k] = d
    return out


def pg_sequences(prefix):
    return {l.split('|')[0]: int(l.split('|')[1]) for l in pg_q(f"SELECT id, doc->>'seq' FROM {prefix}_sequence").splitlines()}


def norm_files(files):
    """Files docs without the numbers and wall-clock times: sorted canonical JSON."""
    out = []
    for d in files.values():
        d = dict(d)
        for k in ('num', 'startTimestamp', 'finishTimestamp'):
            d.pop(k, None)
        out.append(json.dumps(d, sort_keys=True))
    return sorted(out)


def pg_consistency(env, prefix, sections):
    """The Postgres files docs and sequence against the ledger, the input files and the sessions:
    every leased file has its files docs (one per pcapng section, `sections` of them), closed, with the
    ledger's number on the first; per-file packets add up; numbers are unique and below the node's
    sequence; every session's fileId has a files doc and its first packet position is a packet block
    inside that doc's section. Returns a list of problems."""
    import struct
    bad = []
    files = pg_files(prefix)
    seqs = pg_sequences(prefix)
    by_name = {}
    for (node, num), d in files.items():
        by_name.setdefault((node, d['name']), []).append(d)
        if 'finishTimestamp' not in d:
            bad.append(f'{node}-{num} not closed')
        if num > seqs.get(f'fn-{node}', 0):
            bad.append(f'{node}-{num} above sequence {seqs.get(f"fn-{node}")}')
    for f in env.files():
        if f['status'] != 'done':
            continue
        docs = [d for (n, name), ds in by_name.items() if name == f['path'] for d in ds]
        want = sections if f['path'].endswith('.pcapng') else 1
        if len(docs) != want:
            bad.append(f"{f['path']}: {len(docs)} files docs, want {want}")
            continue
        docs.sort(key=lambda d: (d.get('interfaceOffsets') or [0])[0])
        if docs[0]['num'] != f.get('arkime_file_num'):
            bad.append(f"{f['path']}: ledger num {f.get('arkime_file_num')} != first files doc {docs[0]['num']}")
        if sum(d.get('packets', 0) for d in docs) != f.get('packets'):
            bad.append(f"{f['path']}: files docs packets {sum(d.get('packets', 0) for d in docs)} != ledger {f.get('packets')}")
        if want > 1 and any(not d.get('interfaceOffsets') for d in docs):
            bad.append(f"{f['path']}: section without interfaceOffsets")
    nums = {}
    for (node, num), d in files.items():
        nums.setdefault(node, []).append(num)
    blocks = {}
    for s in es_docs(prefix).values():
        node = s['node']
        fids = s.get('fileId', [])
        for n in fids:
            if (node, n) not in files:
                bad.append(f'session file {node}-{n} has no files doc')
        if not fids or (node, fids[0]) not in files:
            continue
        d = files[(node, fids[0])]
        pos = next((p for p in s.get('packetPos', []) if p >= 0), None)
        if pos is None or not d['name'].endswith('.pcapng'):
            continue
        sib = sorted(o['interfaceOffsets'][0] for o in files.values() if o['name'] == d['name'] and o['node'] == node)
        lo = d['interfaceOffsets'][0]
        hi = min([o for o in sib if o > lo], default=1 << 62)
        if not (lo < pos < hi):
            bad.append(f"{s.get('rootId') or ''} pos {pos} outside its section [{lo}, {hi}) of {d['name']}")
        if d['name'] not in blocks:
            blocks[d['name']] = open(d['name'], 'rb').read()
        b = blocks[d['name']]
        if struct.unpack('<I', b[pos:pos + 4])[0] != 6:
            bad.append(f"pos {pos} of {d['name']} is not a packet block")
    return bad


def norm_full(docs, files):
    """_id -> canonical _source: @timestamp blanked, fileId numbers replaced by file basenames."""
    out = {}
    for i, s in docs.items():
        s = dict(s)
        s.pop('@timestamp', None)
        fname = lambda n: os.path.basename(files.get((s.get('node'), n), {}).get('name', f'?{n}'))
        s['fileId'] = [fname(n) for n in s.get('fileId', [])]
        if 'packetPos' in s:
            s['packetPos'] = [p if p >= 0 else fname(-p) for p in s['packetPos']]
        out[i] = json.dumps(s, sort_keys=True)
    return out


def norm_content(docs, drop=('fileId', 'packetPos', 'node', 'rootId')):
    """Multiset of session contents, independent of ids, file numbers and positions."""
    out = []
    for s in docs.values():
        s = dict(s)
        s.pop('@timestamp', None)
        for k in drop:
            s.pop(k, None)
        out.append(json.dumps(s, sort_keys=True))
    return sorted(out)


def diff_multisets(a, b, n=2):
    from collections import Counter
    ca, cb = Counter(a), Counter(b)
    oa = list((ca - cb).elements())
    ob = list((cb - ca).elements())
    for x in oa[:n]:
        log('  only in A:', x[:700])
    for x in ob[:n]:
        log('  only in B:', x[:700])
    return len(oa), len(ob)


# ----------------------------------------------------------------------------------- env

class Env:
    """A coordinator (own Postgres schema, own ES prefix) plus workers."""

    def __init__(self, name, prefix, ttl=4, maxwait=None, init_es=True, extra_cfg='', coord_extra=None, base_ini=None, pg=False, pg_coord=True):
        self.name, self.prefix, self.pg = name, prefix, pg
        self.dir = f'{WORK}/{name}'
        shutil.rmtree(self.dir, ignore_errors=True)
        for d in ('ckpt', 'spill', 'logs', 'dead', 'in'):
            os.makedirs(f'{self.dir}/{d}', exist_ok=True)
        self.schema = f'wk_{os.environ.get("WTEST_SCHEMA_TAG", "")}{name}'
        subprocess.run(['psql', PG, '-qc', f'DROP SCHEMA IF EXISTS "{self.schema}" CASCADE'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if init_es:
            es_prefix_init(prefix, ARKIME7 if pg else None)
        if pg:
            pg_cluster_drop(prefix)
            # Arkime 7: cluster db in Postgres, sessions in ES
            extra_cfg = f'dbUrl={PG_CLUSTER}\nsessionsDbUrl={ES}\n' + extra_cfg
        self.port = free_port()
        self.url = f'http://127.0.0.1:{self.port}'
        mw = maxwait or {'defaultSeconds': 3600, 'minSeconds': 900}
        cfg = {
            'listen': f'127.0.0.1:{self.port}',
            'database': {'url': PG, 'schema': self.schema, 'maxConnections': 16},
            'leases': {'ttlSeconds': ttl},
            'scanner': {'enabled': False},
            'maxWait': dict({'checkIntervalSeconds': 1}, **mw),
            'elasticsearch': dict({'url': ES, 'prefix': prefix + '_'}, **({'clusterDbUrl': PG_CLUSTER} if pg and pg_coord else {})),
            'jobs': {'pollSeconds': 1},
        }
        cfg.update(coord_extra or {})
        with open(f'{self.dir}/coordinator.yaml', 'w') as f:
            json.dump(cfg, f)
        base = base_ini if base_ini is not None else open(f'{REPO}/oracle/compare.ini').read()
        with open(f'{self.dir}/worker.ini', 'w') as f:
            f.write(base)
            f.write(f'\n[default]\nelasticsearch={ES}\nprefix={prefix}\nenablePacketLen=false\n'
                    f'deadLetterDir={self.dir}/dead\nstatsInterval=5\n{extra_cfg}\n')
        self.coord = None
        self.workers = {}
        self.start_coordinator()

    def start_coordinator(self):
        logf = open(f'{self.dir}/logs/coordinator.log', 'a')
        self.coord = subprocess.Popen([COORD, '--config', f'{self.dir}/coordinator.yaml', 'serve'], stdout=logf, stderr=logf)
        for _ in range(100):
            try:
                if requests.get(f'{self.url}/healthz', timeout=1).ok:
                    return
            except requests.RequestException:
                pass
            time.sleep(0.1)
        raise RuntimeError('coordinator did not start')

    def submit(self, iface, path, final=False, sequence=None):
        b = {'interface': iface, 'path': os.path.abspath(path)}
        if final:
            b['final'] = True
        if sequence is not None:
            b['sequence'] = sequence
        r = requests.post(f'{self.url}/v1/files', json=b)
        assert r.status_code in (200, 201), r.text
        return r.json()

    def start_worker(self, wid, *opts, streams=1, env_extra=None):
        logf = open(f'{self.dir}/logs/{wid}.log', 'a')
        cmd = [BIN, 'worker', '-c', f'{self.dir}/worker.ini', '--coordinator', self.url, '--worker-id', wid,
               '--class', 'standard', '--checkpoint-dir', f'{self.dir}/ckpt', '--spill-dir', f'{self.dir}/spill/{wid}',
               '--streams', str(streams), '--no-metrics', *opts]
        p = subprocess.Popen(cmd, stdout=logf, stderr=logf, env=dict(os.environ, **(env_extra or {})))
        self.workers[wid] = p
        return p

    def kill(self, wid, sig=signal.SIGKILL):
        p = self.workers.get(wid)
        if p and p.poll() is None:
            p.send_signal(sig)
            p.wait()

    def files(self, iface=None):
        q = f'?interface={iface}&limit=10000' if iface else '?limit=10000'
        return requests.get(f'{self.url}/v1/files{q}').json()['files']

    def interface(self, iface):
        return requests.get(f'{self.url}/v1/interfaces/{iface}').json()

    def idle(self, ifaces):
        """Every file terminal and every stream finalized, no lease held."""
        for f in self.files():
            if f['status'] in ('registered', 'queued', 'processing'):
                return False
        for i in ifaces:
            s = self.interface(i).get('stream', {})
            if s.get('lease_owner') or s.get('state') != 'finalized' or s.get('finalize_requested'):
                return False
        return True

    def wait_idle(self, ifaces, timeout=600, while_fn=None):
        t0 = time.time()
        while time.time() - t0 < timeout:
            if self.idle(ifaces):
                return True
            if while_fn:
                while_fn()
            time.sleep(0.5)
        raise RuntimeError(f'{self.name}: not idle after {timeout}s: ' + json.dumps(
            [(f['file_id'], f['status']) for f in self.files() if f['status'] not in ('done', 'skipped_duplicate')])[:2000])

    def stop(self):
        for w in list(self.workers):
            self.kill(w, signal.SIGTERM)
        if self.coord:
            self.coord.terminate()
            self.coord.wait()

    def deadletters(self):
        n = 0
        for p in glob.glob(f'{self.dir}/dead/*'):
            n += sum(1 for _ in open(p))
        return n

    def cleanup(self):
        self.stop()
        if not KEEP:
            es_prefix_delete(self.prefix)
            if self.pg:
                pg_cluster_drop(self.prefix)
            subprocess.run(['psql', PG, '-qc', f'DROP SCHEMA IF EXISTS "{self.schema}" CASCADE'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ledger_ok(env, allowed=('done', 'skipped_duplicate')):
    bad = [(f['file_id'], f['status'], f.get('error')) for f in env.files() if f['status'] not in allowed]
    return bad


def run_single(env, iface, paths, final=True, worker_opts=(), timeout=600):
    """Submit files in order (last one final), run one worker until idle."""
    for i, p in enumerate(paths):
        env.submit(iface, p, final=final and i == len(paths) - 1)
    w = env.start_worker(f'w-{iface}', *worker_opts)
    env.wait_idle([iface], timeout=timeout)
    env.kill(f'w-{iface}', signal.SIGTERM)
    return w


def data(name, *mk):
    path = f'{DATA}/{name}'
    if not os.path.exists(path):
        sh(sys.executable, MK, *mk)
    return path


def check(name, ok, msg=''):
    RESULTS[name] = (ok, msg)
    log(('PASS' if ok else 'FAIL'), name, msg)
    return ok


# ----------------------------------------------------------------------------------- tests

def inputs():
    os.makedirs(DATA, exist_ok=True)
    mash = data('mash.pcap', 'mash', f'{DATA}/mash.pcap')
    mixed = data('mixed20.pcap', 'slice', '/home/ubuntu/bench-data/mixed.pcap', f'{DATA}/mixed20.pcap', '20')
    return mash, mixed


def test_split():
    """a. split invariance: 2..10 hourly-style files of one interface == one unsplit file."""
    mash, mixed = inputs()
    env = Env('split', 'wksplit')
    try:
        ok = True
        for src, tag in ((mash, 'mash'), (mixed, 'mixed')):
            run_single(env, f'{tag}-whole', [src])
            want = norm_content(es_docs('wksplit', f'if-{tag}-whole'))
            for n in (2, 3, 5, 10):
                d = f'{env.dir}/in/{tag}{n}'
                os.makedirs(d, exist_ok=True)
                sh(sys.executable, MK, 'split', src, f'{d}/part', str(n))
                parts = sorted(glob.glob(f'{d}/part*.pcap'))
                # one file per lease: every boundary goes through a checkpoint and a new lease
                run_single(env, f'{tag}-split{n}', parts, worker_opts=('--max-files', '1'))
                got = norm_content(es_docs('wksplit', f'if-{tag}-split{n}'))
                a, b = diff_multisets(want, got)
                ok &= check(f'split/{tag}/{n}', a == 0 and b == 0 and len(want) > 0, f'{len(want)} sessions, only-whole={a} only-split={b}')
        bad = ledger_ok(env)
        ok &= check('split/ledger', not bad and env.deadletters() == 0, f'bad={bad} dead={env.deadletters()}')
        return ok
    finally:
        env.cleanup()


def chaos_files(env, mash, mixed):
    d = f'{DATA}/chaos'
    if not os.path.exists(f'{d}/m04.pcap'):
        os.makedirs(d, exist_ok=True)
        big = data('mixed60.pcap', 'slice', '/home/ubuntu/bench-data/mixed.pcap', f'{DATA}/mixed60.pcap', '60')
        sh(sys.executable, MK, 'split', big, f'{d}/m', '5')
        big2 = data('mixed60b.pcap', 'slice', '/home/ubuntu/bench-data/mixed.pcap', f'{DATA}/mixed60b.pcap', '60', '60')
        sh(sys.executable, MK, 'split', big2, f'{d}/n', '4')
        sh(sys.executable, MK, 'split', mash, f'{d}/c', '3')
    return sorted(glob.glob(f'{d}/m*.pcap')), sorted(glob.glob(f'{d}/c*.pcap')), sorted(glob.glob(f'{d}/n*.pcap'))


def test_chaos(kills=24):
    """b. kill -9 the worker at random points; final ES state == clean run; no dead letters; ledger done."""
    mash, mixed = inputs()
    clean = Env('chaosclean', 'wkclean')
    env = Env('chaos', 'wkchaos', ttl=3)
    try:
        mfiles, cfiles, nfiles = chaos_files(env, mash, mixed)
        streams = [('cm', mfiles), ('cc', cfiles), ('cn', nfiles)]
        for iface, files in streams:
            for i, p in enumerate(files):
                clean.submit(iface, p, final=i == len(files) - 1)
        clean.start_worker('clean', '--max-files', '1', streams=2)
        clean.wait_idle([s for s, _ in streams])
        want = norm_full(es_docs('wkclean'), es_files('wkclean'))
        log(f'chaos: clean run has {len(want)} docs')

        for iface, files in streams:
            for i, p in enumerate(files):
                env.submit(iface, p, final=i == len(files) - 1)
        rnd = random.Random(42)
        n = 0
        opts = ('--max-files', '1', '-o', 'checkpointEvery=0.3')
        logp = f'{env.dir}/logs/chaos.log'
        phases = {'checkpoint': 0, 'complete': 0, 'random': 0, 'progress': 0}
        while not env.idle([s for s, _ in streams]):
            env.start_worker('chaos', *opts, streams=2)
            if n >= kills:
                env.wait_idle([s for s, _ in streams], timeout=900)
                break
            # kill either at a random time or right when a phase starts
            mode = rnd.choice(['random', 'random', 'checkpoint', 'complete', 'progress', 'progress'])
            t0 = time.time()
            size0 = os.path.getsize(logp)
            killed = False
            while time.time() - t0 < 20 and env.workers['chaos'].poll() is None:
                if mode == 'random' and time.time() - t0 > rnd.uniform(0.3, 4.0):
                    killed = True
                elif mode != 'random':
                    with open(logp) as f:
                        f.seek(size0)
                        txt = f.read()
                    if mode == 'progress' and 'recorded' in txt:
                        time.sleep(rnd.uniform(0.02, 0.3))  # inside a file, after a progress checkpoint
                        killed = True
                    elif mode == 'checkpoint' and 'checkpoint ' in txt:
                        time.sleep(rnd.uniform(0, 0.05))
                        killed = True
                    elif mode == 'complete' and 'batch complete' in txt:
                        killed = True
                if killed:
                    env.kill('chaos')
                    n += 1
                    phases[mode] += 1
                    break
                time.sleep(0.02)
            if not killed:
                env.kill('chaos')
                n += 1
                phases['random'] += 1
            time.sleep(rnd.uniform(0, 1.0))
        env.wait_idle([s for s, _ in streams], timeout=900)
        got = norm_full(es_docs('wkchaos'), es_files('wkchaos'))
        same_ids = set(want) == set(got)
        diff_src = [i for i in want if i in got and want[i] != got[i]]
        from collections import Counter
        keys = Counter()
        for i in diff_src:
            a, b = json.loads(want[i]), json.loads(got[i])
            for k in set(a) | set(b):
                if a.get(k) != b.get(k):
                    keys[k] += 1
        log('  differing keys:', dict(keys.most_common(10)))
        for i in diff_src[:2]:
            a, b = json.loads(want[i]), json.loads(got[i])
            for k in set(a) | set(b):
                if a.get(k) != b.get(k):
                    log(f'  {i} {k}: want={str(a.get(k))[:200]} got={str(b.get(k))[:200]}')
        bad = ledger_ok(env, allowed=('done',))
        ok = check('chaos/state', same_ids and not diff_src,
                   f'kills={n} {phases} docs want={len(want)} got={len(got)} missing={len(set(want) - set(got))} extra={len(set(got) - set(want))} differing={len(diff_src)}')
        ok &= check('chaos/ledger', not bad and env.deadletters() == 0 and clean.deadletters() == 0, f'bad={bad} dead={env.deadletters()}')
        return ok
    finally:
        env.cleanup()
        clean.cleanup()


def test_dups():
    """c. re-submitting every file (same path and a copied path) -> skipped_duplicate, zero new docs."""
    mash, mixed = inputs()
    env = Env('dups', 'wkdups')
    try:
        d = f'{env.dir}/in'
        sh(sys.executable, MK, 'split', mash, f'{d}/p', '3')
        parts = sorted(glob.glob(f'{d}/p*.pcap'))
        run_single(env, 'dup', parts)
        before = es_docs('wkdups')
        res = []
        for p in parts:
            res.append(env.submit('dup', p))
            cp = p.replace('.pcap', '-copy.pcap')
            shutil.copy(p, cp)
            res.append(env.submit('dup', cp))
            res.append(env.submit('dup2', cp))  # same content, other interface (dupScope=global)
        w = env.start_worker('w-dup2')
        time.sleep(3)
        env.wait_idle(['dup'], timeout=120)
        after = es_docs('wkdups')
        sts = sorted(set(r['status'] for r in res))
        ok = check('dups', len(after) == len(before) and set(after) == set(before) and all(s in ('skipped_duplicate', 'done') for s in sts),
                   f'docs before={len(before)} after={len(after)} statuses={sts}')
        return ok
    finally:
        env.cleanup()


def test_overlap():
    """d. two producers covering the same time range, interleaved -> equals the merged original;
    plus exact duplicates across producers are dropped (duplicate_overlap)."""
    mash, mixed = inputs()
    env = Env('overlap', 'wkover', coord_extra={'registration': {'dupScope': 'interface'}})
    try:
        ok = True
        for src, tag in ((mash, 'mash'), (mixed, 'mixed')):
            run_single(env, f'{tag}-orig', [src])
            want = norm_content(es_docs('wkover', f'if-{tag}-orig'))
            a, b = f'{env.dir}/in/{tag}-a.pcap', f'{env.dir}/in/{tag}-b.pcap'
            sh(sys.executable, MK, 'interleave', src, a, b)
            env.submit(f'{tag}-ovl', a)
            env.submit(f'{tag}-ovl', b, final=True)
            env.start_worker(f'w-{tag}-ovl')
            env.wait_idle([f'{tag}-ovl'])
            got = norm_content(es_docs('wkover', f'if-{tag}-ovl'))
            x, y = diff_multisets(want, got)
            ok &= check(f'overlap/{tag}', x == 0 and y == 0, f'{len(want)} sessions, only-orig={x} only-merged={y}')
            # exact duplicates: B = every other record of A
            a2, b2 = f'{env.dir}/in/{tag}-full.pcap', f'{env.dir}/in/{tag}-half.pcap'
            sh(sys.executable, MK, 'dupe', src, a2, b2)
            env.submit(f'{tag}-dupe', a2)
            env.submit(f'{tag}-dupe', b2, final=True)
            env.start_worker(f'w-{tag}-dupe')
            env.wait_idle([f'{tag}-dupe'])
            got2 = norm_content(es_docs('wkover', f'if-{tag}-dupe'))
            x, y = diff_multisets(want, got2)
            dups = sum((f.get('accounting') or {}).get('duplicate_overlap', 0) for f in env.files(f'{tag}-dupe'))
            ok &= check(f'overlap/{tag}-duplicates', x == 0 and y == 0 and dups > 0, f'only-orig={x} only-merged={y} duplicate_overlap={dups}')
        bad = ledger_ok(env)
        ok &= check('overlap/ledger', not bad, f'bad={bad}')
        return ok
    finally:
        env.cleanup()


def test_finalize():
    """e. max-wait finalization (no final file) and final:true manifests."""
    mash, mixed = inputs()
    env = Env('final', 'wkfinal', maxwait={'defaultSeconds': 4, 'minSeconds': 1, 'maxSeconds': 10})
    try:
        d = f'{env.dir}/in'
        sh(sys.executable, MK, 'split', mash, f'{d}/p', '3')
        parts = sorted(glob.glob(f'{d}/p*.pcap'))
        run_single(env, 'ref', [mash])
        want = norm_content(es_docs('wkfinal', 'if-ref'))
        # max-wait: no final flag; the stream waits with held sessions, then the coordinator finalizes it
        for p in parts:
            env.submit('mw', p)
        r = requests.patch(f'{env.url}/v1/interfaces/mw', json={'max_wait_seconds': 8})
        assert r.ok, r.text
        env.start_worker('w-mw', '--max-files', '1')
        t0 = time.time()
        held = None
        while time.time() - t0 < 120:
            s = env.interface('mw').get('stream', {})
            if all(f['status'] == 'done' for f in env.files('mw')) and held is None and s.get('state') == 'waiting':
                held = len(es_docs('wkfinal', 'if-mw'))
            if s.get('state') == 'finalized' and not s.get('lease_owner') and all(f['status'] == 'done' for f in env.files('mw')):
                break
            time.sleep(0.3)
        got = norm_content(es_docs('wkfinal', 'if-mw'))
        jobs = requests.get(f'{env.url}/v1/jobs').json()
        x, y = diff_multisets(want, got)
        ok = check('finalize/max-wait', x == 0 and y == 0 and held is not None and held < len(want),
                   f'held-phase docs={held} final docs={len(got)} want={len(want)}')
        # final:true -> finalized in the same lease, no waiting
        t0 = time.time()
        sh(sys.executable, MK, 'split', mixed, f'{d}/f', '3')
        fparts = sorted(glob.glob(f'{d}/f*.pcap'))
        run_single(env, 'fref', [mixed])
        want2 = norm_content(es_docs('wkfinal', 'if-fref'))
        for i, p in enumerate(fparts):
            env.submit('fin', p, final=i == len(fparts) - 1)
        env.start_worker('w-fin')
        env.wait_idle(['fin'], timeout=300)
        got2 = norm_content(es_docs('wkfinal', 'if-fin'))
        x, y = diff_multisets(want2, got2)
        ok &= check('finalize/final-flag', x == 0 and y == 0, f'{len(got2)} docs, {time.time() - t0:.1f}s')
        return ok
    finally:
        env.cleanup()


def test_multi(n_if=20, files_per=3, kills=8):
    """f. 3 workers, 20 interfaces, random worker kills -> all done, no duplicate docs, no lost sessions."""
    env = Env('multi', 'wkmulti', ttl=3)
    ref = Env('multiref', 'wkmref')
    try:
        d = f'{DATA}/multi'
        os.makedirs(d, exist_ok=True)
        ifs = []
        for k in range(n_if):
            src = f'{d}/if{k:02d}.pcap'
            if not os.path.exists(src):
                sh(sys.executable, MK, 'slice', '/home/ubuntu/bench-data/mixed.pcap', src, '1.5', str(20 + k * 1.5))
            if not os.path.exists(f'{d}/if{k:02d}-p{files_per - 1:02d}.pcap'):
                sh(sys.executable, MK, 'split', src, f'{d}/if{k:02d}-p', str(files_per))
            ifs.append((f'm{k:02d}', src, sorted(glob.glob(f'{d}/if{k:02d}-p*.pcap'))))
        # ground truth: each interface's whole slice in a single worker process, no kills
        for name, src, _ in ifs:
            ref.submit(name, src, final=True)
        ref.start_worker('ref', streams=4)
        ref.wait_idle([n for n, _, _ in ifs], timeout=900)
        ref_docs = es_docs('wkmref')
        want = {}
        for s in ref_docs.values():
            want.setdefault(s['node'], []).append(s)
        for name, _, parts in ifs:
            for i, p in enumerate(parts):
                env.submit(name, p, final=i == len(parts) - 1)
        rnd = random.Random(7)
        for w in ('wa', 'wb', 'wc'):
            env.start_worker(w, '--max-files', '1', '-o', 'checkpointEvery=1', streams=2)
        n = 0
        t0 = time.time()
        while not env.idle([i for i, _, _ in ifs]) and time.time() - t0 < 1200:
            time.sleep(rnd.uniform(1, 4))
            if n < kills:
                w = rnd.choice(['wa', 'wb', 'wc'])
                env.kill(w)
                n += 1
                env.start_worker(w, '--max-files', '1', '-o', 'checkpointEvery=1', streams=2)
        env.wait_idle([i for i, _, _ in ifs], timeout=900)
        got_docs = es_docs('wkmulti')  # asserts no duplicate _id across indices
        ok = True
        lost = extra = 0
        for name, _, _ in ifs:
            node = f'if-{name}'
            a = norm_content({i: s for i, s in enumerate(want.get(node, []))})
            b = norm_content({i: s for i, s in got_docs.items() if s['node'] == node})
            x, y = diff_multisets(a, b, n=1)
            lost += x
            extra += y
        tot_want = sum(s['network']['packets'] for s in ref_docs.values())
        tot_got = sum(s['network']['packets'] for s in got_docs.values())
        bad = ledger_ok(env, allowed=('done',))
        ok &= check('multi', lost == 0 and extra == 0 and not bad and env.deadletters() == 0,
                    f'kills={n} docs want={len(ref_docs)} got={len(got_docs)} packets want={tot_want} got={tot_got} lost={lost} extra={extra} bad={bad}')
        return ok
    finally:
        env.cleanup()
        ref.cleanup()


def test_late():
    """Late files: lateFilePolicy=separate (tag late-data) and reparse-window (coordinator re-parse job)."""
    mash, mixed = inputs()
    env = Env('late', 'wklate')
    try:
        d = f'{env.dir}/in'
        sh(sys.executable, MK, 'split', mixed, f'{d}/p', '4')
        parts = sorted(glob.glob(f'{d}/p*.pcap'))
        ok = True
        for iface, pol in (('sep', 'separate'), ('rpw', 'reparse-window')):
            # copies per interface (dupScope=global would skip the second interface's files)
            mine = []
            for p in parts:
                cp = f'{d}/{iface}-' + os.path.basename(p)
                with open(p, 'rb') as a, open(cp, 'wb') as b:
                    b.write(a.read())
                    b.write(iface.encode())  # trailing bytes: different content, counted as file tail
                mine.append(cp)
            env.submit(iface, mine[1])
            r = requests.patch(f'{env.url}/v1/interfaces/{iface}', json={'policies': {'lateFilePolicy': pol, 'lateSlackSeconds': 0}})
            assert r.ok, r.text
            for i, p in enumerate(mine[2:]):
                env.submit(iface, p, final=i == len(mine) - 3)
            env.start_worker(f'w-{iface}')
            env.wait_idle([iface])
            before = es_docs('wklate', f'if-{iface}')
            env.submit(iface, mine[0], final=True)  # older than everything already finalized
            env.wait_idle([iface], timeout=300)
            after = es_docs('wklate', f'if-{iface}')
            late = [s for s in after.values() if 'late-data' in s.get('tags', [])]
            jobs = [j for j in requests.get(f'{env.url}/v1/jobs').json().get('jobs', []) if j.get('interface') == iface and j['kind'] == 'reparse']
            new = len(after) - len(before)
            if pol == 'separate':
                ok &= check('late/separate', len(late) > 0 and len(late) == new and not jobs, f'{new} new docs, {len(late)} tagged late-data')
            else:
                done = [j for j in jobs if j['state'] == 'done']
                ok &= check('late/reparse-window', len(done) == 1 and not late and new > 0,
                            f'jobs={[(j["id"], j["state"], j["progress"]) for j in jobs]} new docs={new} late-tagged={len(late)}')
        ok &= check('late/ledger', not ledger_ok(env, allowed=('done', 'done_with_warnings')), f'bad={ledger_ok(env, allowed=("done", "done_with_warnings"))}')
        return ok
    finally:
        env.cleanup()


def test_drafts():
    """drafts=true (draftAfter=0): held sessions get ingest-draft docs, replaced by the final docs."""
    mash, mixed = inputs()
    env = Env('drafts', 'wkdraft', extra_cfg='drafts=true\ndraftAfter=0')
    try:
        d = f'{env.dir}/in'
        sh(sys.executable, MK, 'split', mixed, f'{d}/p', '3')
        parts = sorted(glob.glob(f'{d}/p*.pcap'))
        run_single(env, 'ref', [mixed])
        want = norm_content(es_docs('wkdraft', 'if-ref'))
        for p in parts[:2]:
            env.submit('dr', p)
        env.start_worker('w-dr', '--max-files', '1')
        t0 = time.time()
        while time.time() - t0 < 120 and not all(f['status'] == 'done' for f in env.files('dr')):
            time.sleep(0.5)
        time.sleep(2)
        mid = es_docs('wkdraft', 'if-dr')
        drafts = sum(1 for s in mid.values() if 'ingest-draft' in s.get('tags', []))
        env.submit('dr', parts[2], final=True)
        env.wait_idle(['dr'])
        got = es_docs('wkdraft', 'if-dr')
        left = sum(1 for s in got.values() if 'ingest-draft' in s.get('tags', []))
        x, y = diff_multisets(want, norm_content(got))
        return check('drafts', drafts > 0 and left == 0 and x == 0 and y == 0, f'drafts while held={drafts} left after final={left} only-ref={x} only-drafted={y}')
    finally:
        env.cleanup()


def test_sigterm():
    """SIGTERM mid-file: checkpoint + release within the grace period; the next worker resumes; same docs."""
    mash, mixed = inputs()
    env = Env('sigterm', 'wkterm', ttl=60)
    try:
        big = data('mixed60.pcap', 'slice', '/home/ubuntu/bench-data/mixed.pcap', f'{DATA}/mixed60.pcap', '60')
        run_single(env, 'ref', [big])
        want = norm_content(es_docs('wkterm', 'if-ref'))
        d = f'{env.dir}/in'
        sh(sys.executable, MK, 'split', big, f'{d}/p', '2')
        parts = sorted(glob.glob(f'{d}/p*.pcap'))
        for i, p in enumerate(parts):
            env.submit('t', p, final=i == len(parts) - 1)
        terms = 0
        for k in range(3):
            env.start_worker('w-t', '--max-files', '1')
            logp = f'{env.dir}/logs/w-t.log'
            n0 = open(logp).read().count('INFO - lease t ')
            while open(logp).read().count('INFO - lease t ') == n0:
                time.sleep(0.02)
            time.sleep(0.3)
            t0 = time.time()
            env.kill('w-t', signal.SIGTERM)
            terms += 1
            dt = time.time() - t0
            log(f'sigterm {k}: exit after {dt:.2f}s')
        env.start_worker('w-t')
        env.wait_idle(['t'])  # ttl=60: only works if the leases were released, not expired
        got = norm_content(es_docs('wkterm', 'if-t'))
        logtxt = open(f'{env.dir}/logs/w-t.log').read()
        rel = logtxt.count('lease released (shutdown)')
        x, y = diff_multisets(want, got)
        return check('sigterm', x == 0 and y == 0 and rel >= 1, f'{terms} SIGTERMs, {rel} released with a checkpoint, only-ref={x} only-got={y}')
    finally:
        env.cleanup()


def test_grouped():
    """indexMode=grouped: the lease's group goes to indexGroup; sessions land in <prefix>gNNN_sessions3-*."""
    mash, mixed = inputs()
    env = Env('grouped', 'wkgrp', coord_extra={'indexMode': 'grouped'})
    try:
        sh(sys.executable, f'{REPO}/scripts/grouped-indices.py', '--es', ES, '--prefix', 'wkgrp', 'templates')
        run_single(env, 'gi', [mash])
        g = env.interface('gi').get('group_no')
        r = requests.post(f'{ES}/wkgrp_g*_sessions3-*/_refresh')
        idx = requests.get(f'{ES}/_cat/indices/wkgrp_g*_sessions3-*?h=index,docs.count').text.split()
        n = sum(int(x) for x in idx[1::2]) if idx else 0
        shared = requests.get(f'{ES}/_cat/indices/wkgrp_sessions3-*?h=index').text.split()
        return check('grouped', g is not None and n == 488 and not shared, f'group={g} indices={idx[::2]} docs={n} shared={shared}')
    finally:
        env.cleanup()


def test_budget():
    """Stuck at 100 % of the memory budget with nothing spillable (tests/python/pypin.py pins every HTTP/TLS/DNS
    session with an unpicklable attribute): the standard worker checkpoints and releases its lease with reason
    budget_exhausted, the coordinator promotes the stream to class large, and a large worker resumes from that
    checkpoint and finishes."""
    mash, mixed = inputs()
    extra = f'disablePython=false\nplugins=pypin.py\npluginsDir={REPO}/tests/python\nstuckSeconds=1\n'
    env = Env('budget', 'wkbudget', ttl=60, extra_cfg=extra)
    try:
        env.submit('b', mixed, final=True)
        env.start_worker('w-small', '--memory-budget', '16m')
        logp = f'{env.dir}/logs/w-small.log'
        t0 = time.time()
        while 'lease released (budget_exhausted)' not in open(logp).read():
            if time.time() - t0 > 300:
                raise RuntimeError('no budget_exhausted release')
            time.sleep(0.2)
        cls = env.interface('b').get('class')
        env.start_worker('w-large', '--class', 'large', '--memory-budget', '2g')
        env.wait_idle(['b'])  # ttl=60: a lease that was not released would block for a minute
        small = open(logp).read()
        large = open(f'{env.dir}/logs/w-large.log').read()
        stuck = 'nothing left to spill' in small
        closed = 'could not be serialised and were saved at the checkpoint' in small
        resumed = 'checkpoint Some("b/' in large
        n = len(es_docs('wkbudget', 'if-b'))
        bad = ledger_ok(env)
        dead = env.deadletters()
        ok = stuck and closed and cls == 'large' and resumed and n > 0 and not bad and dead == 0
        return check('budget', ok, f'stuck_warning={stuck} closed_at_checkpoint={closed} class_after_release={cls} '
                                   f'large_resumed_from_checkpoint={resumed} docs={n} ledger_bad={bad} deadletters={dead}')
    finally:
        env.cleanup()


WISE_PCAPS = ['6-4-gre-ppp-udp-4-dns', 'adb_synthetic', 'bigendian', 'dns-mx', 'dns-wiresharkrepo', 'http-content-zip',
              'http-content-gzip', 'https-generalizedtime', 'http-xff', 'http-simple-get', 'http-500-head',
              'smtp-data-250', 'socks-http-example', 'arkime_synthetic']
NODE = os.environ.get('NODE', '/home/ubuntu/node22/bin/node')


class Wise:
    """The stock WISE server (wiseService.js) with the oracle/wise test sources on its own port."""

    def __init__(self, port, d):
        self.port, self.dir, self.p = port, d, None
        os.makedirs(d, exist_ok=True)
        ini = open(f'{REPO}/oracle/wise/wise.ini').read().replace('DATA/', f'{REPO}/oracle/wise/data/')
        ini = ini.replace('port=18081', f'port={port}').replace('http://127.0.0.1:9200', ES)
        with open(f'{d}/wise.ini', 'w') as f:
            f.write(ini)

    def start(self):
        logf = open(f'{self.dir}/wise.log', 'a')
        self.p = subprocess.Popen([NODE, 'wiseService.js', '-c', f'{self.dir}/wise.ini'], cwd=f'{ARKIME}/wiseService',
                                  stdout=logf, stderr=logf)
        for _ in range(120):
            try:
                if requests.get(f'http://127.0.0.1:{self.port}/fields?ver=1', timeout=1).ok:
                    return
            except requests.RequestException:
                pass
            time.sleep(0.5)
        raise RuntimeError('WISE did not start')

    def stop(self):
        if self.p:
            self.p.terminate()
            self.p.wait()
            self.p = None


def norm_sorted(v):
    """JSON value with every array sorted (WISE/backfill add values in a different order)."""
    if isinstance(v, dict):
        return {k: norm_sorted(x) for k, x in v.items()}
    if isinstance(v, list):
        return sorted((norm_sorted(x) for x in v), key=lambda x: json.dumps(x, sort_keys=True))
    return v


def es_fields(prefix):
    requests.post(f'{ES}/{prefix}_fields/_refresh')
    r = requests.post(f'{ES}/{prefix}_fields/_search', json={'size': 5000}).json()
    return {h['_id']: h['_source'] for h in r['hits']['hits']}


def test_wise():
    """WISE re-enrich backfill (PLAN §4.7/§8.2): WISE down during ingest -> docs tagged wise-failed and
    recorded in wise_retry; reenrich while WISE is still down -> rows stay pending; WISE up -> reenrich
    -> every doc identical (arrays as sets) to a run with WISE up from the start, tag removed, the
    WISE-defined fields registered in <prefix>fields."""
    wport = free_port()
    wise = Wise(wport, f'{WORK}/wise-server')
    base = open(f'{REPO}/oracle/wise/wise-capture.ini.in').read().replace('WISEPORT', str(wport))
    pcaps = [f'{ARKIME}/tests/pcap/{p}.pcap' for p in WISE_PCAPS]
    ifaces = [f'w{i:02d}' for i in range(len(pcaps))]

    def ingest(env):
        for i, p in zip(ifaces, pcaps):
            env.submit(i, p, final=True)
        env.start_worker('w1', streams=3)
        env.wait_idle(ifaces, timeout=900)
        env.kill('w1', signal.SIGTERM)

    ref = env = None
    try:
        wise.start()
        ref = Env('wiseref', 'wkwiseref', base_ini=base)
        ingest(ref)
        want = es_docs('wkwiseref')
        wise.stop()
        env = Env('wise', 'wkwise', base_ini=base, extra_cfg='wiseMaxHold=3')
        t0 = time.time()
        ingest(env)
        log(f'ingest with WISE down: {time.time() - t0:.0f}s')
        got = es_docs('wkwise')
        failed = sum(1 for d in got.values() if 'wise-failed' in d.get('tags', []))
        wr = requests.get(f'{env.url}/v1/wise_retry?limit=10000').json()
        rows = wr['items']
        nvals = sum(len(r['vals'] or []) for r in rows)
        log(f'docs {len(got)} (ref {len(want)}), wise-failed {failed}, wise_retry rows {len(rows)} ({nvals} lookups), counts {wr["counts"]}')
        # sessions without any lookup (no IP, ...) have nothing to fail and are not tagged
        ok = len(got) == len(want) and failed > len(got) * 0.8 and len(rows) == failed and set(got) == set(want)
        cmd = [BIN, 'reenrich', '-c', f'{env.dir}/worker.ini', '--coordinator', env.url, '--max-attempts', '5']
        # lose half of the rows (as if recorded by nobody): --sweep finds the tagged docs in ES again
        subprocess.run(['psql', PG, '-qc', f'DELETE FROM "{env.schema}".wise_retry WHERE id % 2 = 0'], check=True)
        r1 = subprocess.run(cmd + ['--sweep'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log('sweep:', [l for l in r1.stdout.splitlines() if 'sweep' in l])
        log('reenrich (WISE down):', r1.returncode, r1.stdout.strip().splitlines()[-1][:300])
        c1 = requests.get(f'{env.url}/v1/wise_retry?limit=1').json()['counts']
        ok &= r1.returncode == 3 and c1['pending'] == failed and c1['done'] == 0
        wise.start()
        t0 = time.time()
        r2 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log(f'reenrich (WISE up): rc {r2.returncode} in {time.time() - t0:.1f}s:', r2.stdout.strip().splitlines()[-1][:300])
        c2 = requests.get(f'{env.url}/v1/wise_retry?limit=1').json()['counts']
        jobs = requests.get(f'{env.url}/v1/jobs?kind=reenrich').json()['jobs']
        ok &= r2.returncode == 0 and c2['pending'] == 0 and c2['failed'] == 0 and jobs and jobs[0]['state'] == 'done'
        got = es_docs('wkwise')
        same = 0
        diffs = []
        for i, d in want.items():
            a = dict(d); b = dict(got.get(i, {}))
            a.pop('@timestamp', None); b.pop('@timestamp', None)
            if norm_sorted(a) == norm_sorted(b):
                same += 1
            elif len(diffs) < 3:
                keys = sorted(k for k in set(a) | set(b) if norm_sorted(a.get(k)) != norm_sorted(b.get(k)))
                diffs.append((i, [(k, a.get(k), b.get(k)) for k in keys]))
        for i, dd in diffs:
            log('  diff', i, json.dumps(dd)[:900])
        still = sum(1 for d in got.values() if 'wise-failed' in d.get('tags', []))
        enriched = sum(1 for d in want.values() if any('wise' in t for t in d.get('tags', [])))
        fw, fg = es_fields('wkwiseref'), es_fields('wkwise')
        missing = sorted(set(fw) - set(fg))
        log(f'identical {same}/{len(want)}, still tagged {still}, ref docs with WISE tags {enriched}, '
            f'fields ref {len(fw)} backfilled {len(fg)} missing {missing[:10]}')
        ok &= same == len(want) and still == 0 and enriched > 0 and not missing
        # idempotent: a second run finds nothing to do
        r3 = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log('reenrich (again):', r3.returncode, r3.stdout.strip().splitlines()[-1][:300])
        ok &= r3.returncode == 0 and '"done":0,' in r3.stdout.replace(' ', '')
        return check('wise', ok, f'docs={len(got)} tagged={failed} rows={len(rows)} identical={same}/{len(want)} '
                                 f'still_tagged={still} enriched_in_ref={enriched} fields_missing={len(missing)}')
    finally:
        wise.stop()
        for e in (ref, env):
            if e:
                e.cleanup()


def part_run(name, prefix, k, streams_files, kill=False, extra_cfg='timeoutMode=exact\nmaxStreams=16000000\n', workers=2, pg=False, pg_coord=True,
             kill_after_merge=False):
    """One env, every interface with `partitions: k`; optional kill -9 of a partition worker;
    `kill_after_merge`: every worker kills itself (SIGKILL) right after the complete that merged a
    partitioned batch, before writing the merged files doc counters, and is restarted."""
    ifaces = [i for i, _ in streams_files]
    pol = {i: {'policies': {'partitions': k}} for i in ifaces}
    coord_extra = {'interfaces': pol, 'leases': {'ttlSeconds': 3, 'filesCountersResendSeconds': 2}}
    env = Env(name, prefix, ttl=3, extra_cfg=extra_cfg, coord_extra=coord_extra, pg=pg, pg_coord=pg_coord)
    for iface, files in streams_files:
        for i, p in enumerate(files):
            env.submit(iface, p, final=i == len(files) - 1)
    opts = ('-o', 'checkpointEvery=0.5')
    fault = {'ARK_WORKER_FAULT': 'kill-after-merge'} if kill_after_merge else None
    for w in range(workers):
        env.start_worker(f'w{w}', *opts, streams=2, env_extra=fault)

    def restart_dead():
        for w in range(workers):
            if kill_after_merge and env.workers[f'w{w}'].poll() is not None:
                env.start_worker(f'w{w}', *opts, streams=2, env_extra=fault)
    kills = 0
    if kill:
        rnd = random.Random(k)
        t0 = time.time()
        while not env.idle(ifaces) and kills < 4 and time.time() - t0 < 600:
            time.sleep(rnd.uniform(1.0, 4.0))
            if env.idle(ifaces):
                break
            victim = f'w{rnd.randrange(workers)}'
            env.kill(victim)
            kills += 1
            time.sleep(rnd.uniform(0, 1.0))
            env.start_worker(victim, *opts, streams=2)
    env.wait_idle(ifaces, timeout=1200, while_fn=restart_dead)
    # merged files doc counters are applied after the batch commit (coordinator or a worker)
    t0 = time.time()
    while requests.get(f'{env.url}/v1/status').json().get('files_counters_pending') and time.time() - t0 < 120:
        restart_dead()
        time.sleep(0.5)
    files = section_named(pg_files(prefix)) if pg else es_files(prefix)
    docs = norm_full(es_docs(prefix), files)
    parts = sum(1 for l in open(f'{env.dir}/logs/w0.log') if ' partition ' in l and 'INFO - lease' in l)
    return env, docs, files, kills, parts


def test_partition():
    """Hash-partitioned streams: K=2,3 (with kill -9 of partition workers) == K=1, by _id and _source;
    in-place files docs: one per input with the summed session counters."""
    mash, mixed = inputs()
    d = f'{DATA}/part'
    if not os.path.exists(f'{d}/m2.pcap'):
        os.makedirs(d, exist_ok=True)
        sh(sys.executable, MK, 'split', mixed, f'{d}/m', '3')
        sh(sys.executable, MK, 'split', mash, f'{d}/c', '2')
    streams = [('pm', sorted(glob.glob(f'{d}/m*.pcap'))), ('pc', sorted(glob.glob(f'{d}/c*.pcap')))]
    ok = True
    env1, want, files1, _, _ = part_run('part1', 'wkpart1', 1, streams)
    env1.cleanup()
    log(f'partition: K=1 has {len(want)} docs')
    fkey = lambda fs: sorted((v['node'], os.path.basename(v['name']), v.get('packets'), v.get('sessionsStarted'), v.get('sessionsPresent'))
                             for v in fs.values())
    for k, kill in ((2, False), (3, False), (3, True)):
        env, got, files, kills, nparts = part_run(f'part{k}{"k" if kill else ""}', f'wkpart{k}{"k" if kill else ""}', k, streams, kill=kill)
        try:
            diff = [i for i in want if i in got and want[i] != got[i]]
            for i in diff[:2]:
                a, b = json.loads(want[i]), json.loads(got[i])
                for key in set(a) | set(b):
                    if a.get(key) != b.get(key):
                        log(f'  {i} {key}: K1={str(a.get(key))[:200]} K{k}={str(b.get(key))[:200]}')
            bad = ledger_ok(env, allowed=('done',))
            acc_ok = all((f.get('accounting') or {}).get('partitions') == k for f in env.files()) if k > 1 else True
            ok &= check(f'partition/K{k}{"/kill" if kill else ""}',
                        set(want) == set(got) and not diff and not bad and acc_ok and env.deadletters() == 0,
                        f'docs K1={len(want)} K{k}={len(got)} missing={len(set(want) - set(got))} extra={len(set(got) - set(want))} '
                        f'differing={len(diff)} kills={kills} bad={bad} accounting_merged={acc_ok}')
            ok &= check(f'partition/K{k}{"/kill" if kill else ""}/files', fkey(files) == fkey(files1),
                        f'{len(files)} files docs (K1 {len(files1)})')
        finally:
            env.cleanup()
    return ok


def test_rewrite_chaos(kills=12):
    """pcapWriteMethod=rewrite with kill -9 during rewriting (mid-file progress checkpoints, partial
    output cleanup): ES docs and every rewritten packet equal a clean run; no unfinished files docs."""
    mash, mixed = inputs()
    d = f'{DATA}/rwchaos'
    if not os.path.exists(f'{d}/m2.pcap'):
        os.makedirs(d, exist_ok=True)
        sh(sys.executable, MK, 'split', mixed, f'{d}/m', '3')
        sh(sys.executable, MK, 'split', mash, f'{d}/c', '2')
    streams = [('rm', sorted(glob.glob(f'{d}/m*.pcap'))), ('rc', sorted(glob.glob(f'{d}/c*.pcap')))]
    ok = True
    results = {}
    variants = {
        'rwclean': (1, ''), 'rwchaos': (1, ''), 'rwclean2': (2, ''), 'rwchaos2': (2, ''),
        # several pcapDir entries + localPcapIndex (uncompressed outputs, index files beside the first dir)
        'rwcleanix': (1, 'localPcapIndex=true\nsimpleCompression=none\n'), 'rwchaosix': (1, 'localPcapIndex=true\nsimpleCompression=none\n'),
        # gzip outputs (one gzip stream per file, resumed at a full-flush block boundary)
        'rwcleangz': (1, 'simpleCompression=gzip\n'), 'rwchaosgz': (1, 'simpleCompression=gzip\n'),
    }
    only = os.environ.get('RWCHAOS_ONLY')  # e.g. "gz": just rwcleangz + rwchaosgz
    if only:
        variants = {k: v for k, v in variants.items() if k in (f'rwclean{only}', f'rwchaos{only}')}
    for name, (pt, extra) in variants.items():
        pcapdir = f'{WORK}/{name}-pcap'
        shutil.rmtree(pcapdir, ignore_errors=True)
        dirs = pcapdir if not extra else f'{pcapdir}/a;{pcapdir}/b'
        env = Env(name, f'wk{name}', ttl=3, extra_cfg=f'pcapWriteMethod=rewrite\npcapDir={dirs}\ntimeoutMode=exact\npacketThreads={pt}\n{extra}')
        try:
            for iface, files in streams:
                for i, p in enumerate(files):
                    env.submit(iface, p, final=i == len(files) - 1)
            opts = ('--max-files', '1', '-o', 'checkpointEvery=0.3')
            rnd = random.Random(7)
            n = 0
            phases = {'random': 0, 'progress': 0}
            logp = f'{env.dir}/logs/rw.log'
            while not env.idle([s for s, _ in streams]):
                env.start_worker('rw', *opts, streams=2)
                if name.startswith('rwclean') or n >= kills:
                    env.wait_idle([s for s, _ in streams], timeout=900)
                    break
                mode = rnd.choice(['random', 'progress'])
                t0, size0, killed = time.time(), os.path.getsize(logp), False
                while time.time() - t0 < 20 and env.workers['rw'].poll() is None:
                    if mode == 'random' and time.time() - t0 > rnd.uniform(0.3, 3.0):
                        killed = True
                    elif mode == 'progress':
                        with open(logp) as f:
                            f.seek(size0)
                            if 'recorded' in f.read():
                                time.sleep(rnd.uniform(0.02, 0.4))
                                killed = True
                    if killed:
                        break
                    time.sleep(0.02)
                env.kill('rw')
                n += 1
                phases[mode] += 1
                time.sleep(rnd.uniform(0, 0.5))
            env.wait_idle([s for s, _ in streams], timeout=900)
            docs = es_docs(f'wk{name}')
            files = es_files(f'wk{name}')
            unfinished = [v['name'] for v in files.values() if v.get('finishTimestamp') is None]
            # every packet referenced by a session must be readable at its position: compare the
            # (file, pos) -> record bytes of all docs with the clean run via the doc ids
            pkts = read_session_packets(docs, files)
            # finished rewritten files: byte-identical to the clean run (multiset of content hashes)
            fhash = sorted(hashlib.sha256(open(v['name'], 'rb').read()).hexdigest() for v in files.values()
                           if v['name'].startswith(pcapdir))
            logtxt = open(logp).read() if os.path.exists(logp) else ''
            results[name] = (norm_content(docs, drop=('fileId', 'packetPos', 'node', 'rootId')), pkts, unfinished, n, phases,
                             logtxt.count('removed partial rewritten output'), logtxt.count('progress checkpoint'),
                             ledger_ok(env, allowed=('done',)), env.deadletters(), fhash)
        finally:
            env.cleanup()
    for name, ref in (('rwchaos', 'rwclean'), ('rwchaos2', 'rwclean2'), ('rwchaosix', 'rwcleanix'), ('rwchaosgz', 'rwcleangz')):
        if name not in results:
            continue
        want, got = results[ref], results[name]
        a, b = diff_multisets(want[0], got[0])
        same_pkts = want[1] == got[1]
        same_files = want[9] == got[9] and len(got[9]) > 0
        ok &= check(f'rewrite-chaos/{name}', a == 0 and b == 0 and same_pkts and same_files and not got[2] and not got[7] and got[8] == 0,
                    f'kills={got[3]} {got[4]} docs={len(got[0])} only-clean={a} only-chaos={b} packets_equal={same_pkts} '
                    f'files_identical={same_files} ({len(got[9])} files) '
                    f'({len(got[1])} sessions) unfinished={got[2][:3]} partial_removed={got[5]} progress_ckpts={got[6]} bad={got[7]}')
    return ok


def read_session_packets(docs, files):
    """doc _id -> sha256 of the packets the doc references (read back from the rewritten files)."""
    sys.path.insert(0, f'{REPO}/e2e')
    out = {}
    cache = {}
    for i, s in docs.items():
        pos = expand_local_index(s.get('packetPos') or [], s.get('node'), files)
        h = hashlib.sha256()
        cur = None
        for p in pos:
            if p < 0:
                cur = files.get((s['node'], -p))
                continue
            if cur is None:
                h.update(b'?')
                continue
            data = cache.get(cur['name'])
            if data is None:
                data = cache[cur['name']] = load_rewritten(cur)
            h.update(record_at(data, cur, p))
        out[i] = h.hexdigest()
    return out


def expand_local_index(pos, node, files):
    """localPcapIndex triples [-file, offset, len] -> [-file, positions...] (viewer db.js fixPacketPos)."""
    if not pos or not any(p < 0 and files.get((node, -p), {}).get('packetPosEncoding') == 'localIndex' for p in pos):
        return pos
    out = []
    for k in range(0, len(pos) - 2, 3):
        f = files.get((node, -pos[k]), {})
        out.append(pos[k])
        with open(f['indexFilename'], 'rb') as fh:
            fh.seek(pos[k + 1])
            b = fh.read(pos[k + 2])
        last = gap = 0
        val, shift = 0, 0
        for c in b:
            val |= (c & 0x7f) << shift
            shift += 7
            if c & 0x80:
                if val == 0:
                    val = gap
                gap = val
                last += val
                out.append(last)
                val, shift = 0, 0
    return out


def load_rewritten(fdoc):
    """Uncompressed content of a writer-simple file (zstd blocks, gzip blocks or plain), keyed by block offset."""
    raw = open(fdoc['name'], 'rb').read()
    if fdoc.get('compression') == 'gzip':
        # inflated lazily per block (raw inflate from the block offset, like viewer/pcap.js)
        return {'gzip': raw, 'blocks': {}}
    if fdoc.get('compression') != 'zstd':
        return {'plain': raw}
    import zstandard
    blocks = {}
    off = 0
    d = zstandard.ZstdDecompressor()
    while off < len(raw):
        dobj = d.decompressobj()
        data = dobj.decompress(raw[off:])
        used = len(raw) - off - len(dobj.unused_data)
        blocks[off] = data
        off += used
    return {'blocks': blocks}


def record_at(data, fdoc, pos):
    if 'plain' in data:
        b = data['plain']
        off = pos
    else:
        bits = fdoc.get('uncompressedBits', 16)
        boff, off = pos >> bits, pos & ((1 << bits) - 1)
        if 'gzip' in data and boff not in data['blocks'] and 0 < boff < len(data['gzip']):
            import zlib
            data['blocks'][boff] = zlib.decompressobj(-15).decompress(data['gzip'][boff:], (1 << bits) + 70000)
        b = data['blocks'].get(boff)
        if b is None:
            return b'!missing-block'
    if off + 16 > len(b):
        return b'!short'
    caplen = int.from_bytes(b[off + 8:off + 12], 'little')
    return b[off:off + 16 + caplen]


# ------------------------------------------------------------- Arkime 7: Postgres cluster db

NG_SECTIONS = 3


def pg_inputs():
    """Classic pcap parts and multi-section pcapng parts (NG_SECTIONS sections each)."""
    mash, mixed = inputs()
    d = f'{DATA}/pg'
    if not os.path.exists(f'{d}/n02.pcapng'):
        os.makedirs(d, exist_ok=True)
        sh(sys.executable, MK, 'ngsplit', mixed, f'{d}/n', '3', str(NG_SECTIONS))
        sh(sys.executable, MK, 'split', mash, f'{d}/c', '2')
        sh(sys.executable, MK, 'ngsplit', mash, f'{d}/g', '2', str(NG_SECTIONS))
    return (mash, mixed, sorted(glob.glob(f'{d}/n*.pcapng')), sorted(glob.glob(f'{d}/c*.pcap')),
            sorted(glob.glob(f'{d}/g*.pcapng')))


def test_pg_split():
    """Postgres cluster db: split invariance with multi-section pcapng in place (== the unsplit classic
    pcap by session content), one files doc per section, Postgres files docs / sequence consistent."""
    mash, mixed, nfiles, cfiles, gfiles = pg_inputs()
    env = Env('pgsplit', 'wkpgsplit', pg=True)
    try:
        ok = True
        wants = {}
        for src, tag, parts in ((mixed, 'mixed', nfiles), (mash, 'mash', gfiles), (mash, 'mashc', cfiles)):
            if src not in wants:  # the same whole file again would be a duplicate
                run_single(env, f'{tag}-whole', [src])
                wants[src] = norm_content(es_docs('wkpgsplit', f'if-{tag}-whole'))
            want = wants[src]
            run_single(env, f'{tag}-split', parts, worker_opts=('--max-files', '1'))
            got = norm_content(es_docs('wkpgsplit', f'if-{tag}-split'))
            a, b = diff_multisets(want, got)
            ok &= check(f'pgsplit/{tag}', a == 0 and b == 0 and len(want) > 0, f'{len(want)} sessions, only-whole={a} only-split={b}')
        bad = pg_consistency(env, 'wkpgsplit', NG_SECTIONS)
        nfd = len(pg_files('wkpgsplit'))
        ok &= check('pgsplit/files', not bad and nfd == 2 + len(cfiles) + NG_SECTIONS * (len(nfiles) + len(gfiles)),
                    f'{nfd} files docs, problems={bad[:5]}')
        led = ledger_ok(env)
        ok &= check('pgsplit/ledger', not led and env.deadletters() == 0, f'bad={led} dead={env.deadletters()}')
        return ok
    finally:
        env.cleanup()


def test_pg_part():
    """Postgres cluster db, hash-partitioned streams: K=2 (with kill -9; the coordinator writes the
    summed session counters through elasticsearch.clusterDbUrl), K=2 without it (the worker
    completing the last partition writes them) and K=2 without it where that worker is killed right
    after the merging complete (a later lease answer hands the counters to a worker) == K=1: sessions
    by _id and _source, files docs (per section) with the summed session counters, none pending."""
    _, _, nfiles, cfiles, _ = pg_inputs()
    streams = [('qn', nfiles), ('qc', cfiles)]
    env1, want, files1, _, _ = part_run('pgpart1', 'wkpgpart1', 1, streams, pg=True)
    env1.cleanup()
    ok = True
    for tag, kill, coord, kam in (('kill', True, True, False), ('workerwrites', False, False, False), ('killmerge', False, False, True)):
        env, got, files, kills, _ = part_run(f'pgpart2{tag}', f'wkpgpart2{tag}', 2, streams, kill=kill, pg=True, pg_coord=coord, kill_after_merge=kam)
        try:
            pending = requests.get(f'{env.url}/v1/status').json().get('files_counters_pending')
            logs = ''.join(open(p).read() for p in glob.glob(f'{env.dir}/logs/w*.log'))
            faults, handed = logs.count('ARK_WORKER_FAULT=kill-after-merge'), logs.count('merged files doc counters handed out')
            ok &= check(f'pgpart/K2/{tag}/counters', pending == 0 and (not kam or (faults > 0 and handed > 0)),
                        f'pending={pending} kills after merge={faults} handed-out writes={handed}')
            diff = [i for i in want if i in got and want[i] != got[i]]
            ok &= check(f'pgpart/K2/{tag}', set(want) == set(got) and not diff and not ledger_ok(env, allowed=('done',)) and env.deadletters() == 0,
                        f'docs K1={len(want)} K2={len(got)} missing={len(set(want) - set(got))} extra={len(set(got) - set(want))} '
                        f'differing={len(diff)} kills={kills}')
            f1, f2 = norm_files(files1), norm_files(files)
            a, b = diff_multisets(f1, f2)
            ok &= check(f'pgpart/K2/{tag}/files', a == 0 and b == 0 and len(f1) == len(nfiles) * NG_SECTIONS + len(cfiles),
                        f'{len(f2)} files docs (K1 {len(f1)}) only-K1={a} only-K2={b}')
            bad = pg_consistency(env, f'wkpgpart2{tag}', NG_SECTIONS)
            ok &= check(f'pgpart/K2/{tag}/consistency', not bad, f'problems={bad[:5]}')
        finally:
            env.cleanup()
    return ok


def test_pg_chaos(kills=20):
    """Postgres cluster db: kill -9 the worker at random points; sessions (fileId/packetPos resolved
    through the Postgres files docs, per section) and files docs == a clean run; consistent."""
    _, _, _, cfiles, gfiles = pg_inputs()
    d = f'{DATA}/pg'
    if not os.path.exists(f'{d}/b03.pcapng'):
        big = data('mixed60.pcap', 'slice', '/home/ubuntu/bench-data/mixed.pcap', f'{DATA}/mixed60.pcap', '60')
        sh(sys.executable, MK, 'ngsplit', big, f'{d}/b', '4', str(NG_SECTIONS))
    bfiles = sorted(glob.glob(f'{d}/b*.pcapng'))
    streams = [('xb', bfiles), ('xc', cfiles), ('xg', gfiles)]
    ifaces = [s for s, _ in streams]
    clean = Env('pgclean', 'wkpgclean', pg=True)
    env = Env('pgchaos', 'wkpgchaos', ttl=3, pg=True)
    try:
        for e in (clean, env):
            for iface, files in streams:
                for i, p in enumerate(files):
                    e.submit(iface, p, final=i == len(files) - 1)
        clean.start_worker('clean', '--max-files', '1', streams=2)
        clean.wait_idle(ifaces)
        cfiles_docs = section_named(pg_files('wkpgclean'))
        want = norm_full(es_docs('wkpgclean'), cfiles_docs)
        rnd = random.Random(7)
        n = 0
        opts = ('--max-files', '1', '-o', 'checkpointEvery=0.3')
        while not env.idle(ifaces):
            env.start_worker('chaos', *opts, streams=2)
            if n >= kills:
                break
            t0 = time.time()
            limit = rnd.uniform(0.3, 3.0)
            while time.time() - t0 < limit and env.workers['chaos'].poll() is None:
                time.sleep(0.02)
            env.kill('chaos')
            n += 1
            time.sleep(rnd.uniform(0, 1.0))
        env.wait_idle(ifaces, timeout=900)
        xfiles = section_named(pg_files('wkpgchaos'))
        got = norm_full(es_docs('wkpgchaos'), xfiles)
        diff = [i for i in want if i in got and want[i] != got[i]]
        for i in diff[:2]:
            a, b = json.loads(want[i]), json.loads(got[i])
            for k in set(a) | set(b):
                if a.get(k) != b.get(k):
                    log(f'  {i} {k}: want={str(a.get(k))[:200]} got={str(b.get(k))[:200]}')
        ok = check('pgchaos/state', set(want) == set(got) and not diff,
                   f'kills={n} docs want={len(want)} got={len(got)} missing={len(set(want) - set(got))} '
                   f'extra={len(set(got) - set(want))} differing={len(diff)}')
        a, b = diff_multisets(norm_files(cfiles_docs), norm_files(xfiles))
        ok &= check('pgchaos/files', a == 0 and b == 0, f'{len(xfiles)} files docs (clean {len(cfiles_docs)}) only-clean={a} only-chaos={b}')
        bad = pg_consistency(env, 'wkpgchaos', NG_SECTIONS) + pg_consistency(clean, 'wkpgclean', NG_SECTIONS)
        ok &= check('pgchaos/consistency', not bad, f'problems={bad[:5]}')
        led = ledger_ok(env, allowed=('done',))
        ok &= check('pgchaos/ledger', not led and env.deadletters() == 0, f'bad={led} dead={env.deadletters()}')
        return ok
    finally:
        env.cleanup()
        clean.cleanup()


TESTS = {'partition': test_partition, 'rewritechaos': test_rewrite_chaos, 'split': test_split, 'chaos': test_chaos, 'dups': test_dups, 'overlap': test_overlap,
         'finalize': test_finalize, 'multi': test_multi, 'late': test_late, 'drafts': test_drafts,
         'sigterm': test_sigterm, 'grouped': test_grouped, 'budget': test_budget, 'wise': test_wise,
         'pgsplit': test_pg_split, 'pgpart': test_pg_part, 'pgchaos': test_pg_chaos}


def main():
    global KEEP
    ap = argparse.ArgumentParser()
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--only', default=','.join(TESTS))
    ap.add_argument('--kills', type=int, default=24)
    a = ap.parse_args()
    KEEP = a.keep
    ok = True
    for t in a.only.split(','):
        log('=== ', t)
        try:
            if t == 'chaos':
                ok &= bool(test_chaos(a.kills))
            else:
                ok &= bool(TESTS[t]())
        except Exception as e:
            import traceback
            traceback.print_exc()
            check(t, False, f'exception {e}')
            ok = False
    log('=== summary')
    for k, (v, m) in RESULTS.items():
        log('PASS' if v else 'FAIL', k, m)
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
