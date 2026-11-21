#!/usr/bin/env python3
"""Per-interface deletion benchmark: shared vs grouped index layout (PLAN §4.11, docs/DELETION.md).

Loads N session docs for M interfaces (node `if-bNN`) into BOTH layouts at once:
  shared : `<p>_sessions3-261121`              one daily index, --shards primaries
  grouped: `<p>_g<GGG>_sessions3-261121`       --groups indices x 1 primary, interface i -> group i % G
Docs are copies of real ark-ingest session docs (`--base`: an `ark-ingest --tests` stderr JSON) with
node, ports, timestamps and ids varied so stored fields don't dedupe. Mappings come from the
cluster's `arkime_sessions3_template` + `arkime_sessions3_ecs_template` (cloned to `<p>_*`).

Then measures (wall time, ES container CPU from the cgroup, docs/store/segments before and after):
  shared_dbq           _delete_by_query term node on the shared index
  grouped_dbq_all      same on all grouped indices (what you get without the group history)
  grouped_dbq_group    same limited to the interface's group indices
  expunge_shared       _forcemerge?only_expunge_deletes=true on the shared index
  expunge_group        same on the group index
  grouped_drop         DELETE of one whole group index (a dedicated group)
Everything is deleted by exact name at the end (also on error). Results: JSON lines to --out.
"""
import argparse
import json
import os
import random
import sys
import threading
import time
import urllib.error
import urllib.request
import queue

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from measure import container_paths, es_cpu_usec  # noqa: E402

ES = os.environ.get('ES', 'http://localhost:9200')
DAY = '261121'


def es(method, path, body=None, ndjson=False, timeout=7200):
    data = None
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    req = urllib.request.Request(ES + path, data=data, method=method)
    if data is not None:
        req.add_header('Content-Type', 'application/x-ndjson' if ndjson else 'application/json')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            t = r.read()
            return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'{method} {path}: {e.code} {e.read()[:500]!r}') from None


class Bench:
    def __init__(self, a):
        self.a = a
        self.p = a.prefix.rstrip('_') + '_'
        self.shared = f'{self.p}sessions3-{DAY}'
        self.groups = [f'{self.p}g{g:03d}_sessions3-{DAY}' for g in range(a.groups)]
        self.templates = [f'{self.p}bench_sessions3_template', f'{self.p}bench_sessions3_ecs_template']
        self.cpu_stat, _ = container_paths(a.es_container)
        self.results = []

    # -------------------------------------------------------------- setup / teardown
    def setup(self):
        for src, dst in zip(('arkime_sessions3_template', 'arkime_sessions3_ecs_template'), self.templates):
            t = es('GET', f'/_template/{src}')[src]
            t['index_patterns'] = [f'{self.p}*sessions3-*']
            t.setdefault('settings', {}).setdefault('index', {}).setdefault('routing', {}) \
                .setdefault('allocation', {})['total_shards_per_node'] = '-1'
            es('PUT', f'/_template/{dst}', t)
        common = {'number_of_replicas': 0, 'refresh_interval': '-1', 'routing.allocation.total_shards_per_node': -1}
        es('PUT', f'/{self.shared}', {'settings': {'index': dict(common, number_of_shards=self.a.shards)}})
        for g in self.groups:
            es('PUT', f'/{g}', {'settings': {'index': dict(common, number_of_shards=1)}})

    def cleanup(self):
        for i in [self.shared] + self.groups:
            try:
                es('DELETE', f'/{i}?ignore_unavailable=true')
            except Exception as e:  # noqa: BLE001
                print('cleanup', i, e)
        for t in self.templates:
            try:
                es('DELETE', f'/_template/{t}')
            except Exception:  # noqa: BLE001
                pass

    # -------------------------------------------------------------- load
    def base_docs(self):
        d = json.load(open(self.a.base))['sessions3']
        return [x['body'] for x in d]

    def load(self):
        base = self.base_docs()
        rnd = random.Random(42)
        per = self.a.docs // self.a.interfaces
        total = per * self.a.interfaces
        q = queue.Queue(maxsize=4)
        errors = []

        def sender():
            while True:
                b = q.get()
                if b is None:
                    return
                for attempt in range(20):
                    try:
                        r = es('POST', '/_bulk', b, ndjson=True)
                        if r.get('errors'):
                            bad = [it for it in r['items'] if it['index'].get('error')]
                            if any(it['index'].get('status') == 429 for it in bad):
                                raise RuntimeError('429')
                            errors.append(bad[0]['index']['error'])
                        break
                    except Exception:  # noqa: BLE001
                        time.sleep(2 + attempt)

        th = [threading.Thread(target=sender, daemon=True) for _ in range(self.a.senders)]
        for t in th:
            t.start()
        t0 = time.time()
        buf = []
        n = 0
        t_base = 1795219200000  # 2026-11-21 00:00 UTC
        # Interleaved: every interface writes all day long, like the real ingest.
        for k in range(per):
            for i in range(self.a.interfaces):
                d = dict(rnd.choice(base))
                d['node'] = f'if-b{i:02d}'
                fp = t_base + rnd.randrange(86_400_000)
                dur = d.get('lastPacket', 0) - d.get('firstPacket', 0)
                d['firstPacket'], d['lastPacket'] = fp, fp + max(dur, 0)
                d['packetRange'] = {'gte': fp, 'lte': fp + max(dur, 0)}
                d['@timestamp'] = fp + max(dur, 0) + 1000
                src = dict(d.get('source') or {})
                src['port'] = rnd.randrange(1024, 65535)
                d['source'] = src
                body = json.dumps(d, separators=(',', ':'))
                buf.append('{"index":{"_index":"%s"}}\n%s\n' % (self.shared, body))
                buf.append('{"index":{"_index":"%s"}}\n%s\n' % (self.groups[i % self.a.groups], body))
                n += 1
                if len(buf) >= 2 * self.a.bulk:
                    q.put(''.join(buf))
                    buf = []
            if k % max(1, per // 20) == 0:
                el = time.time() - t0
                print(f'  load {n}/{total} docs ({n / max(el, 1e-9):.0f}/s, {len(errors)} errors)', flush=True)
        if buf:
            q.put(''.join(buf))
        for _ in th:
            q.put(None)
        for t in th:
            t.join()
        el = time.time() - t0
        if errors:
            print('bulk errors (first):', errors[0])
        for i in [self.shared] + self.groups:
            es('PUT', f'/{i}/_settings', {'index': {'refresh_interval': '30s'}})
        es('POST', f'/{self.shared},{",".join(self.groups)}/_refresh')
        self.wait_merges()
        self.record('load', {'docs_per_layout': n, 'wall_s': round(el, 1), 'docs_per_s': round(2 * n / el),
                             'bulk_errors': len(errors)})

    def wait_merges(self):
        for _ in range(600):
            s = es('GET', f'/{self.p}*sessions3-*/_stats/merge')['_all']['primaries']['merges']['current']
            if s == 0:
                return
            time.sleep(2)

    # -------------------------------------------------------------- measuring
    def istats(self, index):
        es('POST', f'/{index}/_refresh')
        s = es('GET', f'/{index}/_stats/docs,store,segments')['_all']['primaries']
        return {'docs': s['docs']['count'], 'deleted_docs': s['docs']['deleted'],
                'store_mb': round(s['store']['size_in_bytes'] / 1e6, 1), 'segments': s['segments']['count']}

    def count(self, index, node):
        return es('POST', f'/{index}/_count?ignore_unavailable=true&allow_no_indices=true',
                  {'query': {'term': {'node': node}}})['count']

    def timed(self, fn):
        es('POST', '/_refresh')  # settle
        time.sleep(3)
        c0 = es_cpu_usec(self.cpu_stat)
        t0 = time.time()
        r = fn()
        wall = time.time() - t0
        cpu = (es_cpu_usec(self.cpu_stat) - c0) / 1e6
        return r, round(wall, 2), round(cpu, 2)

    def dbq(self, label, indices, node, stats_index):
        before = self.istats(stats_index)
        r, wall, cpu = self.timed(lambda: es(
            'POST', f'/{indices}/_delete_by_query?conflicts=proceed&slices=auto&refresh=true'
            '&wait_for_completion=true&ignore_unavailable=true&allow_no_indices=true',
            {'query': {'term': {'node': node}}}))
        after = self.istats(stats_index)
        self.record(label, {'indices': indices, 'node': node, 'deleted': r.get('deleted'),
                            'es_took_ms': r.get('took'), 'wall_s': wall, 'es_cpu_s': cpu,
                            'remaining': self.count(indices, node), 'before': before, 'after': after})

    def expunge(self, label, index):
        before = self.istats(index)
        _, wall, cpu = self.timed(lambda: es('POST', f'/{index}/_forcemerge?only_expunge_deletes=true'))
        self.wait_merges()
        after = self.istats(index)
        self.record(label, {'index': index, 'wall_s': wall, 'es_cpu_s': cpu, 'before': before, 'after': after})

    def drop(self, label, index):
        before = self.istats(index)
        _, wall, cpu = self.timed(lambda: es('DELETE', f'/{index}'))
        self.record(label, {'index': index, 'wall_s': wall, 'es_cpu_s': cpu, 'before': before})

    def record(self, label, res):
        res = dict({'label': label, 'docs': self.a.docs, 'interfaces': self.a.interfaces,
                    'groups': self.a.groups, 'shared_shards': self.a.shards}, **res)
        print(json.dumps(res), flush=True)
        self.results.append(res)
        with open(self.a.out, 'a') as f:
            f.write(json.dumps(res) + '\n')

    def run(self):
        a = self.a
        self.cleanup()
        try:
            self.setup()
            self.load()
            self.record('layout', {'shared': self.istats(self.shared),
                                   'grouped_total': self.istats(f'{self.p}g*_sessions3-*'),
                                   'one_group': self.istats(self.groups[1])})
            # interface 1 lives in group 1; interface 2 in group 2 (used for the "all grouped" variant)
            self.dbq('shared_dbq', self.shared, 'if-b01', self.shared)
            self.dbq('grouped_dbq_group', self.groups[1], 'if-b01', self.groups[1])
            self.dbq('grouped_dbq_all', f'{self.p}g*_sessions3-*', 'if-b02', self.groups[2])
            self.dbq('shared_dbq_2', self.shared, 'if-b03', self.shared)
            if not a.no_expunge:
                self.expunge('expunge_shared', self.shared)
                self.expunge('expunge_group', self.groups[1])
            self.drop('grouped_drop', self.groups[a.groups - 1])
        finally:
            if not a.keep:
                self.cleanup()
                left = es('GET', f'/_cat/indices/{self.p}*?h=index&format=json')
                print('left over indices:', [x['index'] for x in left])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--prefix', default='delbench')
    ap.add_argument('--base', required=True, help='ark-ingest --tests JSON with the base session docs')
    ap.add_argument('--docs', type=int, default=5_000_000)
    ap.add_argument('--interfaces', type=int, default=50)
    ap.add_argument('--groups', type=int, default=10)
    ap.add_argument('--shards', type=int, default=10, help='primaries of the shared daily index')
    ap.add_argument('--bulk', type=int, default=4000, help='docs per layout per bulk request')
    ap.add_argument('--senders', type=int, default=2)
    ap.add_argument('--es-container', default='arkime-elasticsearch')
    ap.add_argument('--no-expunge', action='store_true')
    ap.add_argument('--keep', action='store_true', help='do not delete the indices at the end')
    ap.add_argument('--out', default='delete-results.jsonl')
    a = ap.parse_args()
    Bench(a).run()


if __name__ == '__main__':
    main()
