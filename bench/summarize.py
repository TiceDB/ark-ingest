#!/usr/bin/env python3
"""Summarize bench/results-final.jsonl: markdown tables (stdout) + chart-friendly CSV (bench/results-final.csv)."""
import csv
import json
import os
import statistics
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
src = sys.argv[1] if len(sys.argv) > 1 else f'{HERE}/results-final.jsonl'
rows_all = [json.loads(ln) for ln in open(src) if ln.strip()]
rows = [r for r in rows_all if not r.get('excluded')]
# Session docs expected in Elasticsearch. Arkime (db.c:664) does not save a session without packet positions
# unless --dryrun; on mixed.pcap that drops 89,164 empty trailing mid-save segments of the 369,164 --tests docs.
EXPECTED = {'scan': 500000, 'scan5': 2500000, 'mixed': 280000, 'bulk': 48}
GROUND_TRUTH = {'scan': 500000, 'scan5': None, 'mixed': 369164, 'bulk': 48}  # upstream --tests docs

CSV_COLS = ['phase', 'tool', 'mode', 'workload', 'threads', 'variant', 'rep', 'memmax', 'rc', 'killed', 'wall_s', 'user_s',
            'sys_s', 'cpu_s', 'max_rss_mb', 'input_mb', 'mb_per_s', 'packets', 'kpkts_per_s', 'docs', 'expected_docs',
            'missing_docs', 'es_cpu_s', 'es_rx_mb', 'es_store_mb', 'es_index_time_s', 'es_bulk_requests',
            'ours_bulks', 'ours_retries', 'log_match_lines']


def docs(r):
    if r['mode'] == 'es':
        return r.get('es_docs')
    return r.get('ours_docs_built')


def expected(r):
    if r.get('variant') == 'mp' and r['workload'] == 'bulk':
        return None  # maxPackets=65535 changes the number of mid-save docs
    return EXPECTED[r['workload']]


def write_csv():
  with open(f'{HERE}/results-final.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, CSV_COLS, extrasaction='ignore')
    w.writeheader()
    for r in rows:
        o = dict(r)
        o['docs'] = docs(r)
        o['expected_docs'] = expected(r)
        if o['docs'] is not None and o['expected_docs'] and r['mode'] == 'es':
            o['missing_docs'] = o['expected_docs'] - o['docs']
        if 'es_store_bytes' in r:
            o['es_store_mb'] = round(r['es_store_bytes'] / 1e6, 1)
            o['es_index_time_s'] = round(r['es_index_time_ms'] / 1e3, 1)
        w.writerow(o)


def med(vals, fmt='{:.1f}'):
    vals = [v for v in vals if v is not None]
    if not vals:
        return '-'
    m = statistics.median(vals)
    if len(vals) == 1 or min(vals) == max(vals):
        return fmt.format(m)
    return f'{fmt.format(m)} ({fmt.format(min(vals))}–{fmt.format(max(vals))})'


# phase tag: the python phase (mixed, t1, variants default/py) ran right after the dryrun phase
first_py = min((i for i, r in enumerate(rows) if r.get('variant') == 'py'), default=None)
for i, r in enumerate(rows):
    if r['mode'] == 'es':
        r['phase'] = 'es'
    elif r.get('variant', '').startswith('mem'):
        r['phase'] = 'mem'
    elif first_py is not None and i >= first_py - 2 and r['workload'] == 'mixed' and r['variant'] in ('default', 'py'):
        r['phase'] = 'python'
    else:
        r['phase'] = 'dryrun'

groups = defaultdict(list)
for r in rows:
    if r['phase'] == 'python':
        continue
    groups[(r['mode'], r.get('variant', 'default'), r['workload'], r['threads'], r['tool'])].append(r)

WORDER = ['scan', 'scan5', 'mixed', 'bulk']


def key_sort(k):
    return (WORDER.index(k[2]), k[3], k[4])


def ok_runs(g):
    return [r for r in g if r['rc'] == 0]


def table_dryrun(variant):
    print(f'\n| workload | thr | tool | runs ok | wall s | CPU s (user+sys) | peak RSS MB | MB/s | kpkt/s | docs |')
    print('|---|---|---|---|---|---|---|---|---|---|')
    for k in sorted((k for k in groups if k[0] == 'dryrun' and k[1] == variant), key=key_sort):
        g = groups[k]
        ok = ok_runs(g)
        d = sorted({docs(r) for r in ok if docs(r) is not None})
        dtxt = ', '.join(str(x) for x in d) if d else ('(--tests: %s)' % GROUND_TRUTH[k[2]] if ok else '-')
        if not ok:
            rss = med([r['max_rss_mb'] for r in g], '{:.0f}')
            print(f'| {k[2]} | {k[3]} | {k[4]} | 0/{len(g)} (killed, rc {g[0]["rc"]}) | {med([r["wall_s"] for r in g])} | - | {rss} at kill | - | - | - |')
            continue
        print(f'| {k[2]} | {k[3]} | {k[4]} | {len(ok)}/{len(g)} | {med([r["wall_s"] for r in ok])} | '
              f'{med([r["cpu_s"] for r in ok])} | {med([r["max_rss_mb"] for r in ok], "{:.0f}")} | '
              f'{med([r["mb_per_s"] for r in ok])} | {med([r["kpkts_per_s"] for r in ok])} | {dtxt} |')


def table_es(variant):
    print(f'\n| workload | thr | tool | runs ok | wall s | CPU s | peak RSS MB | docs per run (expected) | ES CPU s | ES rx MB | store MB | index time s | bulk reqs |')
    print('|---|---|---|---|---|---|---|---|---|---|---|---|---|')
    for k in sorted((k for k in groups if k[0] == 'es' and k[1] == variant), key=key_sort):
        g = groups[k]
        ok = ok_runs(g)
        ex = expected(g[0])
        dl = ', '.join(str(r.get('es_docs')) for r in g)
        print(f'| {k[2]} | {k[3]} | {k[4]} | {len(ok)}/{len(g)} | {med([r["wall_s"] for r in g])} | '
              f'{med([r["cpu_s"] for r in g])} | {med([r["max_rss_mb"] for r in g], "{:.0f}")} | {dl} ({ex if ex else "n/a"}) | '
              f'{med([r.get("es_cpu_s") for r in g])} | {med([r.get("es_rx_mb") for r in g])} | '
              f'{med([r.get("es_store_bytes", 0) / 1e6 for r in g])} | {med([r.get("es_index_time_ms", 0) / 1e3 for r in g])} | '
              f'{med([r.get("es_bulk_requests") for r in g], "{:.0f}")} |')


def table_mem():
    print('\n| workload | limit | tool | result per run | wall s | peak RSS MB | docs |')
    print('|---|---|---|---|---|---|---|')
    ks = sorted((k for k in groups if k[0] == 'dryrun' and k[1].startswith('mem')),
                key=lambda k: (WORDER.index(k[2]), -{'mem2G': 2048, 'mem1G': 1024, 'mem512M': 512}[k[1]], k[4]))
    for k in ks:
        g = groups[k]
        res = ', '.join('ok' if r['rc'] == 0 else f'killed (rc {r["rc"]})' for r in g)
        d = sorted({docs(r) for r in g if r['rc'] == 0 and docs(r) is not None})
        dtxt = ', '.join(map(str, d)) if d else ('completed (= ground truth)' if any(r['rc'] == 0 for r in g) else 'none')
        print(f'| {k[2]} | {k[1][3:]} | {k[4]} | {res} | {med([r["wall_s"] for r in g])} | '
              f'{med([r["max_rss_mb"] for r in g], "{:.0f}")} | {dtxt} |')


def table_py():
    print('\n| tool | python | runs ok | wall s | CPU s | peak RSS MB |')
    print('|---|---|---|---|---|---|')
    for tool in ('arkime', 'ours'):
        for v in ('default', 'py'):
            g = [r for r in rows if r.get('phase') == 'python' and r['tool'] == tool and r.get('variant') == v]
            ok = ok_runs(g)
            print(f'| {tool} | {"on (benchget.py)" if v == "py" else "off"} | {len(ok)}/{len(g)} | {med([r["wall_s"] for r in ok])} | '
                  f'{med([r["cpu_s"] for r in ok])} | {med([r["max_rss_mb"] for r in ok], "{:.0f}")} |')


write_csv()
what = sys.argv[2] if len(sys.argv) > 2 else 'all'
if what in ('all', 'dryrun'):
    print('### dryrun default'); table_dryrun('default')
    print('\n### dryrun mp'); table_dryrun('mp')
if what in ('all', 'py'):
    print('\n### python'); table_py()
if what in ('all', 'mem'):
    print('\n### mem'); table_mem()
if what in ('all', 'es'):
    print('\n### es default'); table_es('default')
    print('\n### es mp'); table_es('mp')
