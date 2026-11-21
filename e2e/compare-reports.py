#!/usr/bin/env python3
"""Compare two check.py reports (e.g. upstream capture vs ark-ingest).

Sessions are matched by (ipProtocol, firstPacket, unordered {src, dst} endpoints).
HARD checks (exit 1 on any difference):
  * both reports PASS on their own, every global endpoint ok in both
  * same set of matched sessions (none missing / extra)
  * per matched session: same endpoint ok/failed status, same src/dst orientation,
    same network.packets, same downloaded-pcap packet count, payload sha256 and ts sha256
SOFT checks (printed as warnings, fail only with --strict):
  * rendered packets-pane HTML hashes, raw src bytes hash, frames counts
  * global summaries: spiview facets, unique values, connections links, files list, fields list

usage: compare-reports.py a.json b.json [--strict] [--max-diffs 30]
"""
import argparse
import json
import sys


def key(s):
    return (s.get('ipProtocol'), s.get('firstPacket'), tuple(sorted([s.get('src'), s.get('dst')])))


def index(report):
    groups = {}
    for s in report['sessions']:
        groups.setdefault(key(s), []).append(s)
    for g in groups.values():
        g.sort(key=lambda s: (s.get('lastPacket') or 0, s.get('network_packets') or 0, s.get('src') or ''))
    return groups


class Diff:
    def __init__(self, max_diffs):
        self.hard, self.soft, self.max = [], [], max_diffs

    def h(self, msg):
        self.hard.append(msg)

    def s(self, msg):
        self.soft.append(msg)


def ep(s, name, field):
    return (s['endpoints'].get(name) or {}).get(field)


def compare_session(a, b, d, label):
    for f in ('src', 'dst', 'network_packets', 'lastPacket'):
        if a.get(f) != b.get(f):
            d.h(f'{label}: {f} {a.get(f)!r} != {b.get(f)!r}')
    for name in sorted(set(a['endpoints']) | set(b['endpoints'])):
        oa, ob = ep(a, name, 'ok'), ep(b, name, 'ok')
        if oa != ob:
            d.h(f'{label}: endpoint {name} ok={oa} vs ok={ob} '
                f'({ep(a, name, "error") or ep(b, name, "error")})')
    for f in ('packets', 'payload_sha256', 'ts_sha256', 'linktype'):
        if ep(a, 'pcap', f) != ep(b, 'pcap', f):
            d.h(f'{label}: pcap {f} {ep(a, "pcap", f)} != {ep(b, "pcap", f)}')
    for name, f in (('packets', 'sha256'), ('packets_hex', 'sha256'), ('packets_frames', 'sha256'),
                    ('packets', 'frames'), ('packets_frames', 'frames'), ('raw_src', 'sha256')):
        if ep(a, name, f) != ep(b, name, f):
            d.s(f'{label}: {name}.{f} differs')


def compare_global(ra, rb, d):
    ga, gb = ra.get('global', {}), rb.get('global', {})
    for name in sorted(set(ga) | set(gb)):
        oa, ob = (ga.get(name) or {}).get('ok'), (gb.get(name) or {}).get('ok')
        if not oa or not ob:
            d.h(f'global {name}: ok={oa} vs ok={ob} '
                f'({(ga.get(name) or {}).get("error") or (gb.get(name) or {}).get("error")})')
    soft_fields = [('spiview', 'spi'), ('unique', 'values'), ('connections', 'link_list'),
                   ('files', 'files'), ('stats', 'totalPackets'), ('stats', 'totalSessions'),
                   ('sessions_pcap', 'packets'), ('tags', 'by_query')]
    for name, f in soft_fields:
        va, vb = (ga.get(name) or {}).get(f), (gb.get(name) or {}).get(f)
        if va != vb:
            d.s(f'global {name}.{f} differs: {json.dumps(va)[:160]} vs {json.dumps(vb)[:160]}')
    fa = set((ga.get('fields') or {}).get('exps') or [])
    fb = set((gb.get('fields') or {}).get('exps') or [])
    if fa != fb:
        d.s(f'fields only in A: {sorted(fa - fb)[:20]}; only in B: {sorted(fb - fa)[:20]}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('a')
    ap.add_argument('b')
    ap.add_argument('--strict', action='store_true', help='treat soft differences as failures')
    ap.add_argument('--max-diffs', type=int, default=30)
    args = ap.parse_args()
    ra, rb = json.load(open(args.a)), json.load(open(args.b))
    d = Diff(args.max_diffs)

    for name, r in (('A', ra), ('B', rb)):
        if not r.get('ok'):
            d.h(f'report {name} did not PASS on its own')
    ma, mb = ra['meta'], rb['meta']
    if ma.get('es_sessions') != mb.get('es_sessions'):
        d.h(f"ES session count {ma.get('es_sessions')} != {mb.get('es_sessions')}")
    if ma.get('sampled') != ma.get('es_sessions') or mb.get('sampled') != mb.get('es_sessions'):
        print('note: reports are sampled; only sessions present in both samples are compared '
              '(use check.py --sample N >= session count for a full comparison)')
    compare_global(ra, rb, d)

    ia, ib = index(ra), index(rb)
    sampled = ma.get('sampled') != ma.get('es_sessions') or mb.get('sampled') != mb.get('es_sessions')
    matched = 0
    for k in sorted(set(ia) | set(ib), key=str):
        la, lb = ia.get(k, []), ib.get(k, [])
        label = f'session proto={k[0]} first={k[1]} {k[2][0]}<->{k[2][1]}'
        if len(la) != len(lb) and not sampled:
            d.h(f'{label}: {len(la)} session(s) in A, {len(lb)} in B')
        for sa, sb in zip(la, lb):
            matched += 1
            compare_session(sa, sb, d, label)

    print(f'A: {args.a} ({ma.get("prefix")}, {ma.get("es_sessions")} sessions, {ma.get("sampled")} checked)')
    print(f'B: {args.b} ({mb.get("prefix")}, {mb.get("es_sessions")} sessions, {mb.get("sampled")} checked)')
    print(f'matched sessions: {matched}')
    for title, lst in (('HARD differences', d.hard), ('soft differences', d.soft)):
        print(f'{title}: {len(lst)}')
        for m in lst[:args.max_diffs]:
            print('  ' + m)
        if len(lst) > args.max_diffs:
            print(f'  ... {len(lst) - args.max_diffs} more')
    fail = bool(d.hard) or (args.strict and bool(d.soft))
    print('COMPARE:', 'FAIL' if fail else 'PASS')
    sys.exit(1 if fail else 0)


if __name__ == '__main__':
    main()
