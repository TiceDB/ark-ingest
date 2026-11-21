#!/usr/bin/env python3
"""Feature parity independent of unported parsers.

For every session, the *feature delta* is the set of (field, value) pairs added or removed by a feature
config relative to the base config. Upstream delta = FEAT_GOLDEN - BASE_GOLDEN, ours = FEAT_OURS - BASE_OURS.
Both deltas must be identical; sessions present in only one side of a run are reported too.

Usage: delta.py BASE_GOLDEN FEAT_GOLDEN BASE_OURS FEAT_OURS [--show N] [--ignore f1,f2]
"""
import argparse, collections, glob, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare import load, ident, flatten  # noqa: E402

VOLATILE = ('@timestamp', 'rootId')


def tiekey(s):
    b = s['body']
    n = b.get('network', {})
    return (b.get('lastPacket', 0), n.get('packets', 0), n.get('bytes', 0), b.get('totDataBytes', 0),
            json.dumps(b.get('source', {}).get('mac'), sort_keys=True))


def pairs(s, ignore):
    out = {}
    flatten('', s['body'], out)
    res = set()
    for k, v in out.items():
        if k in VOLATILE or k.endswith('Cnt') or k.endswith('-cnt') or any(k.startswith(i) for i in ignore):
            continue
        if isinstance(v, list):
            for x in v:
                res.add((k, json.dumps(x, sort_keys=True)))
        else:
            res.add((k, json.dumps(v, sort_keys=True)))
    return res


def index(path, ignore):
    try:
        ss = load(path)
    except Exception:
        return {}
    d = collections.defaultdict(list)
    for s in ss:
        d[ident(s)].append((tiekey(s), pairs(s, ignore)))
    # sessions with the same identity: order by values no feature changes (not by output order)
    return {k: [p for _, p in sorted(v, key=lambda x: x[0])] for k, v in d.items()}


def delta(base, feat):
    keys = set(base) | set(feat)
    out = {}
    for k in keys:
        b, f = base.get(k, []), feat.get(k, [])
        n = max(len(b), len(f))
        for i in range(n):
            bs = b[i] if i < len(b) else None
            fs = f[i] if i < len(f) else None
            if bs is None:
                out[(k, i)] = ('NEW-SESSION',)
            elif fs is None:
                out[(k, i)] = ('DROPPED-SESSION',)
            else:
                out[(k, i)] = (frozenset(fs - bs), frozenset(bs - fs))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('bg'); ap.add_argument('fg'); ap.add_argument('bo'); ap.add_argument('fo')
    ap.add_argument('--show', type=int, default=0)
    ap.add_argument('--ignore', default='')
    ap.add_argument('--only', default='')
    a = ap.parse_args()
    ignore = [x for x in a.ignore.split(',') if x]
    only = set(x for x in a.only.split(',') if x)
    files = sorted(os.path.basename(p)[:-4] for p in glob.glob(os.path.join(a.fg, '*.raw')))
    tot = ok = files_ok = changed = 0
    for name in files:
        if only and name not in only:
            continue
        p = lambda d: os.path.join(d, name + '.raw')
        du = delta(index(p(a.bg), ignore), index(p(a.fg), ignore))
        do = delta(index(p(a.bo), ignore), index(p(a.fo), ignore))
        bad = []
        for k in set(du) | set(do):
            u = du.get(k, (frozenset(), frozenset()))
            o = do.get(k, (frozenset(), frozenset()))
            if u != (frozenset(), frozenset()):
                changed += 1
            tot += 1
            if u == o:
                ok += 1
            else:
                bad.append((k, u, o))
        if not bad:
            files_ok += 1
        elif a.show:
            print(f'== {name}: {len(bad)} session deltas differ')
            for k, u, o in bad[:a.show]:
                print('  session', k[0], k[1])
                if len(u) == 2 and len(o) == 2:
                    print('    upstream-only +', sorted(u[0] - o[0])[:8], '-', sorted(u[1] - o[1])[:8])
                    print('    ours-only     +', sorted(o[0] - u[0])[:8], '-', sorted(o[1] - u[1])[:8])
                else:
                    print('    upstream', u if len(u) == 1 else '', 'ours', o if len(o) == 1 else '')
    print(f'files with identical feature delta: {files_ok}/{len(files) if not only else len(only)}')
    print(f'sessions with identical feature delta: {ok}/{tot} ({changed} sessions changed by the feature upstream)')
    sys.exit(0 if ok == tot else 1)


if __name__ == '__main__':
    main()
