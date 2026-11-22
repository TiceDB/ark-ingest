#!/usr/bin/env python3
"""Large-scale differential test: upstream Arkime capture vs ark-ingest (--tests output).

Both binaries' --tests stderr output is parsed incrementally (one {"header":..,"body":..} record
at a time) and every session is normalised exactly like oracle/compare.py (same sort_obj, rootId and
@timestamp -> "SET"), then reduced to a 16-byte canonical hash keyed by its identity
(ipProtocol, firstPacket, source ip/port, destination ip/port, packetPos[0]). Only key + hash is
kept in memory. Sessions sharing a key are compared as multisets of hashes. For mismatches the
raw outputs (tee'd to --workdir) are re-scanned for just those keys to print field-level diffs.

Subcommands
  compare  run two sides and diff them
      diff.py compare -c INI -r a.pcap [-r b.pcap ...] [--left upstream] [--right ours]
                      [--right-r chunk1 --right-r chunk2 ...] [--ignore packetPos,fileId]
                      [--workdir DIR] [--show 20] [--max-rescan 2000] [--json out.json]
      A side is "upstream" (arkime capture, run from arkime/tests) or "ours" (ark-ingest).
      --left-r/--right-r override the pcap list per side (e.g. split chunks on one side).
      --ignore drops fields (dotted prefixes) before hashing and drops packetPos[0] from the key.
  mash     merge Ethernet-linktype pcaps into one, each file time-shifted to follow the previous
      diff.py mash OUT.pcap IN.pcap ... [--gap 60]
  split    split a pcap into N chunks at random packet boundaries
      diff.py split IN.pcap OUTPREFIX [--chunks 7] [--seed 1]
Exit status 0 when both sides are identical.
"""
import argparse
import collections
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from compare import sort_obj, flatten  # noqa: E402  -- identical normalisation to compare.py

ARKIME = os.environ.get('ARKIME', '/home/ubuntu/arkime')
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BINS = {
    'upstream': (os.path.join(ARKIME, 'capture', 'capture'), os.path.join(ARKIME, 'tests')),
    'ours': (os.path.join(REPO, 'target', 'release', 'ark-ingest'), None),
}


# ---------------------------------------------------------------- streaming parser
def records(stream):
    """Yield (index, body_text) for each session record in a --tests stderr stream (binary lines)."""
    index = None
    pending = None
    for raw in stream:
        line = raw.decode('utf-8', 'replace')
        if pending is not None:  # body continued on a following line (should not happen)
            pending += line
        else:
            s = line.lstrip(' ,')
            if s.startswith('{"header":'):
                h = s[len('{"header":'):].rstrip().rstrip(',')
                index = json.loads(h).get('index', {}).get('_index')
                continue
            s = line.lstrip()
            if not s.startswith('"body":'):
                continue
            pending = s[len('"body":'):]
        t = pending.rstrip()
        if t.endswith('}'):
            try:
                json.loads(t[:-1])
            except ValueError:
                continue
            yield index, t[:-1]
            pending = None


def drop(body, prefixes):
    for p in prefixes:
        parts = p.split('.')
        o = body
        for k in parts[:-1]:
            o = o.get(k) if isinstance(o, dict) else None
            if o is None:
                break
        if isinstance(o, dict):
            o.pop(parts[-1], None)


def normalise(index, text, ignore):
    b = json.loads(text)
    pp0 = (b.get('packetPos') or [None])[0]
    if 'rootId' in b:
        b['rootId'] = 'SET'
    if '@timestamp' in b:
        b['@timestamp'] = 'SET'
    sort_obj('', b)
    if ignore:
        drop(b, ignore)
    src, dst = b.get('source', {}), b.get('destination', {})
    ident = (b.get('ipProtocol'), b.get('firstPacket'), src.get('ip'), src.get('port'), dst.get('ip'), dst.get('port'))
    key_t = ident if ignore else ident + (pp0,)
    key = hashlib.blake2b(repr(key_t).encode(), digest_size=12).digest()
    return key, key_t, index, b


def canon_hash(index, b):
    return hashlib.blake2b(json.dumps({'_index': index, 'body': b}, sort_keys=True, separators=(',', ':'),
                                      ensure_ascii=False).encode(), digest_size=16).digest()


# ---------------------------------------------------------------- run one side
def run_side(side, ini, pcaps, raw_path, ignore, extra_opts):
    exe, cwd = BINS[side]
    cmd = [exe, '--tests', '-c', os.path.abspath(ini), '-n', 'test'] + extra_opts
    for p in pcaps:
        cmd += ['-r', os.path.abspath(p)]
    t0 = time.time()
    m = {}
    n = 0
    with open(raw_path, 'wb') as tee, open(raw_path + '.log', 'wb') as log:
        proc = subprocess.Popen(cmd, cwd=cwd, stdout=log, stderr=subprocess.PIPE)

        def teed():
            for line in proc.stderr:
                tee.write(line)
                yield line
        for index, text in records(teed()):
            key, _, idx, b = normalise(index, text, ignore)
            h = canon_hash(idx, b)
            cur = m.get(key)
            if cur is None:
                m[key] = h
            elif isinstance(cur, list):
                cur.append(h)
            else:
                m[key] = [cur, h]
            n += 1
        rc = proc.wait()
    return {'cmd': ' '.join(cmd), 'cwd': cwd, 'rc': rc, 'sessions': n, 'secs': round(time.time() - t0, 1)}, m


def as_list(v):
    return v if isinstance(v, list) else [v]


# ---------------------------------------------------------------- compare
def cmd_compare(a):
    os.makedirs(a.workdir, exist_ok=True)
    ignore = [p for p in a.ignore.split(',') if p]
    lp = a.left_r or a.r
    rp = a.right_r or a.r
    extra = []
    for o in a.o:
        extra += ['-o', o]
    res = {'left': a.left, 'right': a.right, 'left_pcaps': lp, 'right_pcaps': rp, 'ignore': ignore}
    raws = {}
    maps = {}
    for name, side, pcaps in (('left', a.left, lp), ('right', a.right, rp)):
        raws[name] = os.path.join(a.workdir, f'{a.tag}.{name}.{side}.raw')
        side_o = [x for o in (getattr(a, name + '_o') or []) for x in ('-o', o)]
        info, maps[name] = run_side(side, a.c, pcaps, raws[name], ignore, extra + side_o)
        res[name + '_run'] = info
        print(f'{name:5} {side:8} sessions={info["sessions"]} rc={info["rc"]} {info["secs"]}s  {info["cmd"]}', flush=True)
    L, R = maps['left'], maps['right']
    tot = collections.Counter()
    bad = {}  # key -> kind
    for k, lv in L.items():
        lv = as_list(lv)
        rv = as_list(R.get(k, []))
        lc, rc = collections.Counter(lv), collections.Counter(rv)
        same = sum((lc & rc).values())
        matched = min(len(lv), len(rv))
        tot['identical'] += same
        tot['matched'] += matched
        tot['different'] += matched - same
        tot['missing'] += max(0, len(lv) - len(rv))
        tot['extra'] += max(0, len(rv) - len(lv))
        if len(lv) > 1:
            tot['shared_keys'] += 1
        if same != len(lv) or len(lv) != len(rv):
            bad[k] = 'different' if matched > same else ('missing' if len(lv) > len(rv) else 'extra')
    for k, rv in R.items():
        if k not in L:
            tot['extra'] += len(as_list(rv))
            bad[k] = 'extra'
    tot['left_sessions'] = sum(len(as_list(v)) for v in L.values())
    tot['right_sessions'] = sum(len(as_list(v)) for v in R.values())
    del L, R, maps
    res['totals'] = dict(tot)
    for k in ('left_sessions', 'right_sessions', 'matched', 'identical', 'different', 'missing', 'extra', 'shared_keys'):
        print(f'  {k:15} {tot[k]}')

    if bad:
        # re-scan only the mismatched keys (capped) for field-level diffs
        want = dict(list(bad.items())[:a.max_rescan])
        got = {'left': collections.defaultdict(list), 'right': collections.defaultdict(list)}
        for name in ('left', 'right'):
            with open(raws[name], 'rb') as f:
                for index, text in records(f):
                    key, key_t, idx, b = normalise(index, text, ignore)
                    if key in want:
                        fl = {}
                        flatten('', b, fl)
                        fl['_index'] = idx
                        got[name][key].append((key_t, fl))
        fields = collections.Counter()
        examples = []
        for k, kind in want.items():
            ls, rs = list(got['left'].get(k, [])), list(got['right'].get(k, []))
            # drop exact matches inside a shared-key bucket
            for x in list(ls):
                for y in rs:
                    if x[1] == y[1]:
                        ls.remove(x)
                        rs.remove(y)
                        break
            for x, y in zip(ls, rs):
                for f in sorted(set(x[1]) | set(y[1])):
                    lvv, rvv = x[1].get(f, '<absent>'), y[1].get(f, '<absent>')
                    if lvv != rvv:
                        fields[f] += 1
                        examples.append({'ident': list(x[0]), 'field': f, 'left:' + a.left: lvv, 'right:' + a.right: rvv})
            for x in ls[len(rs):]:
                fields['<missing session>'] += 1
                examples.append({'ident': list(x[0]), 'field': '<missing session>'})
            for y in rs[len(ls):]:
                fields['<extra session>'] += 1
                examples.append({'ident': list(y[0]), 'field': '<extra session>'})
        res['rescanned_keys'] = len(want)
        res['field_counts'] = dict(fields.most_common())
        res['examples'] = examples[:a.show]
        print(f'---- field diffs over {len(want)} re-scanned mismatched keys ----')
        for f, c in fields.most_common(40):
            print(f'  {f:40} {c}')
        for e in examples[:a.show]:
            print('   ', json.dumps(e)[:400])
    if a.json:
        with open(a.json, 'w') as f:
            json.dump(res, f, indent=1)
    ok = not bad and tot['left_sessions'] == tot['right_sessions']
    print('RESULT:', 'IDENTICAL' if ok else 'DIFFERENT')
    return 0 if ok else 1


# ---------------------------------------------------------------- pcap helpers
def pcap_reader(path):
    """Yield (linktype, snaplen) first, then (ts_ns, data) for every packet."""
    with open(path, 'rb') as f:
        h = f.read(24)
        m = h[:4]
        if m == b'\xd4\xc3\xb2\xa1':
            e, ns = '<', False
        elif m == b'\xa1\xb2\xc3\xd4':
            e, ns = '>', False
        elif m == b'\x4d\x3c\xb2\xa1':
            e, ns = '<', True
        elif m == b'\xa1\xb2\x3c\x4d':
            e, ns = '>', True
        else:
            raise ValueError(f'{path}: not a classic pcap')
        snap, lt = struct.unpack(e + 'II', h[16:24])
        yield lt & 0xffff, snap
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            sec, frac, incl, orig = struct.unpack(e + 'IIII', ph)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield (sec * 1_000_000_000 + (frac if ns else frac * 1000), orig, data)


def write_hdr(f, snap, lt):
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, snap, lt))


def write_pkt(f, ts_ns, orig, data):
    us = ts_ns // 1000
    f.write(struct.pack('<IIII', us // 1_000_000, us % 1_000_000, len(data), orig))
    f.write(data)


def cmd_mash(a):
    gap = int(a.gap * 1_000_000_000)
    cursor = None
    used = skipped = pkts = 0
    with open(a.out, 'wb') as out:
        write_hdr(out, 262144, 1)
        for p in a.inputs:
            r = pcap_reader(p)
            lt, _ = next(r)
            if lt != 1:
                skipped += 1
                continue
            first = mx = None
            buf = list(r)
            if not buf:
                skipped += 1
                continue
            first = min(x[0] for x in buf)
            if cursor is None:
                cursor = first
            shift = cursor - first
            for ts, orig, data in buf:
                write_pkt(out, ts + shift, orig, data)
                mx = ts + shift if mx is None or ts + shift > mx else mx
                pkts += 1
            cursor = mx + gap
            used += 1
    print(f'mash: {used} files, {pkts} packets, {skipped} skipped (non-Ethernet/empty) -> {a.out}')


def cmd_split(a):
    r = pcap_reader(a.input)
    lt, snap = next(r)
    # count packets first to choose cut points
    n = sum(1 for _ in pcap_reader(a.input)) - 1
    rnd = random.Random(a.seed)
    cuts = sorted(rnd.sample(range(1, n), a.chunks - 1)) + [n]
    outs = []
    i = 0
    for c, end in enumerate(cuts):
        path = f'{a.prefix}{c + 1}.pcap'
        outs.append(path)
        with open(path, 'wb') as f:
            write_hdr(f, snap, lt)
            while i < end:
                ts, orig, data = next(r)
                write_pkt(f, ts, orig, data)
                i += 1
    print(f'split: {n} packets at cuts {cuts[:-1]} -> {" ".join(outs)}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    c = sp.add_parser('compare')
    c.add_argument('-c', default=os.path.join(REPO, 'oracle', 'compare.ini'))
    c.add_argument('-r', action='append', default=[])
    c.add_argument('-o', action='append', default=[], help='extra -o key=value for both sides')
    c.add_argument('--left', default='upstream', choices=BINS)
    c.add_argument('--right', default='ours', choices=BINS)
    c.add_argument('--left-o', action='append', help='extra -o key=value for the left side only')
    c.add_argument('--right-o', action='append', help='extra -o key=value for the right side only (e.g. timeoutMode=arkime-strict)')
    c.add_argument('--left-r', action='append')
    c.add_argument('--right-r', action='append')
    c.add_argument('--ignore', default='')
    c.add_argument('--workdir', default='/home/ubuntu/large-diff-tmp')
    c.add_argument('--tag', default='run')
    c.add_argument('--show', type=int, default=20)
    c.add_argument('--max-rescan', type=int, default=2000)
    c.add_argument('--json', default='')
    m = sp.add_parser('mash')
    m.add_argument('out')
    m.add_argument('inputs', nargs='+')
    m.add_argument('--gap', type=float, default=60.0, help='seconds between files')
    s = sp.add_parser('split')
    s.add_argument('input')
    s.add_argument('prefix')
    s.add_argument('--chunks', type=int, default=7)
    s.add_argument('--seed', type=int, default=1)
    a = ap.parse_args()
    if a.cmd == 'compare':
        if not (a.r or (a.left_r and a.right_r)):
            ap.error('need -r or --left-r/--right-r')
        sys.exit(cmd_compare(a))
    elif a.cmd == 'mash':
        cmd_mash(a)
    else:
        cmd_split(a)


if __name__ == '__main__':
    main()
