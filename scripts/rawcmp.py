#!/usr/bin/env python3
"""Compare ark-ingest --tests outputs byte for byte (ignoring the wall-clock @timestamp).

  rawcmp.py A_DIR B_DIR [--sorted] [--mask-rootid]   compare every A_DIR/*.raw with B_DIR/*.raw
  rawcmp.py --digest FILE [--sorted]                 print "<docs> <sha256>" of one output

--sorted compares the multiset of documents (order independent: multi-shard runs emit documents in a
different interleaving). --mask-rootid also blanks rootId values (they embed a creation key).
Documents are taken one per output line pair (`{"header":...` / `"body":...`), as TestsSink writes them.
"""
import hashlib
import os
import re
import sys

TS = re.compile(rb'"@timestamp":\d+')
RID = re.compile(rb'"rootId":"[^"]*"')
HDR = re.compile(rb'^  ,?')


def docs(path, mask_rootid):
    out = []
    with open(path, 'rb') as f:
        lines = f.read().split(b'\n')
    cur = None
    for line in lines:
        if line.startswith(b'  {"header"') or line.startswith(b'  ,{"header"'):
            cur = HDR.sub(b'', line)
        elif line.startswith(b'  "body":') and cur is not None:
            b = TS.sub(b'"@timestamp":0', line)
            if mask_rootid:
                b = RID.sub(b'"rootId":"X"', b)
            out.append(cur + b'\n' + b)
            cur = None
    return out


def digest(path, sort, mask):
    d = docs(path, mask)
    if sort:
        d.sort()
    h = hashlib.sha256()
    for x in d:
        h.update(x)
        h.update(b'\n')
    return len(d), h.hexdigest()


def main():
    a = sys.argv[1:]
    sort = '--sorted' in a
    mask = '--mask-rootid' in a
    a = [x for x in a if not x.startswith('--sorted') and x != '--mask-rootid']
    if a and a[0] == '--digest':
        n, h = digest(a[1], sort, mask)
        print(n, h)
        return 0
    da, db = a[0], a[1]
    bad = n = 0
    for name in sorted(os.listdir(da)):
        if not name.endswith('.raw'):
            continue
        n += 1
        x = digest(os.path.join(da, name), sort, mask)
        y = digest(os.path.join(db, name), sort, mask) if os.path.exists(os.path.join(db, name)) else None
        if x != y:
            bad += 1
            print('DIFF', name, x[0], y[0] if y else '-')
    print(f'compared {n} files, {bad} differ')
    return 1 if bad else 0


sys.exit(main())
