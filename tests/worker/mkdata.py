#!/usr/bin/env python3
"""Test inputs for the worker tests (classic little-endian µs pcap, linktype 1).

  mkdata.py mash OUT              corpus mash: Arkime test pcaps rebased onto one timeline, merged by time
  mkdata.py slice IN OUT MB [OFF] first MB megabytes (after OFF MB) of a pcap, whole records
  mkdata.py split IN OUTPREFIX N  N files of consecutive records (hourly-style delivery)
  mkdata.py interleave IN A B     two overlapping producers: records alternate between A and B
                                  (records with equal timestamps stay in the same file)
  mkdata.py dupe IN A B           A = all records, B = every other record (exact duplicates of A's)
"""
import glob, os, struct, sys

def read(path):
    d = open(path, 'rb').read()
    if len(d) < 24:
        return None, []
    magic = struct.unpack('<I', d[:4])[0]
    if magic != 0xa1b2c3d4:
        return None, []
    lt = struct.unpack('<I', d[20:24])[0]
    out, o = [], 24
    while o + 16 <= len(d):
        s, us, cl, ol = struct.unpack('<IIII', d[o:o+16])
        if o + 16 + cl > len(d):
            break
        out.append([s, us, ol, d[o+16:o+16+cl]])
        o += 16 + cl
    return (d[:24], lt), out

def write(path, hdr, recs):
    with open(path, 'wb') as f:
        f.write(hdr)
        for s, us, ol, b in recs:
            f.write(struct.pack('<IIII', s, us, len(b), ol))
            f.write(b)

HDR = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)

def mash(out):
    files = sorted(glob.glob('/home/ubuntu/arkime/tests/pcap/*.pcap'))
    allrecs = []
    base = 1700000000
    k = 0
    for p in files:
        h, recs = read(p)
        if not h or h[1] != 1 or not recs or len(recs) > 20000:
            continue
        t0 = recs[0][0]
        if any(r[0] < t0 or r[0] - t0 > 86400 for r in recs):
            continue
        off = base + k * 5 - t0
        for i, r in enumerate(recs):
            allrecs.append((r[0] + off, r[1], k, i, r[2], r[3]))
        k += 1
    allrecs.sort()
    write(out, HDR, [[s, us, ol, b] for s, us, _, _, ol, b in allrecs])
    print(f'{out}: {k} pcaps, {len(allrecs)} records')

def main():
    cmd = sys.argv[1]
    if cmd == 'mash':
        mash(sys.argv[2])
    elif cmd == 'slice':
        h, recs = read(sys.argv[2])
        mb = float(sys.argv[4]) * 1e6
        off = float(sys.argv[5]) * 1e6 if len(sys.argv) > 5 else 0
        out, n, skip = [], 0, 0
        for r in recs:
            if skip < off:
                skip += 16 + len(r[3])
                continue
            n += 16 + len(r[3])
            if n > mb:
                break
            out.append(r)
        write(sys.argv[3], h[0], out)
    elif cmd == 'split':
        h, recs = read(sys.argv[2])
        n = int(sys.argv[4])
        per = (len(recs) + n - 1) // n
        for i in range(n):
            write(f'{sys.argv[3]}{i:02d}.pcap', h[0], recs[i*per:(i+1)*per])
    elif cmd == 'interleave':
        h, recs = read(sys.argv[2])
        a, b, side, last = [], [], 0, None
        for r in recs:
            t = (r[0], r[1])
            if t != last:
                side ^= 1
            last = t
            (a if side else b).append(r)
        write(sys.argv[3], h[0], a)
        write(sys.argv[4], h[0], b)
    elif cmd == 'dupe':
        h, recs = read(sys.argv[2])
        write(sys.argv[3], h[0], recs)
        write(sys.argv[4], h[0], recs[::2])
    else:
        print(__doc__)
        sys.exit(2)

if __name__ == '__main__':
    main()
