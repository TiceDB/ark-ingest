#!/usr/bin/env python3
"""Test inputs for the worker tests (classic little-endian µs pcap, linktype 1).

  mkdata.py mash OUT              corpus mash: Arkime test pcaps rebased onto one timeline, merged by time
  mkdata.py slice IN OUT MB [OFF] first MB megabytes (after OFF MB) of a pcap, whole records
  mkdata.py split IN OUTPREFIX N  N files of consecutive records (hourly-style delivery)
  mkdata.py interleave IN A B     two overlapping producers: records alternate between A and B
                                  (records with equal timestamps stay in the same file)
  mkdata.py dupe IN A B           A = all records, B = every other record (exact duplicates of A's)
  mkdata.py ngsplit IN OUTPREFIX N S  N pcapng files of consecutive records, each with S sections
                                  (own SHB + IDB; Arkime 7 keeps them in place, one files doc per section)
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

def ng_block(t, body):
    body += b'\x00' * (-len(body) % 4)
    n = 12 + len(body)
    return struct.pack('<II', t, n) + body + struct.pack('<I', n)

def write_ng(path, lt, sections):
    with open(path, 'wb') as f:
        for recs in sections:
            f.write(ng_block(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1)))
            f.write(ng_block(1, struct.pack('<HHI', lt, 0, 0)))
            for s, us, ol, b in recs:
                ts = s * 1000000 + us
                f.write(ng_block(6, struct.pack('<IIIII', 0, ts >> 32, ts & 0xffffffff, len(b), ol) + b))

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
    elif cmd == 'ngsplit':
        h, recs = read(sys.argv[2])
        n, k = int(sys.argv[4]), int(sys.argv[5])
        per = (len(recs) + n - 1) // n
        for i in range(n):
            part = recs[i*per:(i+1)*per]
            sp = (len(part) + k - 1) // k
            write_ng(f'{sys.argv[3]}{i:02d}.pcapng', h[1], [part[j*sp:(j+1)*sp] for j in range(k)])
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
