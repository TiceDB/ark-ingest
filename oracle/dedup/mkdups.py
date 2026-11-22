#!/usr/bin/env python3
"""Build pcaps with injected duplicates for the packet dedup oracle (oracle/dedup/run.sh).

mkdups.py dups   in.pcap out.pcap   every packet followed by a copy with the same timestamp; every
                                    second IPv4-over-Ethernet copy gets TTL-1 and a new checksum
                                    (a router duplicate: still the same dedup key)
mkdups.py replay in.pcap out.pcap   the whole file, then the whole file again 3600 s later in packet time
"""
import struct
import sys


def read(path):
    b = open(path, 'rb').read()
    assert struct.unpack('<I', b[:4])[0] in (0xa1b2c3d4, 0xa1b23c4d), 'little-endian classic pcap only'
    hdr, off, recs = b[:24], 24, []
    while off + 16 <= len(b):
        sec, usec, cl, ol = struct.unpack('<IIII', b[off:off + 16])
        recs.append([sec, usec, bytearray(b[off + 16:off + 16 + cl]), ol])
        off += 16 + cl
    return hdr, recs


def write(path, hdr, recs):
    with open(path, 'wb') as f:
        f.write(hdr)
        for sec, usec, data, ol in recs:
            f.write(struct.pack('<IIII', sec, usec, len(data), ol))
            f.write(data)


def router_copy(d):
    d = bytearray(d)
    if len(d) >= 34 and d[12:14] == b'\x08\x00' and d[14] >> 4 == 4 and d[22] > 1:
        d[22] -= 1
        s = (d[24] << 8 | d[25]) + 0x100
        s = (s & 0xffff) + (s >> 16)
        d[24], d[25] = s >> 8, s & 0xff
    return d


mode, src, dst = sys.argv[1:4]
hdr, recs = read(src)
out = []
if mode == 'dups':
    for i, r in enumerate(recs):
        out.append(r)
        out.append([r[0], r[1], router_copy(r[2]) if i % 2 else bytearray(r[2]), r[3]])
else:
    out = recs + [[r[0] + 3600, r[1], r[2], r[3]] for r in recs]
write(dst, hdr, out)
