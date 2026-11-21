# usage: mkpcapng.py out.pcapng in1.pcap in2.pcap ...  (one IDB per input, records concatenated)
import struct, sys
def rd(path):
    d = open(path, 'rb').read()
    m = d[:4]
    e = '<' if m in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
    nano = m in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    lt = struct.unpack(e + 'I', d[20:24])[0]
    off, recs = 24, []
    while off + 16 <= len(d):
        s, us, cl, ol = struct.unpack(e + 'IIII', d[off:off + 16])
        if nano: us //= 1000
        recs.append((s, us, d[off + 16:off + 16 + cl], ol)); off += 16 + cl
    return lt, recs
def blk(t, body):
    pad = (-len(body)) % 4
    L = 12 + len(body) + pad
    return struct.pack('<II', t, L) + body + b'\0' * pad + struct.pack('<I', L)
out = blk(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1))
ins = [rd(p) for p in sys.argv[2:]]
for lt, _ in ins:
    out += blk(1, struct.pack('<HHI', lt, 0, 262144))
for i, (lt, recs) in enumerate(ins):
    for s, us, data, ol in recs:
        ts = s * 1000000 + us
        out += blk(6, struct.pack('<IIIII', i, ts >> 32, ts & 0xffffffff, len(data), ol) + data)
open(sys.argv[1], 'wb').write(out)
