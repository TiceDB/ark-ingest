# usage: mkpcapng-sections.py out.pcapng in1.pcap [in2.pcap ...] [-- in3.pcap ...] [--late in4.pcap]
# Each '--' starts a new section (SHB). Inside a section every input gets one IDB and its records follow
# (all IDBs first). '--late X' adds X's IDB after the section's first packet (an IDB mid-section).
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
sections, cur, late = [], [], False
for a in sys.argv[2:]:
    if a == '--':
        sections.append(cur); cur = []
    elif a == '--late':
        late = True
    else:
        cur.append((rd(a), late)); late = False
sections.append(cur)
out = b''
for sec in sections:
    out += blk(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1))
    early = [x for x in sec if not x[1]]
    lates = [x for x in sec if x[1]]
    order = early + lates
    for (lt, _), _l in early:
        out += blk(1, struct.pack('<HHI', lt, 0, 262144))
    first = True
    for i, ((lt, recs), is_late) in enumerate(order):
        if is_late:
            out += blk(1, struct.pack('<HHI', lt, 0, 262144))
        for s, us, data, ol in recs:
            ts = s * 1000000 + us
            out += blk(6, struct.pack('<IIIII', i, ts >> 32, ts & 0xffffffff, len(data), ol) + data)
open(sys.argv[1], 'wb').write(out)
