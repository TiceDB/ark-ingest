#!/usr/bin/env python3
"""Build seed corpora for the fuzz targets from Arkime's test pcaps (and tests/flows/flowgen.py).

  fuzz/seeds.py ARKIME_TESTS_PCAP_DIR OUT_CORPUS_DIR

Writes OUT/<target>/<name> files in the formats documented in src/fuzzkit.rs: whole small pcaps
(pcap_file), the first records of each pcap (link), per-flow payload scripts grouped by server port or
file name (dns, http, tls, smb, smtp, asn1, tcp_any), flow-export datagrams (flow_export) and a few
hand-made WISE replies (wise_reply).
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

# Must match src/fuzzkit.rs (LINKTYPES and the targets module).
LINKTYPES = [0, 1, 12, 14, 101, 107, 113, 127, 228, 229, 239, 274, 276]
TARGETS = {
    'dns': [(17, 53), (6, 53), (17, 5353), (17, 5355)],
    'http': [(6, 80), (6, 8080), (6, 3128), (6, 1080)],
    'tls': [(6, 443), (17, 443), (17, 4433), (6, 993), (6, 1194), (6, 22)],
    'smb': [(6, 445), (6, 139), (6, 135), (6, 80)],
    'smtp': [(6, 25), (6, 587), (6, 143), (6, 110)],
    'asn1': [(17, 161), (17, 162), (17, 88), (6, 88), (6, 389), (6, 3268), (132, 2905)],
    'tcp_any': [(6, 80), (6, 443), (6, 25), (6, 445), (6, 1234), (17, 53), (17, 1234), (132, 2905)],
}
NAME_GROUPS = [
    ('dns', 'dns'), ('http', 'http'), ('websocket', 'http'), ('socks', 'http'), ('tls', 'tls'), ('ssl', 'tls'),
    ('quic', 'tls'), ('dtls', 'tls'), ('openssl', 'tls'), ('ssh', 'tls'), ('openvpn', 'tls'), ('curl', 'tls'),
    ('badcurve', 'tls'), ('smb', 'smb'), ('dcerpc', 'smb'), ('ntlm', 'smb'), ('smtp', 'smtp'), ('bdat', 'smtp'),
    ('imap', 'smtp'), ('pop3', 'smtp'), ('snmp', 'asn1'), ('krb5', 'asn1'), ('ldap', 'asn1'), ('m3ua', 'asn1'),
]
MAX_SEED = 64 * 1024


def write(out, target, data):
    d = os.path.join(out, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, hashlib.sha1(data).hexdigest()), 'wb') as f:
        f.write(data)


def records(path):
    """Yield (dlt, bytes) for classic pcap and pcapng (EPB/SPB) files."""
    data = open(path, 'rb').read()
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        e = '<' if magic[0] in (0xd4, 0x4d) else '>'
        dlt = struct.unpack(e + 'I', data[20:24])[0] & 0x0fffffff
        o = 24
        while o + 16 <= len(data):
            incl = struct.unpack(e + 'I', data[o + 8:o + 12])[0]
            if incl > 262144:
                return
            yield dlt, data[o + 16:o + 16 + incl]
            o += 16 + incl
    elif magic == b'\x0a\x0d\x0d\x0a':
        e = '<' if data[8:12] == b'\x4d\x3c\x2b\x1a' else '>'
        o, idbs = 0, []
        while o + 12 <= len(data):
            bt, bl = struct.unpack(e + 'II', data[o:o + 8])
            if bl < 12 or o + bl > len(data):
                return
            if bt == 1:
                idbs.append(struct.unpack(e + 'H', data[o + 8:o + 10])[0])
            elif bt == 6:
                iface, _, _, cap = struct.unpack(e + 'IIII', data[o + 8:o + 24])
                if iface < len(idbs):
                    yield idbs[iface], data[o + 28:o + 28 + cap]
            o += bl


def l3(dlt, b):
    """(ethertype-ish 4/6, ip bytes) or None."""
    if dlt == 1:
        o, et = 14, struct.unpack('>H', b[12:14])[0] if len(b) >= 14 else 0
        while et in (0x8100, 0x88a8) and len(b) >= o + 4:
            et = struct.unpack('>H', b[o + 2:o + 4])[0]
            o += 4
        return {0x0800: 4, 0x86dd: 6}.get(et), b[o:]
    if dlt == 113:
        et = struct.unpack('>H', b[14:16])[0] if len(b) >= 16 else 0
        return {0x0800: 4, 0x86dd: 6}.get(et), b[16:]
    if dlt == 0:
        return (4 if b[:1] in (b'\x02',) else 6), b[4:]
    if dlt in (12, 14, 101, 228, 229):
        return (4 if b[:1] and b[0] >> 4 == 4 else 6), b
    return None, b''


def l4(ver, ip):
    """(proto, src, dst, sport, dport, payload|chunks) for TCP/UDP/SCTP over IPv4/IPv6."""
    if ver == 4 and len(ip) >= 20:
        ihl = (ip[0] & 15) * 4
        tot = struct.unpack('>H', ip[2:4])[0]
        if struct.unpack('>H', ip[6:8])[0] & 0x3fff:
            return None
        proto, src, dst, body = ip[9], ip[12:16], ip[16:20], ip[ihl:tot if tot >= ihl else len(ip)]
    elif ver == 6 and len(ip) >= 40:
        proto, src, dst, body = ip[6], ip[8:24], ip[24:40], ip[40:]
    else:
        return None
    if proto == 6 and len(body) >= 20:
        off = (body[12] >> 4) * 4
        return proto, src, dst, *struct.unpack('>HH', body[:4]), body[off:], body[13]
    if proto == 17 and len(body) >= 8:
        return proto, src, dst, *struct.unpack('>HH', body[:4]), body[8:], 0
    if proto == 132 and len(body) >= 12:
        pl, o = b'', 12
        out = []
        while o + 4 <= len(body):
            ct, _, cl = struct.unpack('>BBH', body[o:o + 4])
            if cl < 4:
                break
            if ct == 0 and cl >= 16:
                out.append(body[o + 16:o + cl])
            o += (cl + 3) & ~3
        return proto, src, dst, *struct.unpack('>HH', body[:4]), out, 0
    return None


def flows_of(path):
    flows = {}
    order = []
    for dlt, b in records(path):
        ver, ip = l3(dlt, b)
        if not ver:
            continue
        r = l4(ver, ip)
        if not r:
            continue
        proto, src, dst, sp, dp, pl, flags = r
        a, z = (src, sp), (dst, dp)
        key = (proto,) + tuple(sorted([a, z]))
        if key not in flows:
            client = a
            if proto == 6 and flags & 0x12 == 0x12:
                client = z
            flows[key] = {'proto': proto, 'client': client, 'server': z if client == a else a, 'segs': []}
            order.append(key)
        f = flows[key]
        d = 0 if a == f['client'] else 1
        for p in (pl if isinstance(pl, list) else [pl]):
            if p:
                f['segs'].append((d, p))
    return [flows[k] for k in order]


def group_of(name, f):
    port = f['server'][1]
    groups = [g for g, t in TARGETS.items() if g != 'tcp_any' and (f['proto'], port) in t]
    if not groups:
        groups = [g for k, g in NAME_GROUPS if k in name.lower()]
    return groups or ['tcp_any']


def script(sel, segs):
    v = bytearray([sel])
    for d, p in segs:
        p = p[:0xffff]
        v += bytes([d]) + struct.pack('>H', len(p)) + p
        if len(v) > MAX_SEED:
            break
    return bytes(v)


def main():
    src, out = sys.argv[1], sys.argv[2]
    pcaps = sorted(f for f in os.listdir(src) if f.endswith('.pcap') or f.endswith('.pcapng'))
    for name in pcaps:
        path = os.path.join(src, name)
        raw = open(path, 'rb').read()
        if len(raw) <= MAX_SEED:
            write(out, 'pcap_file', raw)
        recs = []
        for dlt, b in records(path):
            if dlt in LINKTYPES and len(recs) < 40:
                recs.append((dlt, b))
        if recs:
            v = bytearray([LINKTYPES.index(recs[0][0])])
            for dlt, b in recs:
                if dlt == recs[0][0]:
                    v += struct.pack('>H', len(b[:0xffff])) + b[:0xffff]
            write(out, 'link', bytes(v[:MAX_SEED]))
        for f in flows_of(path):
            if not f['segs']:
                continue
            for g in group_of(name, f):
                t = TARGETS[g]
                key = (f['proto'], f['server'][1])
                if key in t:
                    sel = t.index(key)
                else:
                    sel = next((i for i, x in enumerate(t) if x[0] == f['proto']), None)
                    if sel is None:
                        continue
                write(out, g, script(sel, f['segs']))
    # flow exports
    flowgen = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tests', 'flows', 'flowgen.py')
    with tempfile.TemporaryDirectory() as td:
        subprocess.run([sys.executable, flowgen, td, '--flows', '40'], check=True, stdout=subprocess.DEVNULL)
        for name in sorted(os.listdir(td)):
            if not name.endswith('.pcap'):
                continue
            v = bytearray()
            if name.endswith(('-tcp.pcap', '-sctp.pcap')):
                # IPFIX / NetFlow v9 over TCP / SCTP: whole transport packets, flagged 0x8000, selector byte 1 = TCP
                for dlt, b in records(os.path.join(td, name)):
                    ver, ip = l3(dlt, b)
                    if ver != 4 or ip[9] not in (6, 132):
                        continue
                    l4b = ip[(ip[0] & 15) * 4:]
                    v += struct.pack('>H', 0x8000 | (len(l4b) + 1)) + bytes([1 if ip[9] == 6 else 0]) + l4b
            else:
                for f in flows_of(os.path.join(td, name)):
                    for _, p in f['segs']:
                        v += struct.pack('>H', len(p)) + p
            write(out, 'flow_export', bytes(v[:MAX_SEED]))
    # WISE replies: ver 0 and ver 2 with field definitions and one result per item
    defs = [b'field:tags;db:tags;kind:termfield;count:true\0', b'field:wise.str;kind:lotermfield\0']
    v2 = struct.pack('>II', 1700000000, 2) + b'0123456789abcdef0123456789abcdef' + struct.pack('>H', len(defs))
    for d in defs:
        v2 += struct.pack('>H', len(d)) + d
    item = bytes([2, 0, 4]) + b'abc\0' + bytes([1, 3]) + b'xy\0'
    write(out, 'wise_reply', bytes([2]) + v2 + item + bytes([0]))
    write(out, 'wise_reply', bytes([1]) + struct.pack('>II', 1700000000, 0) + item)


if __name__ == '__main__':
    main()
