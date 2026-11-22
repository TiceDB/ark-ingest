#!/usr/bin/env python3
"""Deterministic NetFlow v1 / v5 / v7 / v9 / IPFIX / sFlow v5 export generator for ark-ingest flow tests.

Writes classic pcaps (Ethernet/IPv4/UDP, exporter -> collector) whose UDP payloads are export
datagrams, plus a JSON ground truth of the flows they describe.

  flowgen.py OUTDIR [--flows N] [--seed S]
    OUTDIR/netflow5.pcap  exporter 192.0.2.1 -> 192.0.2.100:2055
    OUTDIR/netflow1.pcap  exporter 192.0.2.5 -> :2055 (NetFlow v1)
    OUTDIR/netflow7.pcap  exporter 192.0.2.6 -> :2055 (NetFlow v7, Catalyst)
    OUTDIR/netflow9.pcap  exporter 192.0.2.2 -> :2055 (templates, options template, IPv6, a data set
                          sent before its template on source id 2)
    OUTDIR/netflow9-tcp.pcap 192.0.2.9 -> :2055 the v9 packets over TCP (segmentation, reordering,
                          retransmission; a second connection with a data packet before its template)
    OUTDIR/netflow9-sctp.pcap 192.0.2.10 -> :2055 the v9 packets over SCTP (as ipfix-sctp)
    OUTDIR/ipfix.pcap     exporter 192.0.2.3 -> :4739 (templates, options template w/ systemInitTime,
                          sysUpTime-relative times, varlen + enterprise fields, RFC 5103 biflow)
    OUTDIR/ipfix-tcp.pcap 192.0.2.7 -> :4739 the IPFIX messages over TCP (segmentation, reordering,
                          retransmission; a second connection whose data set has no template)
    OUTDIR/ipfix-sctp.pcap 192.0.2.8 -> :4739 the IPFIX messages over SCTP (streams, bundling,
                          fragmentation, retransmission)
    OUTDIR/sflow.pcap     agent 192.0.2.4 -> :6343 (flow samples w/ raw Ethernet headers, expanded
                          samples, sampled-IPv4/Ethernet records, extended switch/router/gateway/user/url/mpls/nat/
                          VNI records, an unknown enterprise record, counter + host-sflow counter
                          samples, enterprise samples), sampling rate 100
    OUTDIR/truth.json     the generated flows
"""
import argparse
import ipaddress
import json
import random
import struct

T0 = 1700000000  # 2023-11-14T22:13:20Z
COLLECTOR = '192.0.2.100'


def ip4(s):
    return ipaddress.IPv4Address(s).packed


def ip6(s):
    return ipaddress.IPv6Address(s).packed


def csum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


class Pcap:
    def __init__(self, path):
        self.f = open(path, 'wb')
        self.f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

    def frame(self, ts_ms, data):
        self.f.write(struct.pack('<IIII', ts_ms // 1000, (ts_ms % 1000) * 1000, len(data), len(data)))
        self.f.write(data)

    def udp(self, ts_ms, src, dst, sport, dport, payload):
        self.ip(ts_ms, src, dst, 17, struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload)

    def ip(self, ts_ms, src, dst, proto, l4, ident=[0]):
        ident[0] += 1
        iph = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), ident[0] & 0xffff, 0, 64, proto, 0, ip4(src), ip4(dst))
        iph = iph[:10] + struct.pack('!H', csum(iph)) + iph[12:]
        eth = bytes.fromhex('00d02bd17600') + bytes.fromhex('001122334401') + b'\x08\x00'
        self.frame(ts_ms, eth + iph + l4)

    def tcp(self, ts_ms, src, dst, sport, dport, seq, flags, data=b''):
        self.ip(ts_ms, src, dst, 6, struct.pack('!HHIIBBHHH', sport, dport, seq, 1, 0x50, flags, 65535, 0, 0) + data)

    def sctp(self, ts_ms, src, dst, sport, dport, chunks):
        body = b''
        for c in chunks:
            body += c + b'\0' * ((4 - len(c) % 4) % 4)
        self.ip(ts_ms, src, dst, 132, struct.pack('!HHII', sport, dport, 1, 0) + body)

    def close(self):
        self.f.close()


# ---------------------------------------------------------------------------- flows
def make_flows(n, seed):
    """A list of unidirectional flow records (dicts). Reverse halves carry 'rev_of'."""
    rnd = random.Random(seed)
    fl = []

    def add(src, dst, sp, dp, proto, pk, by, first, last, flags=0, v6=False, rev=None):
        f = dict(src=src, dst=dst, sport=sp, dport=dp, proto=proto, packets=pk, bytes=by,
                 first=T0 * 1000 + first, last=T0 * 1000 + last, flags=flags, v6=v6)
        fl.append(f)
        if rev:
            pk2, by2, fl2 = rev
            rsp, rdp = (0, 0) if proto in (1, 58) else (dp, sp)   # ICMP echo reply: type 0 code 0
            fl.append(dict(src=dst, dst=src, sport=rsp, dport=rdp, proto=proto, packets=pk2, bytes=by2,
                           first=f['first'] + 3, last=max(f['first'] + 3, f['last'] - 1), flags=fl2, v6=v6, rev_of=len(fl) - 1))

    add('10.1.0.1', '93.184.216.34', 40000, 80, 6, 10, 1500, 0, 2500, 0x1b, rev=(8, 9000, 0x1b))
    add('10.1.0.2', '8.8.8.8', 53000, 53, 17, 1, 74, 100, 100, rev=(1, 120, 0))
    add('10.1.0.3', '1.1.1.1', 0, 0x0800, 1, 4, 336, 200, 3200, rev=(4, 336, 0))   # echo request/reply
    add('10.1.0.4', '10.2.0.1', 5555, 22, 6, 1, 60, 300, 300, 0x02)                 # scan, no reverse
    add('10.1.0.5', '10.2.0.9', 0, 0, 47, 20, 4000, 400, 9000, rev=(20, 4100, 0))   # GRE
    add('2001:db8::1', '2001:db8::2', 443, 50000, 6, 30, 40000, 500, 7000, 0x18, v6=True, rev=(25, 2000, 0x18))
    for i in range(n):
        src = '10.%d.%d.%d' % (10 + i % 5, (i // 5) % 250, 1 + i % 250)
        dst = '172.16.%d.%d' % (i % 200, 1 + (i * 7) % 250)
        proto = rnd.choice([6, 6, 17])
        sp, dp = 1024 + rnd.randrange(60000), rnd.choice([80, 443, 53, 25, 8080, 123])
        pk = 1 + rnd.randrange(50)
        first = 1000 + i * 37
        last = first + rnd.randrange(20000)
        rev = (1 + rnd.randrange(50), 0, 0x1a) if rnd.random() < 0.6 else None
        if rev:
            rev = (rev[0], rev[0] * (60 + rnd.randrange(1400)), rev[2] if proto == 6 else 0)
        add(src, dst, sp, dp, proto, pk, pk * (60 + rnd.randrange(1400)), first, last, 0x1b if proto == 6 else 0, rev=rev)
    return fl


def v4_flows(flows):
    return [f for f in flows if not f['v6']]


# ---------------------------------------------------------------------------- flow.* field values
def fxv(i, f):
    """The exporter-only values every format draws from for flow #i (distinct per flow)."""
    v6 = f['v6']
    return dict(
        nh='2001:db8:ff::%x' % (i + 1) if v6 else '198.18.%d.%d' % (i // 250, 1 + i % 250),
        bgp='2001:db8:fe::%x' % (i + 1) if v6 else '198.19.%d.%d' % (i // 250, 1 + i % 250),
        nsa='2001:db8:fd::%x' % (i + 1) if v6 else '203.0.113.%d' % (1 + i % 250),
        nda='2001:db8:fc::%x' % (i + 1) if v6 else '198.51.100.%d' % (1 + i % 250),
        sas=64512 + i % 1000, das=65000 + i % 500, pas=64000 + i % 300, nas=63000 + i % 300,
        inif=1 + i % 7, outif=10 + i % 5, smask=(8 + i % 25) if not v6 else 32 + i % 90,
        dmask=(16 + i % 17) if not v6 else 48 + i % 80, tos=(i * 4) % 256, end=1 + i % 5,
        nsp=30000 + i, ndp=40000 + i, nev=1 + i % 3, ivl=1 + i % 4000, ovl=2 + (i * 3) % 4000,
        mpls=16 + i, mpls2=100000 + i)


# truth: f['fx'][kind] = {db leaf: [values]} (zero values are "not reported": omitted)
FX_KEYS = dict(nh='nexthopIp', bgp='bgpNexthopIp', nsa='natSrcIp', nda='natDstIp', sas='srcAs', das='dstAs',
               pas='prevAs', nas='nextAs', inif='inIf', outif='outIf', smask='srcMask', dmask='dstMask', tos='tos',
               end='endReason', nsp='natSrcPort', ndp='natDstPort', nev='natEvent', ivl='inVlan', ovl='outVlan',
               mpls='mplsLabel', mpls2='mplsLabel')


def fx_put(f, kind, vals):
    d = f.setdefault('fx', {}).setdefault(kind, {})
    for k, v in vals.items():
        leaf = FX_KEYS.get(k, k)
        for x in (v if isinstance(v, list) else [v]):
            if x in (0, '', '0.0.0.0', '::'):
                continue
            if x not in d.setdefault(leaf, []):
                d[leaf].append(x)
        if not d.get(leaf):
            d.pop(leaf, None)


def mpls3(label, bos=1):
    return struct.pack('!I', (label << 4) | bos)[1:]


# ---------------------------------------------------------------------------- NetFlow v1 / v5 / v7
def netflow5(flows, path, ver=5, exporter='192.0.2.1', sport=50001):
    """v1: 16-byte header, 24 records max; v5: 24/48, 30 max; v7: 24/52 (Catalyst), 28 max."""
    pc = Pcap(path)
    up0 = 3_600_000  # router booted one hour before T0
    recs = v4_flows(flows)
    idx = {id(f): i for i, f in enumerate(flows)}
    seq = 0
    per = {1: 24, 5: 30, 7: 28}[ver]
    for i in range(0, len(recs), per):
        chunk = recs[i:i + per]
        export_ms = max(f['last'] for f in chunk) + 1000
        uptime = up0 + export_ms - T0 * 1000
        if ver == 1:
            hdr = struct.pack('!HHIII', 1, len(chunk), uptime, export_ms // 1000, (export_ms % 1000) * 1_000_000)
        elif ver == 5:
            hdr = struct.pack('!HHIIIIBBH', 5, len(chunk), uptime, export_ms // 1000, (export_ms % 1000) * 1_000_000, seq, 0, 1, 0)
        else:
            hdr = struct.pack('!HHIIIII', 7, len(chunk), uptime, export_ms // 1000, (export_ms % 1000) * 1_000_000, seq, 0)
        body = b''
        for f in chunk:
            first = uptime - (export_ms - f['first'])
            last = uptime - (export_ms - f['last'])
            x = fxv(idx[id(f)], f)
            common = struct.pack('!4s4s4sHHIIIIHH', ip4(f['src']), ip4(f['dst']), ip4(x['nh']), x['inif'], x['outif'],
                                 f['packets'], f['bytes'], first, last, f['sport'], f['dport'])
            kind = 'netflow%d' % ver
            fx_put(f, kind, {k: x[k] for k in ('nh', 'inif', 'outif', 'tos')})
            if ver == 1:
                body += common + struct.pack('!HBBB7s', 0, f['proto'], x['tos'], f['flags'], b'')
                continue
            fx_put(f, kind, {k: x[k] for k in ('sas', 'das', 'smask', 'dmask')})
            if ver == 5:
                body += common + struct.pack('!BBBBHHBBH', 0, f['flags'], f['proto'], x['tos'], x['sas'], x['das'],
                                             x['smask'], x['dmask'], 0)
            else:
                body += common + struct.pack('!BBBBHHBBHI', 0, f['flags'], f['proto'], x['tos'], x['sas'], x['das'],
                                             x['smask'], x['dmask'], 0, 0xc0000201)
        seq += len(chunk)
        pc.udp(export_ms, exporter, COLLECTOR, sport, 2055, hdr + body)
    pc.close()


# ---------------------------------------------------------------------------- NetFlow v9 / IPFIX helpers
def fset(sid, body, pad4=True):
    if pad4 and len(body) % 4:
        body += b'\0' * (4 - len(body) % 4)
    return struct.pack('!HH', sid, 4 + len(body)) + body


def tpl(tid, fields):
    b = struct.pack('!HH', tid, len(fields))
    for fid, ln, *pen in fields:
        if pen:
            b += struct.pack('!HHI', fid | 0x8000, ln, pen[0])
        else:
            b += struct.pack('!HH', fid, ln)
    return b


V9_T4 = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 1), (1, 4), (2, 4), (22, 4), (21, 4), (10, 2), (14, 2),
         (15, 4), (18, 4), (16, 4), (17, 4), (9, 1), (13, 1), (5, 1), (58, 2), (59, 2), (128, 4), (129, 4),
         (70, 3), (136, 1)]
V9_T6 = [(27, 16), (28, 16), (7, 2), (11, 2), (4, 1), (6, 1), (1, 8), (2, 8), (22, 4), (21, 4),
         (62, 16), (63, 16), (16, 4), (17, 4), (29, 1), (30, 1), (10, 4), (14, 4)]


def netflow9(flows, path):
    pc = Pcap(path)
    up0 = 3_600_000
    seq = 0
    msgs = []
    pc_udp = pc.udp

    def udp(ts, src, dst, sport, dport, payload):
        msgs.append((ts, payload))
        pc_udp(ts, src, dst, sport, dport, payload)
    pc.udp = udp

    def msg(export_ms, sid, sets):
        nonlocal seq
        uptime = up0 + export_ms - T0 * 1000
        count = sum(c for _, c in sets)
        h = struct.pack('!HHIIII', 9, count, uptime, export_ms // 1000, seq, sid)
        seq += 1
        return h + b''.join(s for s, _ in sets)

    def rec(f, uptime, export_ms, i):
        first = uptime - (export_ms - f['first'])
        last = uptime - (export_ms - f['last'])
        x = fxv(i, f)
        if f['v6']:
            fx_put(f, 'netflow9', {k: x[k] for k in ('nh', 'bgp', 'sas', 'das', 'smask', 'dmask', 'inif', 'outif')})
            return struct.pack('!16s16sHHBBQQII', ip6(f['src']), ip6(f['dst']), f['sport'], f['dport'], f['proto'],
                               f['flags'], f['bytes'], f['packets'], first, last) + struct.pack(
                                   '!16s16sIIBBII', ip6(x['nh']), ip6(x['bgp']), x['sas'], x['das'], x['smask'],
                                   x['dmask'], x['inif'], x['outif'])
        fx_put(f, 'netflow9', {k: x[k] for k in ('inif', 'outif', 'nh', 'bgp', 'sas', 'das', 'smask', 'dmask', 'tos',
                                                 'ivl', 'ovl', 'nas', 'pas', 'mpls', 'end')})
        return struct.pack('!4s4sHHBBIIIIHH', ip4(f['src']), ip4(f['dst']), f['sport'], f['dport'], f['proto'],
                           f['flags'], f['bytes'], f['packets'], first, last, x['inif'], x['outif']) + struct.pack(
                               '!4s4sIIBBBHHII', ip4(x['nh']), ip4(x['bgp']), x['sas'], x['das'], x['smask'], x['dmask'],
                               x['tos'], x['ivl'], x['ovl'], x['nas'], x['pas']) + mpls3(x['mpls']) + bytes([x['end']])

    # source id 2: a data set *before* its template (collector must buffer it)
    orphan = [dict(src='10.9.0.1', dst='10.9.0.2', sport=1111, dport=2222, proto=17, packets=3, bytes=300,
                   first=T0 * 1000 + 50, last=T0 * 1000 + 60, flags=0, v6=False)]
    e = T0 * 1000 + 1000
    up = up0 + 1000
    pc.udp(e, '192.0.2.2', COLLECTOR, 50002, 2055, msg(e, 2, [(fset(256, rec(orphan[0], up, e, 9999)), 1)]))
    templates = (fset(0, tpl(256, V9_T4) + tpl(257, V9_T6)), 2)
    # options template 258: scope system(1) 4 bytes; options sampling interval(34) 4, algorithm(35) 1
    opt_t = struct.pack('!HHH', 258, 4, 8) + struct.pack('!HHHHHH', 1, 4, 34, 4, 35, 1)
    opt_tset = (fset(1, opt_t), 1)
    opt_data = (fset(258, struct.pack('!IIB', 0, 1, 1)), 1)
    pc.udp(e, '192.0.2.2', COLLECTOR, 50002, 2055, msg(e, 2, [templates]))
    pc.udp(e, '192.0.2.2', COLLECTOR, 50002, 2055, msg(e, 1, [templates, opt_tset, opt_data]))
    for i in range(0, len(flows), 20):
        chunk = flows[i:i + 20]
        export_ms = (max(f['last'] for f in chunk) // 1000 + 2) * 1000   # v9 header has whole seconds only
        uptime = up0 + export_ms - T0 * 1000
        sets = []
        b4 = [rec(f, uptime, export_ms, j) for j, f in enumerate(chunk, start=i) if not f['v6']]
        b6 = [rec(f, uptime, export_ms, j) for j, f in enumerate(chunk, start=i) if f['v6']]
        if i % 100 == 0:
            sets.append(templates)  # periodic template refresh
        if b4:
            sets.append((fset(256, b''.join(b4)), len(b4)))
        if b6:
            sets.append((fset(257, b''.join(b6)), len(b6)))
        pc.udp(export_ms, '192.0.2.2', COLLECTOR, 50002, 2055, msg(export_ms, 1, sets))
    pc.close()
    return orphan, msgs


IPFIX_X4 = [(15, 4), (18, 4), (16, 4), (17, 4), (9, 1), (13, 1), (5, 1), (10, 4), (14, 4), (58, 2), (59, 2),
            (128, 4), (129, 4), (70, 3), (71, 3), (136, 1), (225, 4), (226, 4), (227, 2), (228, 2), (230, 1)]
IPFIX_T4 = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 2), (1, 8), (2, 8), (152, 8), (153, 8)] + IPFIX_X4 + [
            (96, 65535), (5, 65535, 9)]      # applicationName (varlen), enterprise 9 element (varlen)
IPFIX_T6 = [(27, 16), (28, 16), (7, 2), (11, 2), (4, 1), (6, 2), (1, 8), (2, 8), (150, 4), (151, 4),
            (62, 16), (63, 16), (281, 16), (282, 16), (29, 1), (30, 1), (227, 2), (228, 2)]
IPFIX_BI = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 8), (2, 8), (1, 8, 29305), (2, 8, 29305), (152, 8), (153, 8)]
IPFIX_UP = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4), (22, 4), (21, 4)]


def varlen(b):
    if len(b) < 255:
        return bytes([len(b)]) + b
    return b'\xff' + struct.pack('!H', len(b)) + b


def ipfix(flows, path):
    pc = Pcap(path)
    seq = 0
    sys_init = T0 * 1000 - 7_200_000

    def msg(export_ms, sets, dom=1):
        nonlocal seq
        body = b''.join(sets)
        h = struct.pack('!HHIII', 10, 16 + len(body), export_ms // 1000, seq, dom)
        seq += 1
        return h + body

    def rec(f, i):
        x = fxv(i, f)
        if f['v6']:
            fx_put(f, 'ipfix', {k: x[k] for k in ('nh', 'bgp', 'nsa', 'nda', 'smask', 'dmask', 'nsp', 'ndp')})
            return struct.pack('!16s16sHHBHQQII', ip6(f['src']), ip6(f['dst']), f['sport'], f['dport'], f['proto'],
                               f['flags'], f['bytes'], f['packets'], f['first'] // 1000, -(-f['last'] // 1000)) + struct.pack(
                                   '!16s16s16s16sBBHH', ip6(x['nh']), ip6(x['bgp']), ip6(x['nsa']), ip6(x['nda']),
                                   x['smask'], x['dmask'], x['nsp'], x['ndp'])
        app = (b'app-%d' % i) if i % 7 else b'L' * 300   # also the 3-byte varlen form
        fx_put(f, 'ipfix', {k: x[k] for k in ('nh', 'bgp', 'sas', 'das', 'smask', 'dmask', 'tos', 'inif', 'outif', 'ivl',
                                              'ovl', 'nas', 'pas', 'mpls', 'mpls2', 'end', 'nsa', 'nda', 'nsp', 'ndp',
                                              'nev')})
        xb = struct.pack('!4s4sIIBBBIIHHII', ip4(x['nh']), ip4(x['bgp']), x['sas'], x['das'], x['smask'], x['dmask'],
                         x['tos'], x['inif'], x['outif'], x['ivl'], x['ovl'], x['nas'], x['pas'])
        xb += mpls3(x['mpls'], 0) + mpls3(x['mpls2']) + bytes([x['end']])
        xb += struct.pack('!4s4sHHB', ip4(x['nsa']), ip4(x['nda']), x['nsp'], x['ndp'], x['nev'])
        return struct.pack('!4s4sHHBHQQQQ', ip4(f['src']), ip4(f['dst']), f['sport'], f['dport'], f['proto'],
                           f['flags'], f['bytes'], f['packets'], f['first'], f['last']) + xb + varlen(app) + varlen(b'\x01\x02')

    tset = fset(2, tpl(300, IPFIX_T4) + tpl(301, IPFIX_T6) + tpl(302, IPFIX_BI) + tpl(304, IPFIX_UP), pad4=False)
    # options template 303: scope observationDomainId(149); option systemInitTimeMilliseconds(160)
    otset = fset(3, struct.pack('!HHH', 303, 2, 1) + struct.pack('!HHHH', 149, 4, 160, 8), pad4=False)
    odata = fset(303, struct.pack('!IQ', 1, sys_init), pad4=False)
    e = T0 * 1000 + 400
    msgs = [(e, msg(e, [tset, otset, odata]))]
    # biflow records (already bidirectional) for the first pair, sysUpTime-relative for the scan flow
    for i in range(0, len(flows), 20):
        chunk = [(j, f) for j, f in enumerate(flows[i:i + 20], start=i)]
        export_ms = max(f['last'] for _, f in chunk) + 1000
        b4 = b''.join(rec(f, j) for j, f in chunk if not f['v6'] and j not in (0, 1, 6))
        b6 = b''.join(rec(f, j) for j, f in chunk if f['v6'])
        sets = [fset(300, b4, pad4=False)] if b4 else []
        if b6:
            sets.append(fset(301, b6, pad4=False))
        if i == 0:
            f, r = flows[0], flows[1]
            sets.append(fset(302, struct.pack('!4s4sHHBQQQQQQ', ip4(f['src']), ip4(f['dst']), f['sport'], f['dport'], 6,
                                              f['bytes'], f['packets'], r['bytes'], r['packets'], f['first'], f['last']), pad4=False))
            s = flows[6]   # the scan flow: sysUpTime-relative times
            sets.append(fset(304, struct.pack('!4s4sHHBIIII', ip4(s['src']), ip4(s['dst']), s['sport'], s['dport'], 6,
                                              s['bytes'], s['packets'], s['first'] - sys_init, s['last'] - sys_init), pad4=False))
        msgs.append((export_ms, msg(export_ms, sets)))
    for ts, m in msgs:
        pc.udp(ts, '192.0.2.3', COLLECTOR, 50003, 4739, m)
    pc.close()
    # a data set for template 300 without its template (sent on a new TCP connection: must not be
    # decoded with the previous connection's template)
    orphan = msg(e, [fset(300, b'\0' * 52 + b'\0\0', pad4=False)])
    return msgs, orphan


def ipfix_tcp(msgs, orphan, path, src='192.0.2.7', sport=50007):
    """The IPFIX messages over one TCP connection (RFC 7011 §10.4): segments that cut messages
    anywhere, one pair delivered out of order, one retransmission; then a second connection on the same
    4-tuple carrying only a data set whose template belonged to the first connection."""
    pc = Pcap(path)
    tcp_conn(pc, msgs, src, sport, 4739)
    t = msgs[-1][0] + 10
    pc.tcp(t + 10, src, COLLECTOR, sport, 4739, 50000, 0x02)
    pc.tcp(t + 11, src, COLLECTOR, sport, 4739, 50001, 0x18, orphan)
    pc.tcp(t + 12, src, COLLECTOR, sport, 4739, 50001 + len(orphan), 0x11)
    pc.close()
    return {'tcp_sessions': 2, 'no_template': 1, 'stream_resyncs': 0, 'stream_skipped_bytes': 0,
            'stream_messages': len(msgs) + 1}


def tcp_conn(pc, msgs, src, sport, dport, isn=1000):
    """One TCP connection carrying msgs back to back: segments that cut messages anywhere, one pair
    delivered out of order, one retransmission, FIN."""
    stream = b''.join(m for _, m in msgs)
    t = msgs[0][0]
    pc.tcp(t, src, COLLECTOR, sport, dport, isn, 0x02)
    sizes = [700, 1300, 200, 1460, 37, 999]
    segs, o, k = [], 0, 0
    while o < len(stream):
        n = sizes[k % len(sizes)]
        segs.append((o, stream[o:o + n]))
        o += n
        k += 1
    if len(segs) > 8:
        segs[3], segs[4] = segs[4], segs[3]
        segs.insert(8, segs[6])
    for i, (o, d) in enumerate(segs):
        pc.tcp(msgs[min(i * len(msgs) // len(segs), len(msgs) - 1)][0], src, COLLECTOR, sport, dport, isn + 1 + o, 0x18, d)
    pc.tcp(msgs[-1][0] + 10, src, COLLECTOR, sport, dport, isn + 1 + len(stream), 0x11)


def netflow9_tcp(msgs, path, src='192.0.2.9'):
    """NetFlow v9 over TCP (framed by parsing). Connection 1: the packets from the first templates of
    source id 1 on (templates first), segmented anywhere / reordered / retransmitted. Connection 2:
    source id 2's data packet *before* its template packet: it cannot be framed and is skipped (its
    bytes counted), the template packet after it is found by walking FlowSet lengths."""
    pc = Pcap(path)
    tcp_conn(pc, msgs[2:], src, 50009, 2055)
    tcp_conn(pc, msgs[:2], src, 50010, 2055, isn=77777)
    pc.close()
    return {'tcp_sessions': 2, 'no_template': 0, 'stream_resyncs': 0, 'stream_unframed': 1,
            'stream_skipped_bytes': len(msgs[0][1]), 'stream_messages': len(msgs) - 1}


def ipfix_sctp(msgs, path, src='192.0.2.8', sport=50008, dport=4739):
    """The IPFIX messages over one SCTP association: templates on stream 0, data on streams 1-3,
    bundled DATA chunks, one message fragmented over three chunks, one retransmitted chunk, SHUTDOWN."""
    pc = Pcap(path)
    tsn = 7

    def data(flags, sid, d):
        nonlocal tsn
        c = struct.pack('!BBHIHHI', 0, flags, 16 + len(d), tsn, sid, 0, 0) + d
        tsn += 1
        return c

    t = msgs[0][0]
    pc.sctp(t, src, COLLECTOR, sport, dport, [struct.pack('!BBHIIHHI', 1, 0, 20, 1, 65536, 4, 4, tsn)])
    pc.sctp(t, src, COLLECTOR, sport, dport, [data(3, 0, msgs[0][1])])
    i = 1
    while i < len(msgs):
        ts, m = msgs[i]
        if i == 2:   # fragmented: B, middle (next packet), E
            a, b = len(m) // 3, 2 * len(m) // 3
            c1, c2, c3 = data(2, 1, m[:a]), data(0, 1, m[a:b]), data(1, 1, m[b:])
            pc.sctp(ts, src, COLLECTOR, sport, dport, [c1])
            pc.sctp(ts, src, COLLECTOR, sport, dport, [c2, c3])
            pc.sctp(ts, src, COLLECTOR, sport, dport, [c2])   # retransmission of the middle piece
            i += 1
        elif i + 1 < len(msgs):   # two messages bundled in one packet
            pc.sctp(ts, src, COLLECTOR, sport, dport, [data(3, 1 + i % 3, m), data(3, 1 + (i + 1) % 3, msgs[i + 1][1])])
            i += 2
        else:
            pc.sctp(ts, src, COLLECTOR, sport, dport, [data(3, 1 + i % 3, m)])
            i += 1
    pc.sctp(msgs[-1][0] + 10, src, COLLECTOR, sport, dport, [struct.pack('!BBHI', 7, 0, 8, tsn - 1)])
    pc.close()
    return {'sctp_associations': 1, 'stream_messages': len(msgs), 'no_template': 0}


# ---------------------------------------------------------------------------- sFlow v5
def eth_frame(f):
    """A full Ethernet frame for one packet of flow f (payload zero-filled, real lengths)."""
    size = max(64, f['bytes'] // max(1, f['packets']))
    l4 = b''
    if f['proto'] == 6:
        l4 = struct.pack('!HHIIBBHHH', f['sport'], f['dport'], 1, 1, 0x50, f['flags'] or 0x10, 65535, 0, 0)
    elif f['proto'] == 17:
        l4 = struct.pack('!HHHH', f['sport'], f['dport'], 8, 0)
    elif f['proto'] in (1, 58):
        l4 = struct.pack('!BBHHH', f['dport'] >> 8, f['dport'] & 0xff, 0, 1, 1)
    if f['v6']:
        plen = max(len(l4), size - 54)
        ip = struct.pack('!IHBB16s16s', 0x60000000, plen, f['proto'], 64, ip6(f['src']), ip6(f['dst']))
        et = 0x86dd
    else:
        tl = max(20 + len(l4), size - 14)
        plen = tl - 20
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, tl, 1, 0, 64, f['proto'], 0, ip4(f['src']), ip4(f['dst']))
        et = 0x0800
    if f['proto'] == 17:
        l4 = struct.pack('!HHHH', f['sport'], f['dport'], plen, 0)
    frame = bytes.fromhex('00d02bd17600001122334401') + struct.pack('!H', et) + ip + l4
    full = 14 + len(ip) + plen
    return frame, full


def xdr_str(b):
    return struct.pack('!I', len(b)) + b + b'\0' * ((4 - len(b) % 4) % 4)


def xrec(fmt, body):
    return struct.pack('!II', fmt, len(body)) + body


def sflow_ext(k, f):
    """Extended flow records for flow k (sFlow v5 + sflow.org structures) and what they should yield."""
    recs, extra = [], {}
    if k % 3 == 0:     # extended user
        recs.append(xrec(1004, struct.pack('!I', 106) + xdr_str(b'user%d' % k) + struct.pack('!I', 106) + xdr_str(b'')))
        extra['user'] = ['user%d' % k]
    if k % 4 == 1:     # extended url (relative URL + Host)
        recs.append(xrec(1005, struct.pack('!I', 1) + xdr_str(b'/p/%d?q=1' % k) + xdr_str(b'Host%d.Example' % k)))
        extra['host'] = ['host%d.example' % k]
        extra['uri'] = ['host%d.example/p/%d?q=1' % (k, k)]
    if k % 5 == 2:     # VNI egress + ingress
        recs.append(xrec(1029, struct.pack('!I', 5000 + k)))
        recs.append(xrec(1030, struct.pack('!I', 5000 + k)))
        extra['vni'] = [5000 + k]
    x = fxv(k, f)
    fx_put(f, 'sflow', {'inif': x['inif'], 'outif': x['outif'], 'ovl': x['ovl'], 'samplingRate': 100})
    if k % 7 == 0:     # router, gateway (AS path + communities), mpls, nat, nat port: flow.* fields; decap: no field
        a = (lambda s_: struct.pack('!I16s', 2, ip6(s_))) if f['v6'] else (lambda s_: struct.pack('!I4s', 1, ip4(s_)))
        recs.append(xrec(1002, a(x['nh']) + struct.pack('!II', x['smask'], x['dmask'])))
        recs.append(xrec(1003, a(x['bgp']) + struct.pack('!IIII', 64512, x['sas'], x['pas'], 2)
                         + struct.pack('!III', 2, 2, x['nas']) + struct.pack('!I', 64515 + k)
                         + struct.pack('!IIII', 1, 2, 65100, 65101)
                         + struct.pack('!III', 2, (64512 << 16) | k, 100) + struct.pack('!I', 100 + k)))
        recs.append(xrec(1006, a(x['nh']) + struct.pack('!II', 1, x['mpls'])
                         + struct.pack('!II', 1, ((1000 + k) << 12) | 0x1ff)))
        recs.append(xrec(1007, a(x['nsa']) + a(x['nda'])))
        recs.append(xrec(1020, struct.pack('!II', x['nsp'], x['ndp'])))
        recs.append(xrec(1028, struct.pack('!I', 50)))
        fx_put(f, 'sflow', {k_: x[k_] for k_ in ('nh', 'smask', 'dmask', 'bgp', 'sas', 'pas', 'nas', 'nsa', 'nda', 'nsp',
                                                  'ndp', 'mpls')})
        fx_put(f, 'sflow', {'dstAs': 65101, 'asPath': '%d %d {65100,65101}' % (x['nas'], 64515 + k),
                            'community': ['64512:%d' % k, '0:100'], 'localPref': 100 + k, 'mplsLabel': 1000 + k})
    if k % 6 == 3:     # an enterprise record of an unknown vendor format: skipped, counted
        recs.append(xrec((4413 << 12) | 7, b'\1\2\3\4\5\6\7\x08'))
    return recs, extra


def sflow(flows, path, rate=100):
    pc = Pcap(path)
    seq = 0
    samples = []  # (ts_ms, xdr sample)
    sseq = 0
    unknown_records = 0
    for k, f in enumerate(flows):
        n = max(1, f['packets'] // 10)
        ext, extra = sflow_ext(k, f)
        if extra:
            f['sflow_extra'] = extra
        for j in range(n):
            ts = f['first'] + (f['last'] - f['first']) * j // max(1, n)
            frame, full = eth_frame(f)
            hdr = frame[:128]
            sseq += 1
            recs = []
            if k == 4 and j == 0:
                # sampled IPv4 record (format 3) instead of a raw header, plus sampled Ethernet (format 2)
                recs.append(struct.pack('!II', 3, 32) + struct.pack('!II4s4sIIII', full - 14, f['proto'], ip4(f['src']),
                                                                      ip4(f['dst']), 0, 0, 0, 0))
                recs.append(xrec(2, struct.pack('!I6sxx6sxxI', full, frame[6:12], frame[0:6], 0x0800)))
            else:
                pad = b'\0' * ((4 - len(hdr) % 4) % 4)
                raw = struct.pack('!IIII', 1, full + 4, 4, len(hdr)) + hdr + pad   # FCS counted, stripped=4
                recs.append(struct.pack('!II', 1, len(raw)) + raw)
            x = fxv(k, f)
            recs.append(struct.pack('!II', 1001, 16) + struct.pack('!IIII', 0, 0, x['ovl'], 0))
            recs += ext
            unknown_records += sum(1 for r in ext if struct.unpack('!I', r[:4])[0] >> 12)
            rb = b''.join(recs)
            if k % 2:
                body = struct.pack('!IIIIIIIIIII', sseq, 0, 3, rate, sseq * rate, 0, 0, x['inif'], 0, x['outif'], len(recs)) + rb
                samples.append((ts, struct.pack('!II', 3, len(body)) + body))
            else:
                body = struct.pack('!IIIIIIII', sseq, 3, rate, sseq * rate, 0, x['inif'], x['outif'], len(recs)) + rb
                samples.append((ts, struct.pack('!II', 1, len(body)) + body))
    samples.sort(key=lambda x: x[0])
    unknown_samples = 0
    for i in range(0, len(samples), 8):
        chunk = samples[i:i + 8]
        ts = chunk[-1][0] + 50
        # generic interface counters + a host-sflow counter sample (host cpu 2003): counted, ignored
        counters = struct.pack('!II', 2, 12 + 8 + 4) + struct.pack('!III', seq, 3, 1) + struct.pack('!II', 1, 4) + b'\0\0\0\1'
        host = struct.pack('!III', seq, 0x02000001, 1) + struct.pack('!II', 2003, 8) + b'\0' * 8
        counters += struct.pack('!II', 4, len(host)) + host
        extra = []
        if (i // 8) % 10 == 0:   # an enterprise sample type (e.g. a vendor extension): skipped, counted
            extra.append(struct.pack('!II', (9 << 12) | 1, 8) + b'\0' * 8)
            unknown_samples += 1
        body = b''.join(s for _, s in chunk) + counters + b''.join(extra)
        h = struct.pack('!II4sIIII', 5, 1, ip4('192.0.2.4'), 0, seq, 3_600_000 + ts - T0 * 1000, len(chunk) + 2 + len(extra))
        seq += 1
        pc.udp(ts, '192.0.2.4', COLLECTOR, 50004, 6343, h + body)
    pc.close()
    return {'sflow_unknown_records': unknown_records, 'sflow_unknown_samples': unknown_samples}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('outdir')
    ap.add_argument('--flows', type=int, default=200)
    ap.add_argument('--seed', type=int, default=7)
    a = ap.parse_args()
    import os
    os.makedirs(a.outdir, exist_ok=True)
    flows = make_flows(a.flows, a.seed)
    netflow5(flows, f'{a.outdir}/netflow5.pcap')
    netflow5(flows, f'{a.outdir}/netflow1.pcap', ver=1, exporter='192.0.2.5', sport=50005)
    netflow5(flows, f'{a.outdir}/netflow7.pcap', ver=7, exporter='192.0.2.6', sport=50006)
    orphan, v9msgs = netflow9(flows, f'{a.outdir}/netflow9.pcap')
    v9tcp = netflow9_tcp(v9msgs, f'{a.outdir}/netflow9-tcp.pcap')
    # NetFlow v9 over SCTP (RFC 3954 §2): the data packet before its template is buffered and decoded
    v9sctp = ipfix_sctp(v9msgs, f'{a.outdir}/netflow9-sctp.pcap', src='192.0.2.10', sport=50011, dport=2055)
    msgs, ipfix_orphan = ipfix(flows, f'{a.outdir}/ipfix.pcap')
    tcpstats = ipfix_tcp(msgs, ipfix_orphan, f'{a.outdir}/ipfix-tcp.pcap')
    sctpstats = ipfix_sctp(msgs, f'{a.outdir}/ipfix-sctp.pcap')
    sfstats = sflow(flows, f'{a.outdir}/sflow.pcap')
    with open(f'{a.outdir}/truth.json', 'w') as f:
        json.dump({'flows': flows, 'netflow9_orphans': orphan, 'stats': {'sflow': sfstats, 'ipfix-tcp': tcpstats, 'ipfix-sctp': sctpstats,
                                                                       'netflow9-tcp': v9tcp, 'netflow9-sctp': v9sctp}}, f, indent=0)
    print(f'{len(flows)} unidirectional flows -> {a.outdir}')


if __name__ == '__main__':
    main()
