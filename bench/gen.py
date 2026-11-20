#!/usr/bin/env python3
"""Synthetic pcap workloads for benchmarking ark-ingest against Arkime capture.

Workloads (all classic pcap, Ethernet, microsecond timestamps, deterministic seed):
  scan   - N one-packet TCP SYN flows (session-heavy, the case that blows up Arkime memory)
  mixed  - HTTP/1.1 sessions with keep-alive requests spread over time, DNS query/response pairs,
           TLS-looking flows and scan noise (typical enterprise mix)
  bulk   - a few long TCP flows carrying large payloads (data-heavy, tests mid-save and throughput)

Usage: gen.py scan|mixed|bulk OUT.pcap [--scale N]
"""
import argparse
import random
import struct

ETH_SRC = bytes.fromhex('001122334401')
ETH_DST = bytes.fromhex('00d02bd17600')


def csum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


class Writer:
    def __init__(self, path):
        self.f = open(path, 'wb', buffering=1 << 22)
        self.f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.n = 0

    def pkt(self, ts, frame):
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1000000:
            sec += 1
            usec -= 1000000
        self.f.write(struct.pack('<IIII', sec, usec, len(frame), len(frame)))
        self.f.write(frame)
        self.n += 1

    def close(self):
        self.f.close()


def ip4(src, dst, proto, payload, ident=0, ttl=64):
    hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), ident & 0xffff, 0x4000, ttl, proto, 0, src, dst)
    hdr = hdr[:10] + struct.pack('!H', csum(hdr)) + hdr[12:]
    return hdr + payload


def eth(ipdata, rev=False):
    return (ETH_SRC + ETH_DST if rev else ETH_DST + ETH_SRC) + b'\x08\x00' + ipdata


def tcp(sport, dport, seq, ack, flags, payload=b'', win=65535):
    return struct.pack('!HHIIBBHHH', sport, dport, seq & 0xffffffff, ack & 0xffffffff, 5 << 4, flags, win, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload


def a4(n):
    return struct.pack('!I', n)


FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


class TcpFlow:
    def __init__(self, w, cip, sip, cport, sport):
        self.w, self.cip, self.sip, self.cport, self.sport = w, cip, sip, cport, sport
        self.cseq, self.sseq = random.getrandbits(32), random.getrandbits(32)
        self.ident = random.getrandbits(16)

    def c(self, ts, flags, data=b''):
        self.ident += 1
        self.w.pkt(ts, eth(ip4(self.cip, self.sip, 6, tcp(self.cport, self.sport, self.cseq, self.sseq, flags, data), self.ident)))
        self.cseq += len(data) + (1 if flags & (SYN | FIN) else 0)

    def s(self, ts, flags, data=b''):
        self.ident += 1
        self.w.pkt(ts, eth(ip4(self.sip, self.cip, 6, tcp(self.sport, self.cport, self.sseq, self.cseq, flags, data), self.ident, 57), rev=True))
        self.sseq += len(data) + (1 if flags & (SYN | FIN) else 0)

    def open(self, ts, rtt=0.001):
        self.c(ts, SYN)
        self.s(ts + rtt, SYN | ACK)
        self.c(ts + 2 * rtt, ACK)
        return ts + 2 * rtt

    def close(self, ts):
        self.c(ts, FIN | ACK)
        self.s(ts + 0.0005, FIN | ACK)
        self.c(ts + 0.001, ACK)


def scan(w, scale):
    t = 1700000000.0
    n = 500000 * scale
    for i in range(n):
        src = a4(0x0a000000 | (i * 7919 % 0xffffff))
        dst = a4(0xc0a80000 | (i % 65536))
        w.pkt(t, eth(ip4(src, dst, 6, tcp(40000 + i % 20000, (i * 31) % 65535 + 1, i * 2654435761, 0, SYN))))
        t += 60.0 / n


HOSTS = ['www.example.com', 'api.example.net', 'cdn.static.org', 'login.corp.local', 'updates.vendor.io']
UAS = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'curl/8.5.0', 'python-requests/2.31']


def http_session(w, t, i, nreq):
    f = TcpFlow(w, a4(0x0a010000 | (i % 60000)), a4(0x5db8d800 | (i % 250)), 49152 + i % 16000, 80)
    t = f.open(t)
    for r in range(nreq):
        host = HOSTS[(i + r) % len(HOSTS)]
        req = (f'GET /path/{i}/{r}?q={r * 17} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UAS[i % 3]}\r\n'
               f'Accept: */*\r\nCookie: sid={i:08x}\r\n\r\n').encode()
        body = (b'<html><body>' + (b'x' * (200 + (i * 37 + r * 101) % 3000)) + b'</body></html>')
        resp = (f'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {len(body)}\r\nServer: nginx\r\n\r\n').encode() + body
        f.c(t, PSH | ACK, req)
        t += 0.02
        off = 0
        while off < len(resp):
            f.s(t, PSH | ACK if off + 1448 >= len(resp) else ACK, resp[off:off + 1448])
            off += 1448
            t += 0.0002
        f.c(t + 0.001, ACK)
        t += 1.0 + (i + r) % 7
    f.close(t)


def dns_pair(w, t, i):
    cip, sip = a4(0x0a020000 | (i % 60000)), a4(0x08080808)
    qid = i & 0xffff
    name = f'host{i % 5000}.example{i % 13}.com'
    q = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0'
    query = struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0) + q + struct.pack('!HH', 1, 1)
    ans = struct.pack('!HHHHHH', qid, 0x8180, 1, 1, 0, 0) + q + struct.pack('!HH', 1, 1) + \
        struct.pack('!HHHIH', 0xc00c, 1, 1, 300, 4) + a4(0x5db8d800 | (i % 250))
    sport = 1024 + i % 60000
    w.pkt(t, eth(ip4(cip, sip, 17, udp(sport, 53, query))))
    w.pkt(t + 0.01, eth(ip4(sip, cip, 17, udp(53, sport, ans)), rev=True))


def tls_like(w, t, i):
    f = TcpFlow(w, a4(0x0a030000 | (i % 60000)), a4(0x8efa0000 | (i % 250)), 50000 + i % 15000, 443)
    t = f.open(t)
    hello = bytes.fromhex('160301') + struct.pack('!H', 200) + b'\x01' + b'\x00\x00\xc4' + b'\x03\x03' + bytes(32) + b'\x00' + \
        b'\x00\x02\x13\x01' + b'\x01\x00' + b'\x00\x99' + bytes(0x99)
    f.c(t, PSH | ACK, hello)
    for k in range(6):
        f.s(t + 0.02 + k * 0.001, ACK, bytes([0x17, 3, 3, 5, 0x9b]) + bytes(1400))
    f.c(t + 0.05, ACK)
    f.close(t + 0.06)


def mixed(w, scale):
    events = []
    random.seed(7)
    for i in range(20000 * scale):
        events.append((1700000000.0 + random.random() * 600, 0, i))
    for i in range(50000 * scale):
        events.append((1700000000.0 + random.random() * 900, 1, i))
    for i in range(10000 * scale):
        events.append((1700000000.0 + random.random() * 900, 2, i))
    for i in range(200000 * scale):
        events.append((1700000000.0 + random.random() * 900, 3, i))
    events.sort()
    # Emit each flow fully at its start time; then the file is re-sorted by timestamp.
    tmp = Buffer()
    for t, kind, i in events:
        if kind == 0:
            http_session(tmp, t, i, 4 + i % 9)
        elif kind == 1:
            dns_pair(tmp, t, i)
        elif kind == 2:
            tls_like(tmp, t, i)
        else:
            tmp.pkt(t, eth(ip4(a4(0x0b000000 | i), a4(0xc0a90000 | (i % 65536)), 6, tcp(40000 + i % 20000, i % 1024 + 1, i, 0, SYN))))
    tmp.pkts.sort(key=lambda p: p[0])
    for ts, frame in tmp.pkts:
        w.pkt(ts, frame)


def bulk(w, scale):
    random.seed(11)
    t = 1700000000.0
    chunk = bytes(random.getrandbits(8) for _ in range(1448))
    for s in range(4):
        f = TcpFlow(w, a4(0x0a040001 + s), a4(0x5db8d901 + s), 51000 + s, 80)
        t = f.open(t)
        req = b'GET /big/file%d.bin HTTP/1.1\r\nHost: files.example.com\r\n\r\n' % s
        f.c(t, PSH | ACK, req)
        size = 150 * 1024 * 1024 * scale
        hdr = b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n' % size
        f.s(t + 0.01, ACK, hdr)
        sent = 0
        n = 0
        while sent < size:
            f.s(t, ACK, chunk)
            sent += len(chunk)
            n += 1
            if n % 20 == 0:
                f.c(t, ACK)
            t += 0.00002
        f.close(t)


class Buffer:
    def __init__(self):
        self.pkts = []

    def pkt(self, ts, frame):
        self.pkts.append((ts, frame))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('kind', choices=['scan', 'mixed', 'bulk'])
    ap.add_argument('out')
    ap.add_argument('--scale', type=int, default=1)
    a = ap.parse_args()
    w = Writer(a.out)
    {'scan': scan, 'mixed': mixed, 'bulk': bulk}[a.kind](w, a.scale)
    w.close()
    print(f'{a.out}: {w.n} packets')


if __name__ == '__main__':
    main()
