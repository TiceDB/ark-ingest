#!/usr/bin/env python3
"""Replay the UDP payloads of a pcap (Ethernet/IPv4/UDP) to a live collector.

  replay_udp.py PCAP HOST PORT [--only-dport N] [--delay-ms D]

Each datagram is sent from one socket bound per original exporter source port so collectors that key
templates on the sender port see stable streams.
"""
import argparse
import socket
import struct
import time


def records(path):
    with open(path, 'rb') as f:
        hdr = f.read(24)
        endian = '<' if hdr[:4] == b'\xd4\xc3\xb2\xa1' else '>'
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            _s, _u, incl, _o = struct.unpack(endian + 'IIII', h)
            yield f.read(incl)


def udp_payload(frame):
    off = 14
    et = struct.unpack('!H', frame[12:14])[0]
    while et == 0x8100:
        et = struct.unpack('!H', frame[off + 2:off + 4])[0]
        off += 4
    if et != 0x0800 or frame[off + 9] != 17:
        return None
    ihl = (frame[off] & 0xf) * 4
    u = off + ihl
    sport, dport, ulen = struct.unpack('!HHH', frame[u:u + 6])
    return sport, dport, frame[u + 8:u + ulen]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pcap')
    ap.add_argument('host')
    ap.add_argument('port', type=int)
    ap.add_argument('--only-dport', type=int)
    ap.add_argument('--delay-ms', type=float, default=1.0)
    a = ap.parse_args()
    socks = {}
    n = 0
    for fr in records(a.pcap):
        p = udp_payload(fr)
        if not p or (a.only_dport and p[1] != a.only_dport):
            continue
        s = socks.get(p[0])
        if s is None:
            s = socks[p[0]] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(p[2], (a.host, a.port))
        n += 1
        time.sleep(a.delay_ms / 1000)
    print(f'sent {n} datagrams')


if __name__ == '__main__':
    main()
