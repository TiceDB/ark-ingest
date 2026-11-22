#!/usr/bin/env python3
"""Send the IPFIX messages / NetFlow v9 packets of a pcap (UDP payloads to port 4739, or --dport, e.g.
flowgen's ipfix.pcap / netflow9.pcap with --dport 2055) to a collector over TCP (back to back) or
SCTP (one message per SCTP user message, stream id cycling over 0..3 with the stream set per message via SCTP_SNDINFO).

  send_stream.py PCAP tcp|sctp HOST PORT [--delay-ms D] [--chunk N] [--dport P]

--chunk N (TCP): write the stream in N-byte pieces that ignore message boundaries.
"""
import argparse
import socket
import struct
import sys
import time

sys.path.insert(0, __import__('os').path.dirname(__file__))
from replay_udp import records, udp_payload  # noqa: E402

SOL_SCTP = 132
SCTP_SNDINFO = 2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pcap')
    ap.add_argument('proto', choices=['tcp', 'sctp'])
    ap.add_argument('host')
    ap.add_argument('port', type=int)
    ap.add_argument('--delay-ms', type=float, default=1.0)
    ap.add_argument('--chunk', type=int, default=0)
    ap.add_argument('--dport', type=int, default=4739)
    a = ap.parse_args()
    msgs = [p[2] for p in map(udp_payload, records(a.pcap)) if p and p[1] == a.dport]
    if a.proto == 'tcp':
        s = socket.create_connection((a.host, a.port))
        data = b''.join(msgs)
        if a.chunk:
            for i in range(0, len(data), a.chunk):
                s.sendall(data[i:i + a.chunk])
                time.sleep(a.delay_ms / 1000)
        else:
            for m in msgs:
                s.sendall(m)
                time.sleep(a.delay_ms / 1000)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
        s.connect((a.host, a.port))
        for i, m in enumerate(msgs):
            info = struct.pack('=HHIII', i % 4, 0, 0, 0, 0)
            s.sendmsg([m], [(SOL_SCTP, SCTP_SNDINFO, info)])
            time.sleep(a.delay_ms / 1000)
    time.sleep(0.2)
    s.close()
    print(f'sent {len(msgs)} messages over {a.proto}')


if __name__ == '__main__':
    main()
