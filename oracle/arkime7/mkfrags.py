#!/usr/bin/env python3
"""Generate the Arkime 7 fragment test pcaps (dev7 packet.c reassembly rules).

  oracle/arkime7/mkfrags.py OUT_DIR    -> OUT_DIR/frag6.pcap, OUT_DIR/frag4-overlap.pcap

frag6: IPv6 UDP datagrams fragmented in order, out of order, with a duplicate fragment, with
overlapping fragments (dropped), an atomic fragment, a fragment header after a hop-by-hop header, and a
TCP connection whose request is fragmented.
frag4-overlap: IPv4 UDP datagrams with an exact duplicate fragment, overlapping fragments carrying the
same bytes (kept) and different bytes (dropped).
"""
import struct
import sys

T0 = 1700000000


def pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", T0 + i // 10, (i % 10) * 1000, len(fr), len(fr)) + fr)


def eth(t, payload):
    return b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + struct.pack(">H", t) + payload


def a6(n):
    return bytes.fromhex("20010db8000000000000000000000000")[:15] + bytes([n])


def ip6(src, dst, nxt, payload):
    return struct.pack(">IHBB", 0x60000000, len(payload), nxt, 64) + a6(src) + a6(dst) + payload


def frag6(nxt, off8, more, ident, data):
    return struct.pack(">BBHI", nxt, 0, (off8 << 3) | (1 if more else 0), ident) + data


def udp(sport, dport, data):
    return struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data


def tcp(sport, dport, seq, ack, flags, data=b""):
    return struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + data


def dns_query(qid, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def split6(src, dst, ident, l4, sizes, order=None, nxt=17, extra=None):
    """Fragments (as frames) of the upper layer bytes `l4` with fragment payload sizes (multiples of 8)."""
    out, pos = [], 0
    pieces = []
    for i, n in enumerate(sizes):
        chunk = l4[pos:pos + n] if i < len(sizes) - 1 else l4[pos:]
        pieces.append((pos, chunk, i < len(sizes) - 1))
        pos += len(chunk)
    for i in (order or range(len(pieces))):
        p, chunk, more = pieces[i]
        out.append(eth(0x86DD, ip6(src, dst, 44, frag6(nxt, p // 8, more, ident, chunk))))
    return out


def ip4(src, dst, ident, off8, more, proto, payload):
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, (0x2000 if more else 0) | off8, 64, proto, 0,
                      bytes([10, 0, 0, src]), bytes([10, 0, 0, dst]))
    return eth(0x0800, hdr + payload)


def main():
    out = sys.argv[1]
    f6 = []
    big = dns_query(0x1111, "fragmented-" + "a" * 40 + ".example.com") + b"\x00" * 80
    # in order, 3 fragments
    f6 += split6(1, 2, 0x101, udp(40001, 53, big), [48, 48, 0])
    # out of order (last first)
    f6 += split6(1, 2, 0x102, udp(40002, 53, big), [48, 48, 0], order=[2, 0, 1])
    # a duplicate fragment, then the rest
    fr = split6(1, 2, 0x103, udp(40003, 53, big), [48, 48, 0])
    f6 += [fr[0], fr[0], fr[1], fr[2]]
    # overlapping fragments (second starts inside the first): dropped like hosts do (RFC 5722)
    l4 = udp(40004, 53, big)
    f6.append(eth(0x86DD, ip6(1, 2, 44, frag6(17, 0, True, 0x104, l4[:64]))))
    f6.append(eth(0x86DD, ip6(1, 2, 44, frag6(17, 6, False, 0x104, l4[48:]))))
    # atomic fragment: offset 0, no more fragments
    f6.append(eth(0x86DD, ip6(1, 2, 44, frag6(17, 0, False, 0x105, udp(40005, 53, dns_query(0x1515, "atomic.example.com"))))))
    # hop-by-hop header before the fragment header
    l4 = udp(40006, 53, big)
    for p, chunk, more in ((0, l4[:56], True), (56, l4[56:], False)):
        hbh = struct.pack(">BB", 44, 0) + b"\x01\x04\x00\x00\x00\x00"
        f6.append(eth(0x86DD, ip6(1, 2, 0, hbh + frag6(17, p // 8, more, 0x106, chunk))))
    # tcp with a fragmented request
    c, s = 3, 4
    f6.append(eth(0x86DD, ip6(c, s, 6, tcp(50000, 80, 1000, 0, 0x02))))
    f6.append(eth(0x86DD, ip6(s, c, 6, tcp(80, 50000, 5000, 1001, 0x12))))
    f6.append(eth(0x86DD, ip6(c, s, 6, tcp(50000, 80, 1001, 5001, 0x10))))
    req = b"GET /fragmented/" + b"x" * 200 + b" HTTP/1.1\r\nHost: frag6.example.com\r\nUser-Agent: mkfrags\r\n\r\n"
    f6 += split6(c, s, 0x201, tcp(50000, 80, 1001, 5001, 0x18, req), [96, 96, 0], nxt=6)
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    f6.append(eth(0x86DD, ip6(s, c, 6, tcp(80, 50000, 5001, 1001 + len(req), 0x18, resp))))
    pcap(f"{out}/frag6.pcap", f6)

    f4 = []
    data = udp(41001, 53, big)
    # exact duplicate fragment
    f4 += [ip4(1, 2, 0x301, 0, True, 17, data[:48]), ip4(1, 2, 0x301, 0, True, 17, data[:48]), ip4(1, 2, 0x301, 6, False, 17, data[48:])]
    # overlap with the same bytes: kept
    data = udp(41002, 53, big)
    f4 += [ip4(1, 2, 0x302, 0, True, 17, data[:64]), ip4(1, 2, 0x302, 6, False, 17, data[48:])]
    # overlap with different bytes: dropped
    data = udp(41003, 53, big)
    alt = bytearray(data[48:])
    alt[3] ^= 0xff
    f4 += [ip4(1, 2, 0x303, 0, True, 17, data[:64]), ip4(1, 2, 0x303, 6, False, 17, bytes(alt))]
    pcap(f"{out}/frag4-overlap.pcap", f4)


if __name__ == "__main__":
    main()
