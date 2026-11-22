#!/usr/bin/env python3
"""Generate the Arkime 7 raw UTF-8 DNS name test pcaps (dev7 dns.c dns_name_element/dns_hostname rules).

  oracle/arkime7/mkdnsutf8.py OUT_DIR  -> OUT_DIR/dns-utf8.pcap, mdns-utf8.pcap, llmnr-utf8.pcap

One UDP session per name (query + response): raw UTF-8 labels kept as sent (lowercased, `dns:raw-utf8`
in plain DNS only), mixed punycode/UTF-8 names, invalid UTF-8 and invisible characters (escaped cat -v
style), names nameprep rejects (bad-hostname in DNS only), final sigma, IDNA dots, uppercase punycode,
and answer/CNAME/NS/MX/PTR/SRV/HTTPS rdata with such names.
"""
import struct
import sys

T0 = 1700000000

NAMES = [
    "bücher.example",                      # raw UTF-8
    "BÜCHER.Example.COM",                  # uppercase raw UTF-8 -> lowercased as sent
    "xn--bcher-kva.bücher.de",             # punycode + raw label: kept as sent, not decoded
    "XN--BCHER-KVA.de",                    # ASCII uppercase punycode: decoded, lowercased (7)
    "XN--AB_C.Example",                    # bad punycode, uppercase
    "xn--ab_c.ü.example",                  # bad punycode with a raw label
    b"\xff\xfeabc.example",                # invalid UTF-8: escaped
    b"\xc3\x28x.example",                  # invalid UTF-8 continuation
    b"\xed\xa0\x80.example",               # encoded surrogate
    "a​b.example",                    # zero width space (format): escaped
    "\U0001F468‍\U0001F4BB.dev",      # ZWJ emoji: kept, junk for nameprep
    "é\x01x.example",                      # control in a UTF-8 label
    "a b.example",                    # NBSP: visible, nameprep prohibited
    "a¨b.example",                    # diaeresis: NFKC has a space
    "ＡＢＣ.example",                       # fullwidth letters: kept, lowercased fullwidth
    "例え。テスト",                     # ideographic full stop (IDNA dot)
    "ΟΔΟΣ.gr",                             # final sigma
    "ΣΑΣ.ΣΑ.gr",                           # sigma rules
    "K.example",                      # Kelvin sign -> ASCII k
    "İstanbul.tr",                         # dotted capital I
    "‮evil.example",                  # bidi override: escaped
    "pua.example",                   # private use: escaped
    "͸x.example",                     # unassigned: escaped
    "a b.example",                    # line separator: escaped
    "a　b.example",                    # ideographic space
    "한국.example",                         # Hangul
    "My Printer (Büro)._ipp._tcp.local",   # DNS-SD instance (space, parentheses)
    "ǅemal.example",                       # titlecase letter
    "a�b.example",                    # replacement character: prohibited by nameprep
    "̀x.example",                     # combining grave tone mark: prohibited
    "plain.example",                       # ASCII control session
]


def enc_name(n):
    b = n if isinstance(n, bytes) else n.encode("utf-8", "surrogatepass")
    out = b""
    for label in b.split(b"."):
        out += bytes([len(label)]) + label
    return out + b"\x00"


def rr(name, typ, rdata, cls=1, ttl=60):
    return name + struct.pack(">HHIH", typ, cls, ttl, len(rdata)) + rdata


def msg(uid, qr, qname, answers=(), extra=()):
    flags = 0x8180 if qr else 0x0100
    q = qname + struct.pack(">HH", 1, 1)
    body = q + b"".join(answers) + b"".join(extra)
    return struct.pack(">HHHHHH", uid, flags, 1, len(answers) if qr else 0, len(extra) if qr else 0, 0) + body


def pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", T0 + i // 10, (i % 10) * 1000, len(fr), len(fr)) + fr)


def csum(b):
    if len(b) % 2:
        b += b"\x00"
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def udp4(src, dst, sport, dport, payload):
    u = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, bytes(src), bytes(dst))
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + ip + u


def frames(sport_base, dport, server, client_net, rr_kind):
    out = []
    for i, n in enumerate(NAMES):
        qn = enc_name(n)
        client = [10, client_net, i // 200, 1 + i % 200]
        uid = 0x1000 + i
        other = enc_name("ns.example") if i % 2 else enc_name(NAMES[(i + 7) % len(NAMES)])
        ans = [rr(qn, 1, bytes([192, 0, 2, 1 + i]))]
        k = i % 6 if rr_kind is None else rr_kind
        if k == 0:
            ans.append(rr(qn, 5, other))                                   # CNAME
        elif k == 1:
            ans.append(rr(qn, 2, qn))                                      # NS
        elif k == 2:
            ans.append(rr(qn, 15, struct.pack(">H", 10) + qn))             # MX
        elif k == 3:
            ans.append(rr(enc_name("_ipp._tcp.local"), 12, qn))           # PTR
        elif k == 4:
            ans.append(rr(qn, 33, struct.pack(">HHH", 0, 5, 631) + qn))    # SRV
        else:
            ans.append(rr(qn, 65, struct.pack(">H", 1) + qn + struct.pack(">HH", 1, 3) + b"\x02h2"))  # HTTPS
        out.append(udp4(client, server, sport_base + i, dport, msg(uid, 0, qn)))
        out.append(udp4(server, client, dport, sport_base + i, msg(uid, 1, qn, ans)))
    return out


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "."
    pcap(f"{d}/dns-utf8.pcap", frames(40000, 53, [192, 0, 2, 53], 1, None))
    pcap(f"{d}/mdns-utf8.pcap", frames(5353, 5353, [224, 0, 0, 251], 2, None))
    pcap(f"{d}/llmnr-utf8.pcap", frames(41000, 5355, [224, 0, 0, 252], 3, None))


if __name__ == "__main__":
    main()
