# Progress

## Core engine (done)
- Readers: classic pcap (4 magics, both endians, ns), pcapng (SHB/IDB/EPB/SPB, tsresol, multiple IDBs), gz/zst input,
  exact record offsets, truncated tails and oversize records handled without panics.
- Decode: ethernet, 802.1Q/QinQ, 802.2 (XID, IPX-encapsulated IS-IS), SLL/SLL2, NULL, RAW/IPv4/IPv6, Frame Relay,
  radiotap, NFLOG, 802.3br mPacket, IPv4 (+defrag), IPv6 ext headers, GRE (incl. saveUnknownPackets ip:gre rule),
  ERSPAN I/II/III, VXLAN, VXLAN-GPE, Geneve, GTP-U, MPLS, PPP, PPPoE, NSH, Cisco metadata, AH, corrupt-*/unknown-*.
- Sessions: Arkime session ids (incl. vlan/vni tracking + collapse table), fixed-seed table, per-protocol packet-time
  timeouts, maxStreams eviction, tcpSaveTimeout and maxPackets mid-saves with rootId/segmentCnt, closing queue,
  end-of-input flush, priority-queue timers (`arkime_pq`).
- TCP (flags, initRTT, tcpseq, SYN/SYN-ACK validation, srcISNCnt, port reuse, OOO queue, tags), UDP, ICMP/ICMPv6,
  SCTP, ESP (trackESP), ARP, ES-IS, IS-IS, OSPF, IGMP, PIM, LLDP, XID, DHCP/DHCPv6.
- Fields/documents: registry, all value types, JSON byte format, GEO/ASN/RIR, OUI, community_id, index rotation.
- Parser framework + ports: `misc`, `gtp` (control classifier), `bgp`, `dhcp`.
- Windows group: `smb`, `dcerpc` (+ "dcerpc" sub-parser registry of interface UUIDs), `krb5`, `ldap`, `rdp` (+ rdpudp),
  `tds`, `mysql`, `postgresql`, `oracle`; shared helpers `parsers/util/asn1.rs` (BER + `Bsb` cursor + parse_time)
  and `parsers/util/ntlm.rs` (NTLMSSP decode, base64 variant, UCS-2/UTF-16LE conversion).
- CLI `--tests` output, multiple `-r` files as one stream; `scripts/parity.sh`.
- Tests: reader, JSON escaping, session ids, decode, gmtime; fuzz-style garbled/truncated corpus test; multi-file stream test.

## Python host (Phase 4, `src/python`, cargo feature `python`, default on)
- `arkime`, `arkime_session`, `arkime_packet` with the API 608 surface; scripts load from `parsersDir` and `plugins=`;
  `disablePython` (default true), `-o key=value` CLI overrides; `pythonMode=single` only.
- Parity: `oracle/python/run.sh compare` -> 28/28 files / 64 sessions identical to Arkime capture with Python enabled
  (Arkime's tests/plugins/python*.py on the python.t pcaps, plus 4 own parsers in `oracle/python/plugins`).
- `cargo test --test python_host`: python.t assertions + hazard script (`tests/python/pyhazard.py`).
- Python heap accounting (`python::python_heap_bytes()`, final `python:` stats line on stdout).
- Quick single runs on bench-data/mixed.pcap (481 MB, 2-core box shared with other jobs, wall time noisy):
  Python off: user 7.88 s, RSS 86.9 MB; trivial TCP "GET " classifier (20k calls): user 8.01 s (+1.6%), RSS 95.5 MB
  (+8.6 MB, Python heap 3.75 MB); worst case parser on every TCP/UDP session (210k calls): user 9.26 s (+17%), RSS 94.8 MB.
- Next: `per-shard-subinterpreters` / `free-threaded` modes, getters of ported parsers (dns.host, cert.alt).

## Parity (198 corpus pcaps, 905 golden sessions)
- Overall: 904/905 sessions matched, 0 extra; field values 45605/54135 = 84.24%; 32/198 files identical.
- Core-only (`--ignore $(cat scripts/core-ignore.txt)`, i.e. unported parser groups + protocol/tags/user):
  44882/44894 = 99.97%; 903/904 sessions identical; 197/198 files identical.
- The single remaining core difference (`dnssec_synthetic`: 1 missing session + 12 field values) is a DNS-parser
  mid-save (dns.c sets `midSave` when its object JSON exceeds a limit). It resolves when `dns` is ported.
- All remaining protocol/tags/user differences come from unported parsers.

## Unported parser groups (golden field values affected)
http 3027, tls 806, email/smtp 532, dcerpc 198, dns 178, ntlm 158, stun 151, sip 148, mqtt 138, snmp 130, adb 116,
smb 114, isakmp 104, bacnet 82, nbns 80, diameter 78, cert 76, radius 70, synchrophasor 70, modbus 66, enip 62,
ntp 54, ssh 54, socks 52, s7comm 52, camel 40, sccp 40, c1222 36, krb5 34, dnp3 32, ldap 30, quic 28, ssdp 28,
m3ua 28, websocket 25, irc 20, postgresql 20, ftp 20, tcap 20, opcua 16, tftp 12, pana 12, oracle 12, mysql 11,
ptp 8, rdp 8 (+ protocol 1208, tags 164, user 70 values spread over these).

## Next
- Port protocol parsers against `src/parsers` (see ARCHITECTURE.md), starting with http, tls/certs, dns, smtp.
- Shared parser helpers: ASN.1 BER, NTLM decode, basic magic sniffing.
- Multi-shard threading, ES sink, ledger/checkpoints (later phases of PLAN.md).
