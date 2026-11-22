# Inputs: flow sources and the spooler (PLAN §4.2.3, Phase 10)

Two additions to the pcap path:

* **Flow sources** (`src/flows`): NetFlow v1/v5/v7/v9, IPFIX (UDP, TCP, SCTP), sFlow v5 and nfdump `nfcapd`
  files (nfdump 1.6 and 1.7 layouts, all compressions, both byte orders) become
  packet-less Arkime `sessions3` documents (the shape `contrib/netflow2arkime.pl` writes: `fileId:[]`,
  `packetPos:[]`, tag `netflow`).
* **Spooler** (`ark-spool`, `crates/spooler`): live streams (PCAP-over-IP, TZSP, raw flow export UDP,
  IPFIX over TCP/SCTP) are
  written to rolling, atomically published pcap files and optionally registered with the coordinator,
  so overload becomes disk usage instead of drops.

```
 exporters --UDP--> ark-spool (flow,IF,...) --> DIR/IF/*.pcap --> ark-ingest --flows auto -r ...
 exporters -TCP/SCTP-> ark-spool (flow-tcp/flow-sctp) --> DIR/IF/*.pcap --> ark-ingest --flows auto -r ...
 tcpdump -w - | nc -> ark-spool (poip-*)   --> DIR/IF/*.pcap --> ark-ingest -r ... (normal pcap mode)
 nfcapd ----------------------------------------> nfcapd.*   --> ark-ingest --flows auto -r ...
 pcap with export traffic --------------------------------------> ark-ingest -o flowCollectorPorts=2055 -r ...
```

## 1. Flow sources

### CLI
```
ark-ingest --flows <netflow|v1|v5|v7|v9|ipfix|sflow|nfcapd|auto>[,..] -c arkime.ini -n NODE [--tests|--dryrun] -r FILE ...
```
Each `-r` is either an **nfcapd file** (detected by magic `0xA50C` in either byte order) or a
**pcap/pcapng** containing export traffic: UDP datagrams sent to a collector port are decoded, and TCP
and SCTP connections to a collector port are reassembled (IPFIX and NetFlow v9 over TCP/SCTP, see
below); IPv4/IPv6, VLAN, tunnels and IP fragments are handled by the regular packet decoder. With several
`-r` files in one run, TCP/SCTP state continues across files (spool series). Output modes are the same as pcap mode (ES with
`create` + deterministic ids, `--dryrun`, `--tests`); a final `ark-ingest flows:` line and `--stats-json`
give exact counters (datagrams, unknown/malformed datagrams, records, records without IPs, options
records, templates, records whose template never arrived, sFlow samples/counter samples, merges, docs,
TCP connections / SCTP associations, stream messages, resyncs, skipped stream bytes and unframeable v9 packets (`stream_unframed`), sFlow unknown
records/samples, docs ok/dup/dead-lettered).

**Pcap mode auto-detect**: with `flowCollectorPorts` configured, normal pcap ingestion *also* decodes UDP
datagrams (and TCP/SCTP streams) to those ports as flow exports (the export traffic still becomes its regular UDP session, so
packet accounting is unchanged). Without the key nothing changes (corpus parity stays 100%).

### Config keys (`[default]` or node section)
| key | default | meaning |
|---|---|---|
| `flowCollectorPorts` | `2055;2056;4739;6343;9995;9996` in `--flows` mode, unset (= off) in pcap mode | UDP/TCP/SCTP destination ports carrying exports; `any` = every UDP datagram whose header parses and every TCP/SCTP stream (a TCP stream without a plausible IPFIX / NetFlow v9 header in its first 64 KiB is ignored) |
| `flowFormats` | all | restrict formats (`--flows X` sets it) |
| `flowCombine` | `true` | merge a unidirectional record with its reverse record into one session |
| `flowCombineTimeout` | `30` s | how long a record waits for its reverse (collector clock = receive time of the datagram, i.e. pcap time; deterministic) |
| `flowDedup` | `false` | drop records identical in exporter, 5-tuple, first and last time |
| `flowMaxPending` | `1000000` | bound on records waiting for a reverse (oldest emitted first, never dropped) |
| `flowScaleSampling` | `true` | multiply NetFlow/IPFIX counters by the sampling interval (v5 header, IE 34/50/305 in records or options data); tag `sampled` |
| `sflowIdleTimeout` / `sflowActiveTimeout` | `60` / `300` s | sFlow sample aggregation into flows |
| `flowMaxOrphanBytes` | 16 MiB | data sets buffered while their template is unknown |
| `flowTags` | — | extra tags; `flowExporterTag` (default true) adds `exporter-<ip>` |
| `flowExtraFields` | `true` | write the `flow.*` fields (below) and register them in `<prefix>fields`; `false` = documents exactly as before (no `flow` object, no field docs) |

### Decoders
* **NetFlow v1/v5/v7**: fixed records (v1: 16-byte header, 48-byte records, flags at offset 40; v5: 24/48;
  v7 (Catalyst): 24/52); times from `First`/`Last` relative to `SysUptime` (32-bit wrap safe) and the
  header's `unix_secs`+`unix_nsecs`; sampling interval and engine type/id from the v5 header. Tag `netflow`.
* **NetFlow v9** (RFC 3954) and **IPFIX** (RFC 7011): template and options-template sets per
  (exporter address, source id / observation domain, version); template withdrawal; variable-length
  fields (1- and 3-byte length forms); enterprise elements skipped safely, except RFC 5103 reverse elements
  (PEN 29305: reverse octets/packets/flags) and NSEL/IPFIX initiator/responder counters (IE 231/232/298/299),
  which make a record bidirectional; data sets that arrive **before** their template are buffered (bounded)
  and decoded when it arrives (counted as `no_template` if it never does). Times: IE 150–157 (s, ms, µs/ns
  NTP), 158/159 (delta µs), 21/22 relative to the v9 header uptime or IPFIX `systemInitTimeMilliseconds`
  (IE 160, from options data or the record). Addresses IE 8/12/27/28, ports 7/11, protocol 4, TCP flags 6,
  ICMP 32/139/176–179, MACs 56/80(/57), VLAN 58/243, counters 1/2 (fallback 85/86, 23/24).
* **Transport** (`src/flows/stream.rs`): UDP datagrams are messages. **TCP** (IPFIX, RFC 7011 §10.4):
  segments are ordered by sequence number (overlaps and retransmissions trimmed, out-of-order data
  buffered up to 4 MiB per connection; a hole that never fills is skipped, counted, and the framing is
  re-synchronised on the next plausible IPFIX header — also used for connections picked up mid-stream),
  then split by the message length field. **NetFlow v9 over TCP** (`src/flows/v9frame.rs`; RFC 3954 §2
  is transport independent but defines no TCP framing, exporters write packets back to back): the
  header has a record *count*, not a length, so packets are framed by parsing — the 20-byte header, then
  FlowSets (explicit 16-bit length) until `count` records are consumed, counted as RFC 3954 §5.1 defines:
  one per template record (FlowSet 0), one per options template record (FlowSet 1), `(length − 4) /
  record length` per data FlowSet (record length from its template / options template; the packet ends
  with the FlowSet that reaches `count`). A data FlowSet whose template is not known (data sent before
  its template on the connection, or a reserved FlowSet id 2–255) cannot be counted, so the packet
  **fails safe**: it is not decoded, its bytes are counted in `stream_skipped_bytes` and the packet in
  `stream_unframed`, and framing resumes at the next plausible v9 header, found by walking the FlowSet
  lengths (version 9 — itself a reserved FlowSet id —, count ≥ 1, a valid first FlowSet header, export
  time within a day of the previous header and, for the same source id, sequence +1…+4096); if the walk
  breaks (bad FlowSet length, > 64 KiB) the stream is byte-scanned for such a header (`stream_resyncs`).
  Templates are learned for framing only from framed packets, so framing and decoding agree. Over UDP
  and SCTP the same data-before-template packet is buffered and decoded once the template arrives; over
  TCP it is lost (exporters send templates first on a new connection, so only a mid-stream or
  misbehaving exporter is affected). A connection's version (9 or 10) is fixed by its first framed
  message. **SCTP** (IPFIX RFC 7011 §10.2, NetFlow v9 RFC 3954 §2, PR-SCTP): one message
  per user message on any stream, fragmented user messages (B/E flags, consecutive TSNs per stream)
  reassembled, retransmitted TSNs ignored, bundled chunks handled. **Template lifetime** = transport
  session: templates are keyed by (exporter, domain, version, session); a SYN / INIT starts a new session,
  FIN/RST / SHUTDOWN/ABORT end it and drop its templates (data sets still waiting for a template are
  counted as `no_template`). Templates are kept per SCTP association, not per stream, so exporters that
  send templates on stream 0 and data on other streams work. Only the exporter→collector direction is
  read (packets to a collector port).
* **sFlow v5**: flow samples and expanded flow samples. Raw packet header records (Ethernet, IPv4, IPv6)
  are decoded with the regular packet decoder (header padded to the original frame length, defrag off;
  a header whose tunnel payload does not decode falls back to the outer IP header); sampled
  Ethernet/IPv4/IPv6 records are used too. Extended flow records: switch → VLAN, user (1004) → `user`,
  url (1005) → `http.host` (lower case) / `http.uri` (host + path), VNI egress/ingress (1029/1030) → `vni`;
  router (1002), gateway (1003: BGP next hop, AS, peer AS, AS path, communities, local pref), MPLS (1006),
  NAT (1007) and NAT port (1020) records and the sample's input/output ifIndex → `flow.*` fields (below);
  MPLS tunnel/VC/FEC/LVP FEC, VLAN tunnel, L2/IPv4/IPv6 tunnel egress/ingress, decapsulation records are
  validated and skipped (no Arkime field; malformed ones count as `sflow_undecodable`); 802.11, queue, ACL, function, transit and host-sflow
  socket/application records (formats 1013–1019, 1031–1042, 2100–2103, 2200–2210) are skipped by length.
  Records of any other format (non-zero enterprise) are skipped and counted (`sflow_unknown_records`);
  so are enterprise sample types (`sflow_unknown_samples`). Counter samples, including host-sflow
  structures, are counted (`sflow_counters`) and ignored. Samples are aggregated per
  (agent, sub-agent, protocol, endpoints, VLAN) and scaled: packets += sampling rate, bytes += (frame
  length − stripped) × rate; flags/MACs from the samples. Counter samples are counted and ignored.
* **nfcapd** (native, `src/flows/nfcapd.rs`):
  * layout 2 (nfdump ≥ 1.7): V3 records (elements generic flow, IPv4, IPv6, counters (out packets/bytes →
    reverse), VLAN, MAC) and exporter-info records; the per-block "stored uncompressed" flag is honoured;
  * layout 1 (nfdump 1.5/1.6): common records (type 10) decoded through their extension maps (type 2;
    all 1.6 extension sizes are known: interfaces, AS, next hops, VLAN, out counters, aggregated flows,
    MACs, MPLS, router IP/ID, BGP adjacency, received time, NSEL/NEL, latency, port blocks), 32/64-bit
    counters, IPv4/IPv6, exporter-info records;
  * block compression none, LZO1X (`src/flows/lzo.rs`, bounds-checked port of `lzo1x_decompress_safe`),
    BZ2 (`src/flows/bz2.rs`, pure Rust, CRC-checked), LZ4, ZSTD;
  * byte order: nfdump writes host byte order; files from big-endian hosts (magic `0x0CA5` on disk) are
    read like little-endian ones (nfdump itself refuses them: "bad magic");
  * encryption: the layout 2 header has an `encryption` byte, but no nfdump version implements
    encryption — nfdump only writes 0 and refuses other values ("Can not handle encrypted files"); such
    files are refused here too. The former "encrypted files" gap was not a real format.

### Documents
Like `db.rs` session documents, minus everything that needs packets:
`firstPacket`, `lastPacket`, `length`, `packetRange`, `ipProtocol`, `@timestamp`, `source`/`destination`
{`ip`, `port`, `bytes`, `packets`, `geo`, `as`, `mac`}, `srcRIR`/`dstRIR`, `network` {`packets`, `bytes`,
`community_id`, `vlan`}, `tcpflags` (per direction: 1 if the flag was seen; a SYN from the responder counts
as `syn-ack`), `icmp` {`type`, `code`} (ICMP ports are 0 like Arkime's icmp sessions), `segmentCnt:1`,
`node`, `packetPos:[]`, `fileId:[]` (`packetLen:[]` with `enablePacketLen`), `protocol`
(`tcp`/`udp`/`icmp`/`sctp`/`esp`/`gre`/`protoN`), `tags` (`netflow`; IPFIX adds `ipfix`, nfcapd adds
`nfcapd`; sFlow is `sflow`; plus `exporter-<ip>`, `sampled`). No `client`/`server`/`totDataBytes`
(flows carry no payload byte counts). sFlow extended user/url/VNI records add `user`, `http.host`/`http.uri`
and `vni` (with their `*Cnt` fields). Index: `<prefix>sessions3-<rotateIndex suffix of lastPacket>`.
**Id**: `<suffix>-` + base64url(blake3(node, format, exporter, domain, 5-tuple, first/last ms, counters))[..24]
— re-ingesting a file or a duplicated export datagram yields `create` conflicts (counted as dup), not copies.

### Flow fields (`flow.*`, `flowExtraFields=true`)
Exporter data Arkime has no standard field for. Registered like any capture field (field docs in
`<prefix>fields`, group `flow`, each with its `.cnt` doc; IP fields also `.country`/`.asn`/`.rir`), so the stock
viewer shows, lists and searches them (`flow.nexthop == 10.0.0.1`, `flow.nexthop == 10.0.0.0/8`,
`flow.srcAs == 64512`). Written as `"flow":{"<leaf>Cnt":n,"<leaf>":[...]}` (IPs also `<base>GEO/ASN/RIR` arrays
when the geo databases know one); IP db fields end in `Ip`, so the sessions3 dynamic template maps them as
`ip`, the others map as `long`/`keyword` — no template change. Values are distinct (≤ 16 per field); 0 /
`0.0.0.0` / `::` means "not reported" in every format and is not stored (so ToS 0 is not stored).

| expression (db field) | kind | NetFlow v1/v5/v7 | v9 / IPFIX IE | sFlow | nfcapd 1.6 ext / 1.7 element |
|---|---|---|---|---|---|
| `flow.exporter` (`exporterIp`) | ip | exporter address | exporter address | agent | exporter record |
| `flow.domainId` | int | v5 engine type<<8 \| id | v9 source id / observation domain | sub-agent | engine type/id |
| `flow.samplingRate` | int | v5 header interval | 34/50/305 (record or options) | sampling rate | — |
| `flow.nexthop` (`nexthopIp`) | ip | nexthop | 15, 62 | router (1002), MPLS (1006) next hop | 9/10, 10/11 |
| `flow.bgpNexthop` (`bgpNexthopIp`) | ip | — | 18, 63 | gateway next hop | 11/12, 8/9 |
| `flow.srcAs`, `flow.dstAs` | int | v5/v7 src_as, dst_as | 16, 17 | gateway src AS, last AS of the path | 6/7, 7 |
| `flow.prevAs`, `flow.nextAs` | int | — | 129, 128 | gateway src peer AS, first AS of the path | 26, 16 |
| `flow.inIf`, `flow.outIf` | int | input, output | 10, 14 | sample input/output (format 0) | 4/5, 4 |
| `flow.srcMask`, `flow.dstMask` | int | v5/v7 masks | 9/29, 13/30 | router masks | 8, 4 |
| `flow.tos` | int | tos | 5 (195 DSCP << 2) | — | common tos, generic srcTos |
| `flow.endReason` | int | — | 136 | — | common, 4 |
| `flow.natSrcIp`, `flow.natDstIp` | ip | — | 225/281, 226/282 (v9 also NSEL 40001/40002) | NAT (1007) | 39/40, 20/21 |
| `flow.natSrcPort`, `flow.natDstPort` | int | — | 227, 228 (v9 also 40003/40004) | NAT port (1020) | 38, 22 |
| `flow.natEvent` | int | — | 230 | — | 46, 25 |
| `flow.inVlan`, `flow.outVlan` | int | — | 58/243, 59/254 | switch src/dst VLAN | 13, 6 |
| `flow.mplsLabel` | int | — | 70–79 (label = value >> 4) | MPLS in/out stacks (LSE >> 12; values ≤ 0xfffff kept as is) | 22, 14 |
| `flow.asPath` | term | — | — | gateway AS path (`a b {c,d}`, sets in braces) | — |
| `flow.community` | term | — | — | gateway communities (`high:low`) | — |
| `flow.localPref` | int | — | — | gateway local pref | — |

**Bidirectional merge**: the reverse record's values describe the other direction, so its src/dst and in/out
pairs (AS, prev/next AS, interfaces, masks, NAT addresses/ports, VLANs) are swapped before the union; the
same applies to sFlow samples of the reverse direction. Example: forward inIf 1 / outIf 10 + reverse inIf 11
/ outIf 2 → `inIf [1,2]`, `outIf [10,11]`.

### Merging (bidirectional) — differences to netflow2arkime.pl
Same idea as the script's `combine_or_queue` (unordered 5-tuple key; reverse record → one session;
a same-direction record releases the waiting one, never dropped), but: the key includes the exporter and
domain; the clock is the datagram receive time (pcap time), not wall clock, so results are reproducible;
start = min, end = max of both records; reverse TCP flags are kept; already-bidirectional records are not
queued. `flowDedup` uses an exact key (the script rounds the start to the minute, which merges distinct
flows).

## 2. Parity with contrib/netflow2arkime.pl
Same generated export traffic (`tests/flows/flowgen.py`, 335 unidirectional flows) replayed into the script
(`--listen`, Net::Flow 1.003) and into `ark-ingest --flows`; documents compared field by field with
`tests/flows/compare_perl.py` (script output read from ES):

| input | script | ark-ingest | notes |
|---|---|---|---|
| NetFlow v5 | **0 docs** | 205 | script bug: Net::Flow v5 records have no `SetId`, `decode_binary_flow` returns undef for all of them |
| NetFlow v9 | 207 | 207 | 206 matched; script misses the record sent before its template (Net::Flow drops it; ours buffers), and keeps ICMP echo/reply as 2 sessions (type/code in the port makes the reverse key differ; ours: 1 session with icmp type/code, ports 0) |
| IPFIX | 207 | 206 | 206 matched; same ICMP difference |
| sFlow | not supported | 206 | |
| nfcapd (nfdump 1.7.6) | **0 flows** | 206 | the script parses `nfdump -o csv`, whose columns changed in 1.7 (`firstSeen,duration,proto,...`); ours reads the file natively |

On matched sessions, identical: `firstPacket` (except below), `node`, `segmentCnt`, source packets/bytes,
`protocol`, `fileId`, `packetPos`. Differences (all improvements, explained):
* **Field names**: the script writes legacy names `srcPackets`/`srcBytes`/`dstPackets`/`dstBytes`/
  `communityId` (pre-sessions3) which the current viewer does not read (it uses `source.packets`,
  `destination.bytes`, `network.community_id`, see viewer/db.js); values are equal where both exist.
  The script also omits `@timestamp`, `packetRange`, geo/AS/RIR, and writes dotted flat keys.
* `lastPacket`/`length` for flows with first == last: the script forces end = start + 1 **second**; ours keeps the exported time.
* IPFIX biflow (RFC 5103) reverse counters: ignored by the script (dst 0), used by ours.
* IPFIX `tcpControlBits` is 2 bytes: the script unpacks the high byte (flags always 0); ours uses the low byte.
* IPFIX flowStart/EndSysUpTime: the script falls back to the export time (no SysUpTime in IPFIX); ours uses `systemInitTimeMilliseconds`.
* `tcpflags`: the script sets only the forward direction's flags; ours counts both directions (SYN of the responder = `syn-ack`).
* `tags`: `exporter-<ip>` is the real exporter (the script used the replay sender 127.0.0.1 in this test); ours adds `ipfix`.
* ICMP community id: the script computes none; ours uses the ICMP variant like Arkime.
* Ids: the script lets ES generate ids (no date prefix), so the viewer cannot update its sessions (tags: see below); ours are deterministic `<suffix>-…`.

## 3. Viewer check
`ark-ingest --flows` into prefix `flowark` (NetFlow v5/v9, IPFIX, sFlow, nfcapd: 1030 docs; second run:
1030 dup, count unchanged), stock viewer, `e2e/check.py --sample 60`:
stats, files, fields, sessions list, spiview, connections, unique, tags (add/remove by id and expression),
session JSON, session detail (renders with the tags), raw — **pass**. The packets pane answers
"No pcap data found" and the pcap endpoints return HTTP 200 with an empty body: the viewer handles
packet-less sessions gracefully (check.py counts these as failures because it expects pcap data).
The script's documents in the same viewer: list/detail/spiview/unique pass, but tags fail (ES-generated
ids without index suffix), there is no node in `/api/stats` (the script writes no stats), and the
legacy field names leave the packets/bytes columns empty.

`flow.*` fields (2026-11-22, ES 8.15 on a temporary port, prefix `ff1`, `db.pl init` template, v5 + v9 +
IPFIX + sFlow pcaps from flowgen.py, 824 docs): `ark-ingest --flows` registered the 67 field docs of group
`flow`; the dynamic template mapped every `*Ip` field as `ip`, the numbers as `long`, AS path/community as
`keyword`. `e2e/check.py --global-only --field-search flow.exporter,...` (all 26 expressions): for each field
the stock viewer knows it and `<exp> == <most common value>` returns exactly the sessions ES holds that value
for (e.g. `flow.nexthop == 198.18.0.106` 4/4, `flow.samplingRate == 100` 206/206, `flow.asPath ==
"63000 64515 {65100,65101}"` 1/1); `flow.nexthop == 198.18.0.0/24` 490 = ES term query 490; stats, files,
fields, sessions list, spiview, connections, unique pass.

## 4. Spooler (`ark-spool`)
```
ark-spool --dir DIR --input KIND,IFACE,ADDR:PORT [--input ...]
  KIND: poip-server (accept PCAP-over-IP streams) | poip-client (connect to a PCAP-over-IP server)
        tzsp (UDP TZSP) | flow (raw NetFlow/IPFIX/sFlow UDP)
        flow-tcp (IPFIX / NetFlow v9 over TCP) | flow-sctp (IPFIX / NetFlow v9 over SCTP, kernel SCTP socket)
  [--rotate-secs 60] [--rotate-mb 1024] [--min-free-mb 1024] [--coordinator http://host:port]
  [--done-marker] [--discard-tmp] [--no-fsync] [--udp-rcvbuf-mb 32] [--max-conns 64]
  [--metrics ADDR:PORT] [--stats-json PATH]
```
* PCAP-over-IP = a classic pcap stream on TCP (Arkime's `pcap-over-ip-server`/`-client` readers):
  global header + records, any endianness/precision; the stream's global header and records are copied
  byte for byte. Server mode: one file series per connection (`IF-<ms>-<conn>-<seq>.pcap`); a new
  global header (other linktype) starts a new file.
* TZSP: the encapsulated frame with the receive time, linktype from the TZSP encapsulation.
* Flow UDP: each datagram written as an IPv4/IPv6+UDP packet (linktype RAW) from the exporter
  address/port to the listener, so `ark-ingest --flows` sees the exporter (template streams, tags).
* Flow TCP/SCTP (`crates/spooler/src/flowstream.rs`): one file series per connection (like
  `poip-server`, `--max-conns`), written as synthetic packets that `ark-ingest` reassembles like captured
  export traffic: TCP = SYN, one segment per IPFIX message / NetFlow v9 packet (the spooler frames the
  stream, v9 by parsing exactly like `ark-ingest` above: a v9 packet that cannot be framed is discarded
  and counted in the `stream_discarded_bytes` / `v9_unframed` metrics, a broken v9 stream re-synchronised
  (`stream_resyncs`); a stream that is neither IPFIX nor v9 is closed and written with RST; messages >
  65000 bytes span two segments), FIN; SCTP (one-to-one
  `SOCK_STREAM` socket, stream id from `SCTP_RCVINFO`, partial deliveries joined until `MSG_EOR`) = INIT,
  one DATA chunk per message with its stream id (fragmented above 65000 bytes), SHUTDOWN. Exporters send
  templates only once per TCP/SCTP session, so every file after the first starts with a **template
  replay**: one IPFIX message per observation domain (NetFlow v9: one packet per source id, repeating
  that source's last header time/sysUptime/sequence, record count = templates + options templates +
  options data records) with all live templates and options templates (withdrawals applied) and the last
  options data set of each options template (sampling, systemInitTimeMilliseconds). Each spooled file can therefore be ingested on its own; ingesting the
  series in one run gives the same result (re-sent templates are harmless).
  If SCTP is not available in the kernel (`modprobe sctp`), `flow-sctp` fails at startup with the error.
* Files: written as `.pcap.tmp`, rotated by size or age (also while idle), then flushed, fsynced,
  renamed, directory fsynced; optional `.pcap.done` sidecar; optional `POST /v1/files`
  `{interface, path, first_ts, last_ts, final:true, meta}` to the coordinator, retried with backoff
  until accepted (4xx other than 429 = rejected, logged).
* Memory is bounded by construction (one ≤ 1 MiB write buffer + one record per input).
* Disk full: below `--min-free-mb`, or on ENOSPC, the input stops reading and retries — TCP senders
  are back-pressured; UDP datagrams then queue in the socket buffer and are dropped by the kernel (visible
  in `/proc/net/udp` drops), nothing already received is dropped. A file whose buffer cannot be written
  at shutdown stays `.tmp`.
* Crash / kill -9: only complete files are ever published. At startup, leftover `.pcap.tmp` files are
  truncated to their last complete record and published (`--discard-tmp`: deleted). One spooler per
  directory/interface.
* Counters per input (`GET /metrics` Prometheus, `GET /stats` JSON, `--stats-json`): packets, bytes,
  files, file_bytes, connections, stream_errors, truncated_tail_bytes, backpressure_waits,
  write_retries, udp_malformed, registered, register_retries, tmp_salvaged, tmp_deleted.

### Tests
`tests/spool/spool_test.py ark-spool PCAP... [--small-fs DIR]` (results 2026-11-21, 58 MB/40000-packet
bench pcap + arkime_synthetic.pcap + bigendian.pcap):
* poip-server, 4 MB rotation: 3 connections → 17 files, records byte-identical to the inputs, headers identical, no `.tmp`.
* poip-client, 1 s rotation with a 2.5 s pause mid-stream: 2 files, 40000/40000 records byte-identical.
* kill -9 at ~60 %: 11 published files all complete, an exact prefix (22770 records); restart salvages
  the `.tmp` → 23493 records, still an exact prefix.
* TZSP (50 frames) and flow UDP (20 datagrams) written verbatim/wrapped.
* Disk full (20 MiB tmpfs, `--min-free-mb 4` and `0` = ENOSPC path): the sender blocks, a consumer moving
  files away lets it resume, 40000/40000 records byte-identical.
* Coordinator: 3 files registered (`queued`) via `POST /v1/files`.
* Flow spool: NetFlow v9 + IPFIX + sFlow replayed to a `flow` input, then `ark-ingest --flows` on the
  spooled file: 619 docs = 207 + 206 + 206 (same as from the generator pcaps).

### Flow tests
`tests/flows/run.sh OUT [NFDUMP16_BINDIR [S390X_ROOT]]` runs everything below and prints `ALL PASS`.
* `flowgen.py OUT` (pcaps + truth): NetFlow v1/v5/v7/v9 over UDP, NetFlow v9 over TCP (templates-first
  connection cut into segments anywhere, reordered, retransmitted; a second connection whose data packet
  precedes its template packet → skipped, `stream_unframed=1`, its bytes in `stream_skipped_bytes`, the
  template packet after it framed) and over SCTP (as IPFIX below; the data-before-template packet is
  buffered and decoded), IPFIX over UDP, over TCP (segments cutting
  messages anywhere, a reordered pair, a retransmission, then a second connection on the same 4-tuple
  whose data set refers to the first connection's template → must stay undecoded) and over SCTP
  (templates on stream 0, data on streams 1–3, bundling, a message fragmented over three chunks, a
  retransmitted chunk), sFlow with extended/enterprise records, host-sflow counters and enterprise samples.
  `verify.py truth.json tests.json KIND [stdout]`: every flow once with exact counters and times, sFlow
  `user`/`http`/`vni` values, the exact `flow.*` values (every field each format carries, with distinct
  per-flow values; reverse halves swapped; `<leaf>Cnt` checked), and the counters (unknown records/samples,
  TCP sessions, `no_template`).
  Results 2026-11-22: v1 205/205, v5 205/205, v7 205/205, v9 207/207, v9-TCP 206/206, v9-SCTP 207/207,
  IPFIX 206/206, IPFIX-TCP
  206/206, IPFIX-SCTP 206/206, sFlow 206/206, 0 problems each; `flow.*` fields per run: v1 5, v5 10, v7 9,
  v9 (UDP/TCP/SCTP) 17, IPFIX (UDP/TCP/SCTP) 22, sFlow 22 distinct fields, all values exact.
* `make-nfcapd.sh OUT [NFDUMP16_BINDIR [S390X_ROOT]]`: the v1/v5/v7/v9/IPFIX exports replayed into real
  collectors — nfcapd 1.7.6 (layout 2), nfcapd 1.6.25 built from source (layout 1, `-T all` extensions)
  and the Ubuntu s390x nfdump 1.7.6 package under `qemu-s390x` (big-endian files) — and rewritten by the
  same nfdump in every compression it has (1.7: none/LZO/BZ2/LZ4/ZSTD, 1.6: none/LZO/BZ2/LZ4); nfdump's
  own record dump of each file (`-o fmt:` times, endpoints, in/out counters, exporter, flags, VLAN, and
  engine, next hops, AS, adjacent AS, interfaces, masks, ToS, end reason, dst VLAN, MPLS 1–2, NAT
  addresses/ports/event for the `flow.*` fields; nfdump 1.6 without NSEL prints no NAT columns, and the
  s390x nfdump stores 2-byte VLAN elements shifted into the upper half of its 32-bit VLAN, so VLAN > 4095
  counts as not reported) is the reference. `verify_nfdump.py`: ark-ingest's documents (`flowCombine=false`) equal nfdump's records
  as a multiset — 14/14 files, 1668/1668 records each, 0 problems.
* `spool_stream_test.sh OUT`: IPFIX and NetFlow v9 over TCP (sent in 333-byte pieces) and SCTP (stream ids 0–3) into
  `ark-spool` with ~8 kB rotation (4–9 files per connection); all files in one run verify 206/206, and each
  file ingested alone decodes all its records (334 total = one run, `no_template=0`) thanks to the
  template replay; NetFlow v9 the same (TCP: verify `netflow9-tcp`, the data packet before its template
  discarded by the spooler; SCTP: verify `netflow9-sctp`).
* `cargo test --test flows`: nfcapd fixtures (`tests/flows/data`: 1.6 LZO/BZ2, 1.7 LZO, big-endian BZ2)
  decode to the identical 1668 records; truncated/bit-flipped copies of them and of the flow-export fuzz
  seeds (`tests/fuzz-regressions/flow_export/seed-*`: v1, v7, sFlow enterprise, IPFIX and NetFlow v9 over TCP/SCTP, `v9-tcp-skip-past-end` = the one crash a 5-min `flow_export` fuzz run found in
  the v9 TCP framer, fixed) never
  panic. The cargo-fuzz target `flow_export` takes TCP/SCTP packets (items with length bit 15 set) and
  nfcapd files (input starting with the magic) as well as datagrams.
* `replay_udp.py`, `send_stream.py` (TCP/SCTP sender), `compare_perl.py`.
