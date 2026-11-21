# Inputs: flow sources and the spooler (PLAN §4.2.3, Phase 10)

Two additions to the pcap path:

* **Flow sources** (`src/flows`): NetFlow v5, NetFlow v9, IPFIX, sFlow v5 and nfdump `nfcapd` files become
  packet-less Arkime `sessions3` documents (the shape `contrib/netflow2arkime.pl` writes: `fileId:[]`,
  `packetPos:[]`, tag `netflow`).
* **Spooler** (`ark-spool`, `crates/spooler`): live streams (PCAP-over-IP, TZSP, raw flow export UDP) are
  written to rolling, atomically published pcap files and optionally registered with the coordinator,
  so overload becomes disk usage instead of drops.

```
 exporters --UDP--> ark-spool (flow,IF,...) --> DIR/IF/*.pcap --> ark-ingest --flows auto -r ...
 tcpdump -w - | nc -> ark-spool (poip-*)   --> DIR/IF/*.pcap --> ark-ingest -r ... (normal pcap mode)
 nfcapd ----------------------------------------> nfcapd.*   --> ark-ingest --flows auto -r ...
 pcap with export traffic --------------------------------------> ark-ingest -o flowCollectorPorts=2055 -r ...
```

## 1. Flow sources

### CLI
```
ark-ingest --flows <netflow|v5|v9|ipfix|sflow|nfcapd|auto>[,..] -c arkime.ini -n NODE [--tests|--dryrun] -r FILE ...
```
Each `-r` is either an **nfcapd file** (detected by magic `0xA50C`) or a **pcap/pcapng** containing export
datagrams; the UDP payloads sent to a collector port are decoded (IPv4/IPv6, VLAN, tunnels and IP
fragments are handled by the regular packet decoder). Output modes are the same as pcap mode (ES with
`create` + deterministic ids, `--dryrun`, `--tests`); a final `ark-ingest flows:` line and `--stats-json`
give exact counters (datagrams, unknown/malformed datagrams, records, records without IPs, options
records, templates, records whose template never arrived, sFlow samples/counter samples, merges, docs,
docs ok/dup/dead-lettered).

**Pcap mode auto-detect**: with `flowCollectorPorts` configured, normal pcap ingestion *also* decodes UDP
datagrams to those ports as flow exports (the export traffic still becomes its regular UDP session, so
packet accounting is unchanged). Without the key nothing changes (corpus parity stays 100%).

### Config keys (`[default]` or node section)
| key | default | meaning |
|---|---|---|
| `flowCollectorPorts` | `2055;2056;4739;6343;9995;9996` in `--flows` mode, unset (= off) in pcap mode | UDP destination ports carrying exports; `any` = every UDP datagram whose header parses |
| `flowFormats` | all | restrict formats (`--flows X` sets it) |
| `flowCombine` | `true` | merge a unidirectional record with its reverse record into one session |
| `flowCombineTimeout` | `30` s | how long a record waits for its reverse (collector clock = receive time of the datagram, i.e. pcap time; deterministic) |
| `flowDedup` | `false` | drop records identical in exporter, 5-tuple, first and last time |
| `flowMaxPending` | `1000000` | bound on records waiting for a reverse (oldest emitted first, never dropped) |
| `flowScaleSampling` | `true` | multiply NetFlow/IPFIX counters by the sampling interval (v5 header, IE 34/50/305 in records or options data); tag `sampled` |
| `sflowIdleTimeout` / `sflowActiveTimeout` | `60` / `300` s | sFlow sample aggregation into flows |
| `flowMaxOrphanBytes` | 16 MiB | data sets buffered while their template is unknown |
| `flowTags` | — | extra tags; `flowExporterTag` (default true) adds `exporter-<ip>` |

### Decoders
* **NetFlow v5**: 48-byte records; times from `First`/`Last` relative to `SysUptime` (32-bit wrap safe)
  and the header's `unix_secs`+`unix_nsecs`; sampling interval from the header.
* **NetFlow v9** (RFC 3954) and **IPFIX** (RFC 7011): template and options-template sets per
  (exporter address, source id / observation domain, version); template withdrawal; variable-length
  fields (1- and 3-byte length forms); enterprise elements skipped safely, except RFC 5103 reverse elements
  (PEN 29305: reverse octets/packets/flags) and NSEL/IPFIX initiator/responder counters (IE 231/232/298/299),
  which make a record bidirectional; data sets that arrive **before** their template are buffered (bounded)
  and decoded when it arrives (counted as `no_template` if it never does). Times: IE 150–157 (s, ms, µs/ns
  NTP), 158/159 (delta µs), 21/22 relative to the v9 header uptime or IPFIX `systemInitTimeMilliseconds`
  (IE 160, from options data or the record). Addresses IE 8/12/27/28, ports 7/11, protocol 4, TCP flags 6,
  ICMP 32/139/176–179, MACs 56/80(/57), VLAN 58/243, counters 1/2 (fallback 85/86, 23/24).
* **sFlow v5**: flow samples and expanded flow samples. Raw packet header records (Ethernet, IPv4, IPv6)
  are decoded with the regular packet decoder (header padded to the original frame length, defrag off);
  sampled IPv4/IPv6 records and extended switch (VLAN) records are used too. Samples are aggregated per
  (agent, sub-agent, protocol, endpoints, VLAN) and scaled: packets += sampling rate, bytes += (frame
  length − stripped) × rate; flags/MACs from the samples. Counter samples are counted and ignored.
* **nfcapd** (native, `src/flows/nfcapd.rs`): nfdump ≥ 1.7 file layout 2 with V3 records
  (elements generic flow, IPv4, IPv6, counters (out packets/bytes → reverse), VLAN) and exporter-info
  records; block compression none, LZ4 and ZSTD. Not supported (clear error, nothing ingested):
  layout 1 (nfdump 1.6 files: `nfdump -r old -w new` with nfdump 1.7 converts), LZO and BZ2 compression
  (`nfdump -r F -z=zstd -w G`), encrypted files, big-endian writer hosts.

### Documents
Like `db.rs` session documents, minus everything that needs packets:
`firstPacket`, `lastPacket`, `length`, `packetRange`, `ipProtocol`, `@timestamp`, `source`/`destination`
{`ip`, `port`, `bytes`, `packets`, `geo`, `as`, `mac`}, `srcRIR`/`dstRIR`, `network` {`packets`, `bytes`,
`community_id`, `vlan`}, `tcpflags` (per direction: 1 if the flag was seen; a SYN from the responder counts
as `syn-ack`), `icmp` {`type`, `code`} (ICMP ports are 0 like Arkime's icmp sessions), `segmentCnt:1`,
`node`, `packetPos:[]`, `fileId:[]` (`packetLen:[]` with `enablePacketLen`), `protocol`
(`tcp`/`udp`/`icmp`/`sctp`/`esp`/`gre`/`protoN`), `tags` (`netflow`; IPFIX adds `ipfix`, nfcapd adds
`nfcapd`; sFlow is `sflow`; plus `exporter-<ip>`, `sampled`). No `client`/`server`/`totDataBytes`
(flows carry no payload byte counts). Index: `<prefix>sessions3-<rotateIndex suffix of lastPacket>`.
**Id**: `<suffix>-` + base64url(blake3(node, format, exporter, domain, 5-tuple, first/last ms, counters))[..24]
— re-ingesting a file or a duplicated export datagram yields `create` conflicts (counted as dup), not copies.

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

## 4. Spooler (`ark-spool`)
```
ark-spool --dir DIR --input KIND,IFACE,ADDR:PORT [--input ...]
  KIND: poip-server (accept PCAP-over-IP streams) | poip-client (connect to a PCAP-over-IP server)
        tzsp (UDP TZSP) | flow (raw NetFlow/IPFIX/sFlow UDP)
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
`tests/flows/flowgen.py OUT` (pcaps + truth), `verify.py truth.json tests.json KIND` (every flow once,
exact counters and times), `make-nfcapd.sh OUT` (nfcapd files via a local nfcapd, compressions none/lz4/
zstd/lzo), `replay_udp.py`, `compare_perl.py`. All of NetFlow v5/v9, IPFIX, sFlow and nfcapd
(none/LZ4/ZSTD) verify with 0 problems; LZO is rejected with the recompress hint.
