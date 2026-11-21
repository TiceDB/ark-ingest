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
- Telecom group: `sip`, `stun`, `diameter`, `m3ua` (+ `tcap` sccp/tcap sub-parser, `camel`), `radius`, `pana`, `snmp`,
  `isakmp`, `ntp`, `ptp`, `nfs`, `rpc`, `tftp` (all their field groups 100% on the corpus).
- TLS group: `tls` (JA3/JA3S/JA4/JA4_r, SNI, record merging), `certs` (cert object), `dtls`, `quic` (gQUIC CHLO, fbzero,
  IETF Initial decryption), `ssh` (HASSH), `openvpn`; named functions tls_process_client_hello/server_hello/
  server_certificate/single_certificate. Only remaining tls/cert diff: smtp-starttls (needs the smtp parser).
- Windows group: `smb`, `dcerpc` (+ "dcerpc" sub-parser registry of interface UUIDs), `krb5`, `ldap`, `rdp` (+ rdpudp),
  `tds`, `mysql`, `postgresql`, `oracle`; shared helpers `parsers/util/asn1.rs` (BER + `Bsb` cursor + parse_time)
  and `parsers/util/ntlm.rs` (NTLMSSP decode, base64 variant, UCS-2/UTF-16LE conversion).
- ICS group: `modbus`, `bacnet`, `enip` (+ `cip` protocol), `dnp3`, `s7comm` (+ `s7comm-plus`), `synchrophasor`,
  `c1222`, `opcua`, `mqtt`, `adb`; shared helper `parsers/util/bsb.rs` (BSB reader with C error semantics);
  named-function registry `ParserInit::add_named_func` / `parsers::call_named_func` (opcua -> "tls_process_single_certificate").
  ARP/ES-IS/IS-IS/OSPF/IGMP/PIM/LLDP/XID/ESP/AH were already complete in the core (no separate parser files).
- CLI `--tests` output, multiple `-r` files as one stream; `scripts/parity.sh`.
- Tests: reader, JSON escaping, session ids, decode, gmtime; fuzz-style garbled/truncated corpus test; multi-file stream test.

## Python host (Phase 4, `src/python`, cargo feature `python`, default on)
- `arkime`, `arkime_session`, `arkime_packet` with the API 608 surface; scripts load from `parsersDir` and `plugins=`;
  `disablePython` (default true), `-o key=value` CLI overrides; `pythonMode=single` only.
- Parity: `oracle/python/run.sh compare` -> 28/28 files / 64 sessions / 4010 values identical to Arkime capture with
  Python enabled (Arkime's tests/plugins/python*.py on the python.t pcaps, plus 4 own parsers in `oracle/python/plugins`).
  `oracle/python/python.ini` = compare.ini + pluginsDir + `disableParsers` for the C parsers not yet ported
  (dns, ftp, imap, irc, nbns, pop3, smtp, ssdp); shrink that list (and rerun `run.sh golden`) as they land.
- `cargo test --test python_host`: python.t assertions + hazard script (`tests/python/pyhazard.py`).
- Python heap accounting (`python::python_heap_bytes()`, final `python:` stats line on stdout).
- Quick single runs on bench-data/mixed.pcap (481 MB, 2-core box shared with other jobs, wall time noisy):
  Python off: user 7.88 s, RSS 86.9 MB; trivial TCP "GET " classifier (20k calls): user 8.01 s (+1.6%), RSS 95.5 MB
  (+8.6 MB, Python heap 3.75 MB); worst case parser on every TCP/UDP session (210k calls): user 9.26 s (+17%), RSS 94.8 MB.
- Per-session Python state is carried by spill records and checkpoints: `set_attr` values and parser callables
  are pickled (module-level functions by reference, `register_parser_buf` buffers kept); unpicklable state
  (lambdas, closures, ...) falls back to pinning (spill, counted) / saving at the checkpoint (counted).
  `cargo test --test ckpt_python`: 11 python.t pcaps split in 4 with a checkpoint after each piece (also with
  spillForce) give the unsplit documents; a lambda attribute forces the fallback.
- Next: `per-shard-subinterpreters` / `free-threaded` modes, getters of ported parsers (dns.host, cert.alt).

## Lease worker (Phase 6 worker side + Phase 7 integration, `src/worker`, `ark-ingest worker`)
- Lease loop (capacity = `--streams`), heartbeats with fencing (409 stops all writes), one thread per lease,
  per-lease engine/ES client/stats, deterministic ids + `create` (`index` for re-parse), file numbers allocated
  before reading and recorded with the coordinator (`/filenum`), files docs, rewrite storage (`Storage`,
  `Engine::sync` + `finish_input` before an input is done), per-file accounting (balanced) + full BLAKE3.
- K-way merge of overlap groups with exact-duplicate dropping (`duplicate_overlap`).
- Checkpoints on the shared FS: engine state (dispatcher, decoder frags, all shards' sessions incl. parser
  state, queues, timers), files table, drafts; batch checkpoints (`waiting`), progress checkpoints every
  `checkpointEvery` recorded via heartbeat; resume from either (shard count may change); finalize leases;
  `fileBoundaryPolicy=midsave`; drafts; late files (`separate` / `reparse-window`); re-parse leases (delete first).
- SIGTERM: checkpoint + release; `budget_exhausted` release; Prometheus `/metrics`; Helm runs the real worker.
- Coordinator additions: heartbeat `checkpoint_ref`, `POST /v1/lease/{stream}/filenum`, re-parse picks up
  handed-back late files, standalone `[workspace]`.
- Tests: `cargo test --release --test ckpt` (checkpoint/restore after every file, 1↔2↔3 shards: identical docs);
  `tests/worker/wtest.py` (split, chaos, dups, overlap, finalize, multi, late, drafts, sigterm — all pass, see
  docs/DEPLOY.md §8); `tests/worker/kindtest.py` on kind.
- `budget_exhausted` covered by `wtest.py budget` (standard worker at a 16 MB budget with only unspillable
  sessions releases, the stream is promoted to `large`, a large worker resumes from the checkpoint).
- Not done: KEDA-driven scale-to-zero run with real ingest; 200-interface kind run.
- Scale run on kind (`tests/worker/scaletest.py`, docs/DEPLOY.md §6): 200 interfaces, scanner discovery, KEDA with 2
  classes, 6 random pod kills, small class 0 -> 3 -> 0 -> 1 -> 0, stock viewer: ledger all done, 0 dead letters,
  202 694 docs = local reference, ids unique, viewer OK. Fixes: scanner registration order, KEDA query counts
  pending finalizes, KEDA/Postgres probe tolerance on kind.
- Viewer with 3000 nodes (`tests/viewer_ux/nodes_ux.py`, docs/DEPLOY.md §4): stats 245 ms, sessions ~50 ms;
  stock Total/Average dstats graphs fail (max_result_window), Parliament and retention capped at 1000 nodes.
- Not done: automated `budget_exhausted` test.

## ES output (done)
- `ark-ingest -c X -n N -r F...` writes to ES like capture: template version check (>= 83), fields load +
  registration, `fn-<node>` sequence (seeded at 100), in-place files docs (refresh before sessions, reliable
  close update), session bulk through `crates/es-sink` (`create`, 409 = dup), stats every 2 s + dstats.
- gzip level `compressESLevel` (default 6 = upstream's zlib default; mixed.pcap 51.9 MB on the wire vs upstream
  53.1 MB, level 1 70.2 MB; +5 CPU-s per 450 MB of documents, bench/NOTES.md).
- `--dryrun` builds identical docs and discards them; `--stats-json <path>` + final accounting line
  (`packets_read = packets_in_sessions + Σ discards`, docs ok/dup/dead-lettered; exit 4 on dead letters).
- e2e (stock viewer, 10 pcaps/19 sessions): upstream vs ark-ingest 0 hard differences, also with gap0;
  remaining soft diffs are protocol values of unported parsers. Re-ingest of the same pcaps: 19/19 dup,
  doc count unchanged. bench scan.pcap ES mode: exactly 500000 docs.

## PCAP rewrite storage (`src/writer.rs`, PLAN §4.13)
- `pcapWriteMethod`/`pcapStorage` = `inplace` | `rewrite` | `auto` (default; in place for classic pcap, rewrite for
  pcapng, `.gz`/`.zst`, and from the first caplen > 65535 record on). writer-simple files via `crates/arkime-pcap`
  (zstd default, gzip/none, aes-256-ctr with `[keks]`; `aes-192-cbc` DEK wrapping added to the crate = Arkime's
  default `simpleDEKEncoding`, viewer-compat test covers it). One output per (input, linktype), maxFileSizeG /
  maxFileTimeM rotation, fsync + files close update before an input is done. caplen > 65535 -> cut + tag
  `pcap-truncated-for-viewer`. Tests: `tests/rewrite.rs`, crate `roundtrip` + `viewer_compat`.
- e2e (stock viewer, `e2e/README.md` "Rewrite mode"): forced rewrite on the 10 baseline pcaps vs
  `baselines/upstream-sample10.json`: 0 hard; 10 pcaps + 2-linktype pcapng + `.zst` input (22 sessions) vs
  upstream in place on the originals (`baselines/upstream-rewrite12.json`): 0 hard for rewrite/zstd,
  rewrite/aes-256-ctr (aes-192-cbc DEK, zstd), rewrite/aes-256-ctr (aes-256-gcm DEK, gzip), and `auto`.
  Only soft diffs: files list / spiview `fileand` (rewritten names).

## Parity (198 corpus pcaps, 905 golden sessions)
- Overall: 904/905 sessions matched, 0 extra; field values 45605/54135 = 84.24%; 32/198 files identical.
- Core-only (`--ignore $(cat scripts/core-ignore.txt)`, i.e. unported parser groups + protocol/tags/user):
  44882/44894 = 99.97%; 903/904 sessions identical; 197/198 files identical.
- maildns group ported (dns incl. llmnr/mdns, smtp, imap, pop3, ftp, irc, nbns, ssdp): dns/email/ftp/irc/nbns/ssdp groups
  100% (email except socks5-smtp-503, which needs the socks parser); `dnssec_synthetic` DNS mid-save reproduced.
- All remaining protocol/tags/user differences come from unported parsers.

## Unported parser groups (golden field values affected)
tls 806, email/smtp 532, dcerpc 198, dns 178, ntlm 158, stun 151, sip 148, mqtt 138, snmp 130, adb 116,
smb 114, isakmp 104, bacnet 82, nbns 80, diameter 78, cert 76, radius 70, synchrophasor 70, modbus 66, enip 62,
ntp 54, ssh 54, socks 52, s7comm 52, camel 40, sccp 40, c1222 36, krb5 34, dnp3 32, ldap 30, quic 28, ssdp 28,
m3ua 28, websocket 25, irc 20, postgresql 20, ftp 20, tcap 20, opcua 16, tftp 12, pana 12, oracle 12, mysql 11,
ptp 8, rdp 8 (+ protocol 1208, tags 164, user 70 values spread over these).

## Ported groups
- http (http, http2, websocket, socks): all http/websocket/socks values match except `http.host` values the
  tls parser adds from SNI (tls is unported). Shared helpers: util/http_parser.rs, util/hpack.rs, util/magic.rs, util/glib.rs.

## Flow sources and spooler (Phase 10, see docs/INPUTS.md)
- `ark-ingest --flows <format>`: NetFlow v5/v9, IPFIX (templates, options, varlen, enterprise skip, RFC 5103 biflow,
  data-before-template buffering), sFlow v5 (raw headers via the packet decoder, scaled), native nfcapd
  (nfdump 1.7 layout 2, none/LZ4/ZSTD) -> packet-less sessions3 docs, bidirectional merge, deterministic ids.
  Pcap-mode tap only with `flowCollectorPorts` (corpus parity still 100.00%).
- Generated NetFlow v5/v9/IPFIX/sFlow/nfcapd test data verify exactly (`tests/flows`); parity vs
  contrib/netflow2arkime.pl documented (script: 0 docs for v5 and nfcapd 1.7, legacy field names).
- Stock viewer: list/detail/spiview/connections/unique/tags pass; packet panes report "No pcap data found" (graceful).
- `ark-spool` (crates/spooler): PCAP-over-IP server/client, TZSP, flow UDP -> rolling atomic pcaps, disk-full
  back-pressure, kill -9 safe (.tmp salvage), coordinator registration; `tests/spool/spool_test.py` all pass.
- Not done: nfcapd layout 1 / LZO / BZ2, sFlow enterprise records, NetFlow v1/v7, IPFIX over TCP/SCTP.

## Phase 8: rules, field ops, custom fields, WISE (done)
- Field ops + all pseudo-fields, int ops, `[custom-fields]`, `[custom-fields-remap]`, `[override-ips]`/`overrideIpsFiles`,
  `[packet-drop-ips]`/`packetDropIpsFiles` (discard `ip_dropped`), extraTags (`-t`), extraOps (`--op`), `_dropBy*`
  (discard `drop_by_rule`), `_dontSaveSPI` packets (discard `dont_save_spi`).
- Rules: every `when` incl. `everyPacket` (implemented), bpf via libpcap compiler + Rust cBPF VM, fields with
  startsWith/endsWith/contains, int ranges, CIDR/ipv4/ipv6, `!field`, `.cnt`, `${var}`; dontSaveBPFs/minPacketsSaveBPFs.
- Rules parity (upstream `--tests`, tests/rules.yaml + oracle/rules/extra-rules.yaml + overrides/custom fields/
  packet-drop/extra tags+ops, 198 pcaps): 880/880 sessions identical, 58561/58561 values = 100%.
- WISE v2 client (all built-in types, `[wise-types]`, md5;contentType, domain/url rules, tuples, cache, batching,
  runtime fields + ES fields registration, remap). Parity vs upstream ES-mode goldens with the stock WISE server
  (oracle/wise-goldens): feature delta identical for 852/905 sessions, 194/198 files; the rest are upstream
  artefacts: arkime_synthetic 31 + modbus 1 sessions where upstream nondeterministically misses WISE results
  (two upstream runs tag different session sets), wireshark-esp 20 ESP sessions upstream drops when wise.so is on,
  smtp-zip (upstream ES mode emits no email.sha256, so no sha256 lookup).
- Robustness (`oracle/wise/robustness-test.sh`, http-* pcaps): WISE down + wiseMaxHold=3 -> 15/15 docs saved, all
  tagged `wise-failed`; 2 s delay + first 3 POSTs 503 -> 15/15 docs identical to a direct run, no `wise-failed`.
- Rules reload on file change (`rulesReloadSeconds`, default 10; `tests/rules_reload.rs`).
- `filenameOps` (regex on the input's real path, `\N` expansion; CLI and worker): `oracle/filenameops/run.sh compare`
  on gre-*/dns-error (+2 non-matching) vs upstream capture: 14/14 sessions, 959/959 values identical.
- Not done: wise_retry backfill job (needs the control DB).
- Regression fixed: the rules oracle had dropped to 185/198 files after the perf-memory merge. Commit 0ca01fe
  (sparse interned fields) inserted a field's first value via `new_field` and returned before the fieldSet hook,
  so fieldSet rules only fired from the second value on (`tlsrulestest`, `socksipset`, `rule-fs-example`/
  `rule-asset` = extra-rules.yaml's `asset: "Rule-Asset"` lowercased). Goldens and rules config were unchanged.
  Fixed for str/int/float/ip adds; back to 198/198, 880/880 sessions. Guarded by `tests/rules_oracle.rs`
  (cargo test on the affected pcaps vs the goldens) and `scripts/all-oracles.sh` (corpus 198/198, rules 198/198,
  python 28/28, filenameOps 6/6, one summary, non-zero exit on any mismatch; WISE needs ES + a WISE server).
- WISE backfill (PLAN §4.7/§8.2, docs/DEPLOY.md §8): worker records `wise-failed` docs + their lookups in
  `wise_retry` (complete / `POST /v1/wise_retry`); `reenrich` job API in the coordinator (claim/results/finish,
  attempts, status + metrics, delete-job cleanup); `ark-ingest reenrich` (+ `--sweep`, `--print-lookups`,
  helm CronJob `reenrich.enabled`). `wtest.py --only wise`: WISE down -> 271/310 tagged; backfill -> 310/310
  docs identical to a WISE-up run, tag gone, WISE fields registered.
- Not done: rules reload on file change; `filenameOps`.

## Phase 5: memory model + multi-threading (done)
- Compact sessions: 88 B resident slot + boxed body, fingerprint table, sparse interned fields, varint packet
  positions, mmapped GeoIP. scan.pcap: heap/session 3390 -> 605 B, RSS/session 3696 -> 636 B,
  peak RSS 1.95 GB -> 339 MB.
- Multi-threading: `packetThreads=N` shard threads behind a read/decode/dispatch thread; broadcast stream clock;
  `timeoutMode` exact/arkime/auto. Corpus and bench files: identical document multisets for 1/2/4 shards.
- Memory budget (`memoryBudget`, cgroup aware), tracking allocator with subsystem tags + Python heap, pressure
  levels, admission control that never deadlocks or aborts.
- Spill: per-shard postcard+zstd spill file, LRU, transparent restore; all 61 parser/object types registered
  (unspillable_total = 0 on the corpus with --spill-force; Python attrs/parsers are pickled, only unpicklable
  ones stay in RAM and are counted).
- Tests: `--spill-force` corpus byte-identical; 1/2/4 shards (also with --spill-force) identical sorted output;
  cgroup runs (scripts/cgroup-run.sh) scan 25%/50%, mixed 50%, scan5 at 2 GB: no OOM, identical output
  (numbers in bench/NOTES.md).
- Second shard thread (perf, scan.pcap): the read/decode/dispatch thread is 5-8% of the samples, not the
  bottleneck; 70% of the CPU is end-of-input document building in the shards. Documents are now written
  without temporary Strings (-21% cycles on scan, byte-identical output); see bench/NOTES.md.
- Open: throughput penalty of heavy spilling (mixed at 50%: 8.5x wall time; RSS-driven pressure overshoots
  because of malloc fragmentation); exact-mode sweep caps cannot reproduce Arkime's per-packet caps with N>1.

## Phase 9: index layout + per-interface deletion (done, docs/DELETION.md)
- `indexMode=shared|grouped` (+ `indexGroup`, CLI `--index-group N`): grouped writes
  `<prefix>g<NNN>_sessions3-<suffix>` (session and flow docs); coordinator leases carry `group_no`.
- `scripts/grouped-indices.py`: clone sessions3 + ECS templates for `<prefix>g*_sessions3-*` (re-applyable,
  `_meta` preserved, `--update-existing`), viewer `queryExtraIndices` line, `list`, `retention --days N`.
- Coordinator delete job: dedicated groups are dropped by index name (re-checked under the group lock,
  groups with a deleting member are never assigned/rebalanced into), shared groups get delete_by_query on
  the group indices only (+ shared indices), optional expunge forcemerge; `tests/delete_grouped_es.rs`.
- node = interface (`if-<id>`): stats `<node>`, files `<node>-<num>`, `sequence fn-<node>`, dstats
  `<node>-<slot>-<iv>` with `dstatsIntervals` — all per node, all removed by the delete job (verified e2e).
- Stock-viewer e2e `e2e/grouped-e2e.sh`: coordinator (grouped) + lease worker + ark-ingest for 2 interfaces
  in 2 groups, check.py PASS (time-range list, detail/packets/pcap/raw, tags on `x@` ids, stats/files per
  node); delete of `ifa` drops group 1, then check.py PASS with `ifa` absent from viewer and ES
  (sessions, files, stats, dstats, sequence). Parity after merging master: 905/905, 100.00%.
- Deletion benchmark `bench/delete_bench.py` (5 M docs, 50 interfaces, 10 groups; one interface = 100k docs):
  shared delete_by_query 115 s / 34 ES CPU-s, group-limited 12 s / 7 CPU-s, dropping a dedicated group 0.2 s;
  expunge of the 5 GB shared index 603 s / 218 CPU-s. Details and recommendations: docs/DELETION.md.

## Next
- Port protocol parsers against `src/parsers` (see ARCHITECTURE.md), starting with http, tls/certs, dns, smtp.
- Shared parser helpers: ASN.1 BER, NTLM decode, basic magic sniffing.
- Multi-shard threading, ledger/checkpoints (later phases of PLAN.md).
