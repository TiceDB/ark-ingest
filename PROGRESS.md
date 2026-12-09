# Progress

Status of branch final-gaps (master ef14909 + the last Arkime 7 gaps), organised by the phases of PLAN.md
§5. Upstream oracle = Arkime capture at da152a668. Intentional differences to Arkime are in DEVIATIONS.md, not here.

One command re-checks all offline parity (builds the release binary if missing, non-zero exit on any mismatch):

```
scripts/all-oracles.sh          # ALL PASS on final-gaps
  corpus       198/198 files   905/905 sessions   54176/54176 values
  rules        198/198 files   880/880 sessions   58561/58561 values
  python        35/35 files                        4657/4657 values  (also PYOPTS="-o pythonMode=per-shard -o packetThreads=2|4";
                                                                     free-threaded build: docs/DEPLOY.md §2)
  filenameops   12/12 files                         1926/1926 values
  magic        219/219 files                       93006/93006 values (magicMode=libmagic|libmagicnotext|both)
  arkime7      203/203 files   1020/1020 sessions 60720/60720 values (arkimeVersion=7 vs dev7 b4ebe088a goldens)
cargo test --release            # all pass (213 lib tests + integration tests; tests/sinks.rs with ES/ClickHouse/Postgres,
                                #   tests/pg_tls.rs with a TLS Postgres)
(cd crates/coordinator && cargo test --release)   # all pass (needs Postgres; ES for delete tests: ARKCOORD_TEST_ES;
                                #   tests/pg_tls.rs with a TLS Postgres: ARKCOORD_TEST_PG_TLS*)
```

## Phase 0 — Foundations and the oracle: done
- Cargo workspace: main crate (`src/`) + `crates/es-sink`, `crates/arkime-pcap`, `crates/coordinator`, `crates/spooler`.
- Oracle goldens: `oracle/gen-goldens.sh` (upstream `capture --tests` with `oracle/compare.ini` over all 198
  `tests/pcap/*.pcap`) -> `oracle/goldens/`. Comparison: `oracle/compare.py` (tests.pl normalisation, sessions
  matched by identity), driven by `scripts/parity.sh` (`--ignore`, `--show`, `--only`).
- Viewer e2e harness with the stock viewer: `e2e/` (see e2e/README.md).
- Oracle build: `scripts/build-oracle.sh [--deps]` clones Arkime at da152a668 and builds capture only (OS
  packages, lua/kafka off). Regenerating all 198 goldens with that build and comparing (`oracle/gen-goldens.sh
  DIR` + `oracle/compare.py oracle/goldens DIR`): 905/905 sessions, 54176/54176 values identical.
- CI (item 5): `.github/workflows/ci.yml` — fmt check (`rustfmt.toml`), clippy `-D warnings` (workspace,
  coordinator, spooler; remaining allows are justified in place), `cargo test` (workspace + spooler; coordinator
  with Postgres 18 + ES 8.15 services), `cargo deny` (`deny.toml`; one advisory ignored with reason:
  unsafe-libyaml unmaintained), oracle job (build upstream capture, goldens reproducible, `all-oracles.sh`),
  fuzz smoke (60 s per target). Validated with actionlint 1.7.7; every job passes under nektos/act
  (`dev/act.sh <job>`, results and the workflow fixes it found: docs/CI.md); not yet run on GitHub.
- Fuzzing: `fuzz/` (cargo-fuzz, nightly) with 11 targets over `src/fuzzkit.rs`: pcap_file, link (decoder per
  linktype), tcp_any (TCP/UDP/SCTP reassembly + classifier dispatch), dns, http, tls, smb, smtp, asn1
  (snmp/krb5/ldap/tcap), flow_export (NetFlow v9/IPFIX/sFlow), wise_reply. Seeds from Arkime tests/pcap
  (`fuzz/seeds.py`). Each target ran 2 min; found and fixed: NetFlow v9/IPFIX zero-size record template ->
  endless loop; WISE replies with thousands of field definitions -> quadratic memory, then a "too many fields"
  panic (now capped at Arkime's 1024). Reproducers: `tests/fuzz-regressions/`, `tests/fuzz_regress.rs`.
- Dev environment (item 6): `dev/up.sh` / `dev/down.sh` — ES 8.15 (2 GB heap), Postgres 18, stock viewer +
  WISE (node 22, pinned checkout), coordinator, `db.pl init` for prefix `dev`; ports 29200/25432/28005/28081/28090.
  Brought up once: viewer UI and `/api/sessions` 200, WISE lookup answers, coordinator `/healthz` ok and its
  tables migrated; then `dev/down.sh -v`.
- Verified by: `scripts/parity.sh` (corpus line above); local runs of every CI step (fmt, clippy, deny x3,
  cargo test --release, all-oracles, golden regeneration, fuzz smoke).

## Phase 1 — Reading and decoding: done
- Readers (`src/reader.rs`): classic pcap (4 magics, both endians, ns), pcapng (SHB/IDB/EPB/SPB, per-IDB
  linktype + tsresol), `.gz`/`.zst`, exact record offsets, truncated tails / oversize records without panics.
- Decoder (`src/decode*`): Ethernet, 802.1Q/QinQ, 802.2, SLL/SLL2, NULL, RAW, Frame Relay, radiotap, NFLOG,
  802.3br, IPv4 (+defrag), IPv6 ext headers, GRE, ERSPAN I/II/III, VXLAN(-GPE), Geneve, GTP-U, MPLS, PPP, PPPoE,
  NSH, Cisco metadata, AH, corrupt-*/unknown-* sessions; Arkime session ids incl. vlan/vni tracking + collapse.
- Verified by: corpus parity; `cargo test --release --test fuzz` (garbled/truncated corpus copies never panic);
  `--test stream` (multiple `-r` files = one stream).

## Phase 2 — Sessions, core document, ES contract: done
- Sessions (`src/session.rs`, `src/tcp.rs`, `src/shard*`): per-protocol timeouts, maxStreams, tcpSaveTimeout /
  maxPackets mid-saves (rootId/segmentCnt), TCP flags/initRTT/tcpseq/SYN validation/port reuse/OOO queue.
- Documents (`src/db.rs`, `src/json.rs`, `src/geo.rs`): Arkime byte format, GEO/ASN/RIR, OUI, community_id.
- ES output (`src/esout.rs`, `crates/es-sink`): template check (>= 83), fields registration, `fn-<node>`
  sequence, files docs, `create` bulk with deterministic ids (409 = dup), stats/dstats, `compressESLevel`
  (default 6). `--dryrun` builds identical docs; `--stats-json` + balanced packet accounting; exit 4 on dead letters.
- PCAP storage (`src/writer.rs`, `crates/arkime-pcap`): `pcapWriteMethod=inplace|rewrite|auto`, writer-simple
  zstd/gzip/none, aes-256-ctr with aes-192-cbc or aes-256-gcm DEK wrapping, caplen > 65535 cut + tagged.
- Verified by: corpus parity; `cargo test --release --test rewrite`; crate tests `roundtrip` + `viewer_compat`;
  e2e `e2e/run-e2e.sh ... ingest-ark.sh` vs `e2e/baselines/upstream-sample10.json`: 19/19 sessions, 0 hard,
  0 soft differences; rewrite modes (zstd, both aes DEK variants, `auto`) vs `baselines/upstream-rewrite12.json`:
  0 hard (soft: rewritten file names only). Re-ingest: 19/19 duplicates, doc count unchanged.
- Storage options (`src/writer.rs`, `crates/arkime-pcap`): `simpleEncoding=xor-2048`, `simpleShortHeader`,
  `localPcapIndex` (index files + `[-file, offset, len]` triples), `simpleMaxQ` as a bounded disk queue
  (back-pressure, no drops), several `pcapDir` entries with `pcapDirAlgorithm` round-robin / max-free-percent /
  max-free-bytes. Packet dedup (`src/dedup.rs`, `enablePacketDedup`, off by default, packet-time window).
  Verified by: `oracle/storage/compare-upstream.sh` (upstream `capture --copy` of arkime_synthetic.pcap, 9 option
  sets: xor-2048 none/zstd/gzip, short header none/zstd/aes+gzip, localPcapIndex none/zstd/short+xor+zstd):
  all files byte-identical, 1781/1781 positions and all 282 sessions' packetPos / local index bytes identical;
  crate `viewer_compat` (stock pcap.js + db.js fixPacketPos incl. localIndex: 13 file modes, all packets);
  e2e rewrite runs vs `baselines/upstream-rewrite12.json` with two pcapDirs: xor+zstd+short+localIndex
  (round-robin), xor+none+localIndex+simpleMaxQ=50 (max-free-percent), aes-gcm+gzip+short (max-free-bytes):
  22/22 sessions, 0 hard differences each; `oracle/dedup/run.sh`: 8 pcaps with every packet duplicated (half
  with TTL-1) 17/17 sessions, 1038/1038 values identical to upstream; replayed 1 h later in packet time:
  identical to a run without dedup (upstream drops the replay: 6 sessions fewer).

## Phase 3 — Protocol parsers: done
- All 58 parser modules in `src/parsers/` (http/http2/websocket/socks, tls/certs/dtls/quic/ssh/openvpn,
  dns/smtp/imap/pop3/ftp/irc/nbns/ssdp, smb/dcerpc/krb5/ldap/rdp/tds/mysql/postgresql/oracle, telecom, ICS,
  misc/gtp/bgp/dhcp, ...); helpers in `src/parsers/util/` (asn1, ntlm, bsb, http_parser, hpack, magic, glib);
  named-function registry (`ParserInit::add_named_func`). JA3/JA3S/JA4 byte-identical.
- JA4+ (Arkime's closed ja4plus plugin): JA4S, JA4X, JA4SSH in `src/parsers/ja4plus.rs`, opt-in `ja4plus=true`
  (FoxIO License 1.1, see DEVIATIONS.md "JA4+"). Verified by: unit tests against FoxIO's published example
  fingerprints, `tests/ja4plus.rs` on the corpus tls/dtls/ssh pcaps (on: only the new fields appear; off: unchanged).
- Every parser's state is spillable (serde), see ARCHITECTURE.md "Spillable parser state".
- Verified by: corpus parity 905/905 sessions, 54176/54176 values (100%, 0 missing, 0 extra).
- Large inputs (`oracle/large/diff.py`, oracle/large/RESULTS.md): scan 500k, scan5 2.5M, bulk 48 and mixed
  369164 sessions identical; mixed split into 7 chunks identical to unsplit. Remaining upstream differences are
  upstream nondeterminism (`process_commands` skipped under queue back-up), identical with that switched off.

## Phase 4 — Python host: done (`pythonMode=single`, `per-shard`; `free-threaded` on a free-threaded build)
- `src/python` (cargo feature `python`, default on): modules `arkime`, `arkime_session`, `arkime_packet`
  (API 609; dev7 host 703), scripts from `parsersDir`/`plugins=`, heap accounting; per-session state pickled into spill
  records and checkpoints (unpicklable state pinned and counted).
- Verified by: `oracle/python/run.sh compare` (Arkime's `tests/plugins/python*.py` + `oracle/python/plugins`,
  `oracle/python/python.ini` disables only `arp.so`): 35/35 files, 4657/4657 values in `single` and in
  `per-shard` with packetThreads 1, 2, 4 (`PYOPTS=...`; incl. `pygetters`: parser getter fields by name and
  Arkime position, `arkime_packet.get` reader/writer positions); `cargo test --release
  --test python_host` (python.t assertions + hazard script); `--test ckpt_python` (11 pcaps split in 4 with
  checkpoints, also with spill-force, = unsplit).
- `pythonMode=free-threaded` verified on CPython 3.14.4t built from source (`--disable-gil`, docs/DEPLOY.md §2,
  Docker build arg `PYTHON=ft`: its CPython stage built and checked GIL-off, the full image not built here;
  `target-ft/`): oracle 35/35 files, 4657/4657 values with packetThreads 1, 2, 4;
  5 runs with 4 threads give identical document sets (`scripts/rawcmp.py --sorted`-style, order differs);
  `ARK_TEST_PYOPTS="pythonMode=free-threaded packetThreads=1|2|4" cargo test --test python_host` (python.t,
  pyhazard incl. a cross-thread handle, pyrobust) pass repeatedly. Fixes found by it: handles resolve only on
  their own thread (thread-local context; also closes a guessable-handle race in per-shard), held sessions
  released on the holding thread, memoryviews not `release()`d (CPython race), scripts compiled through the
  C API (builtins `compile()` leaves code constants mortal: 2 threads cost 2x CPU), `python_host` order
  assumptions. Throughput: bench/RESULTS.md §4b. Heap accounting covers only the RAW domain (DEVIATIONS.md).
- Overhead (bench/RESULTS.md §4, mixed): +1.6% wall, +8 MB RSS (upstream +1.8%, +14 MB).

## Phase 5 — Memory budget and spill: done
- `src/mem.rs` (tracking allocator, cgroup-aware `memoryBudget`, pressure levels, admission control),
  `src/spill.rs` (per-shard postcard+zstd spill, LRU), compact sessions (88 B slot), `packetThreads=N`
  shards with broadcast stream clock (`src/engine*`, `src/shard*`), `timeoutMode` exact/arkime/auto/arkime-strict.
- `timeoutMode=arkime-strict` (resolved gap: Arkime's capped per-packet sweeps with N shards): the dispatcher
  owns the global timeout queues (`src/engine/strict.rs`), shards report queue changes and run its decisions.
  Verified by: `OPTS="-o packetThreads=2|4 -o timeoutMode=arkime-strict" scripts/parity.sh` 198/198 files,
  905/905 sessions, 100% (also with spillForce; `arkime` mode with N > 1 gives 197/198); mixed.pcap vs upstream
  (`-o maxPackets=65535 -o maxPacketsInQueue=40000`) identical with 2 and 4 shards (392905/392905 sessions);
  tests/shards.rs (strict N = one packet thread, 9 pcaps + all in one stream, maxStreams binding, spill-force),
  tests/ckpt.rs (strict checkpoints restored into 1, 2, 3 shards). Throughput (mixed, loaded 2-core box):
  maxStreams not binding 16.9 s (2 shards) / 17.0 s (4) vs 19.8 s one shard; maxStreams binding (compare.ini:
  35% of packets need a barrier) 61.8 s / 82.1 s vs 8.7 s one shard. Opt-in parity mode, DEVIATIONS.md.
- Verified by: `--spill-force` corpus byte-identical (unspillable_total = 0); 1/2/4 shards identical sorted
  output (also with spill-force); `scripts/cgroup-run.sh` scan 25%/50%, mixed 50%, scan5 at 2 GB: no OOM,
  identical output (bench/NOTES.md); bench/RESULTS.md §3: scan5 completes at 2 GB / 1 GB / 512 MB
  (upstream killed at every limit), mixed at 512 MB with 120 MB RSS.
- scan.pcap: heap/session 3390 -> 605 B, peak RSS 1.95 GB -> 339 MB.

## Phase 6 — Streams, ledger, checkpoints, coordinator: done
- Coordinator (`crates/coordinator`, Postgres, `migrations/`): file registration (manifest API + path scanner),
  fingerprint dedup, leases with fencing, leader election, max-wait finalize, late files, re-parse, filenum
  allocation, delete and re-enrich jobs, metrics.
- Worker (`src/worker`, `ark-ingest worker`): lease loop, heartbeats (409 stops writes), K-way merge of overlap
  groups, checkpoints on the shared FS (engine state across shard counts), `fileBoundaryPolicy=hold|midsave`,
  drafts, late files, re-parse, SIGTERM checkpoint + release, `budget_exhausted`, Prometheus `/metrics`.
- Verified by: `cargo test --release --test ckpt` (checkpoint after every file, 1<->2<->3 shards: identical);
  `tests/worker/wtest.py` (Postgres + ES): split, chaos (kill -9 at >= 20 points), dups, overlap, finalize,
  multi, late, drafts, sigterm, grouped, budget, wise — all pass (docs/DEPLOY.md §10); coordinator `cargo test`.

## Phase 7 — Kubernetes: done
- Helm chart `deploy/helm/ark-ingest` (coordinator replicas with leader election, worker classes, KEDA ScaledObjects, viewer, re-enrich
  CronJob, ServiceMonitor, CNPG option), images `docker/`, Grafana dashboard `deploy/grafana/`, kind setup
  `deploy/kind/` (`up.sh`, `verify.sh`, `down.sh`).
- Verified by: `tests/worker/scaletest.py data|up|run|check` (docs/DEPLOY.md §6, result
  `bench/scale-kind-result.json`): 200 interfaces, path scanner, 2 KEDA classes, 6 random pod kills, small class
  0 -> 3 -> 0 -> 1 -> 0, stock viewer: ledger 500/500 done, 0 dead letters, 202 694 docs = local reference,
  no duplicate ids, viewer counts + pcap download OK. `tests/worker/kindtest.py` (20x3 workload with a pod kill).
- Viewer with 3000 nodes: `tests/viewer_ux/nodes_ux.py --nodes 3000` (docs/DEPLOY.md §4): stats 245 ms,
  sessions ~50 ms. Stock viewer, no code change: `dstatsNode=fleet` (aggregate dstats by scripted upsert into
  aligned slots) + `scripts/viewer-scale.sh dstats` (`max_result_window`) make Total/Average exact;
  `viewer-scale.sh parliament` (filtered-alias prefix for a Parliament-only viewer) and `noLockPcap=true`
  (retention). Verified by `nodes_ux.py --nodes 3000 --scale` (`bench/viewer-3000-nodes-scale.log`, all PASS:
  Total/Average/fleet = ES sums of 345 k/717 k per-interface points; 12 concurrent ark-ingest writers sum to
  the packets read). All 3000 nodes in stock Parliament and a retention value for every node:
  `viewer-scale.sh groups auto` -> 4 group viewers (`bench/viewer-3000-nodes-groups.log`, all PASS: groups
  partition the 3001 stats docs, every row has retention, Parliament counts 151 current + 2850 outOfDate =
  3001 nodes with the exact deltaBPS sum; group APIs 35-133 ms); cost under Known gaps.

## Phase 8 — WISE, rules, field ops, custom fields: done
- `src/rules.rs` (all `when` types incl. `everyPacket`, BPF via dlopened libpcap + Rust cBPF VM, reload every
  `rulesReloadSeconds`), `src/fieldops.rs` (ops, pseudo-fields, custom fields/remap, override/packet-drop IPs,
  extraTags/extraOps, `filenameOps`), `src/wise.rs` (WISE v2 client, hold/park, `wise-failed`), re-enrich
  backfill (`src/worker/reenrich.rs`, `ark-ingest reenrich`, coordinator `wise_retry` + job API).
- Verified by: rules oracle (`oracle/rules/gen.sh ours` + `oracle/compare.py oracle/rules-goldens out/rules`):
  198/198, 880/880, 58561/58561; `cargo test --release --test rules_oracle` and `--test rules_reload`;
  `oracle/filenameops/run.sh compare`: 6/6 files, 959/959 values; WISE (`oracle/wise/gen.sh`, needs ES + stock
  WISE): feature delta identical for 852/905 sessions, the rest explained upstream artefacts (DEVIATIONS.md);
  `oracle/wise/robustness-test.sh` (WISE down -> all docs saved tagged `wise-failed`; delays/503s -> identical);
  `wtest.py --only wise`: WISE down -> 271/310 tagged, backfill -> 310/310 identical to a WISE-up run.
- Past regression (fieldSet hook skipped on a field's first value after sparse interning, 0ca01fe) fixed and
  guarded by `tests/rules_oracle.rs` and `scripts/all-oracles.sh`.

## Phase 9 — Deletion and index modes: done
- `indexMode=shared|grouped` (`<prefix>g<NNN>_sessions3-*`), `scripts/grouped-indices.py` (template clone,
  `queryExtraIndices`, retention), coordinator delete job (drop dedicated group indices / delete_by_query,
  plus files, stats, dstats, sequence, ledger; optional expunge). node = interface (`if-<id>`).
- Verified by: `e2e/grouped-e2e.sh` (2 interfaces in 2 groups, check.py PASS, delete of one interface ->
  absent from viewer and ES); coordinator `tests/delete_es.rs`, `tests/delete_grouped_es.rs`.
- Benchmark `bench/delete_bench.py` (5 M docs, 50 interfaces): shared delete_by_query 115 s, group-limited 12 s,
  dropping a dedicated group 0.2 s; expunge of the shared index 603 s (docs/DELETION.md).

## Phase 10 — Improvements and inputs: partly done
- Flow sources (`src/flows`, `ark-ingest --flows netflow|ipfix|sflow|nfcapd|auto`): NetFlow v1/v5/v7/v9,
  IPFIX (options, varlen, biflow; UDP, TCP and SCTP transport with per-session templates; NetFlow v9 over
  SCTP and over TCP framed by parsing), sFlow v5 (incl.
  extended user/url/VNI/router/gateway/MPLS/NAT records; unknown enterprise records counted), nfcapd (nfdump
  1.6 layout 1 and 1.7 layout 2, none/LZO/BZ2/LZ4/ZSTD, both byte orders) -> packet-less sessions,
  bidirectional merge, deterministic ids (docs/INPUTS.md); exporter data without an Arkime field (next hops,
  AS, interfaces, masks, ToS, NAT, VLAN in/out, MPLS, sampling, exporter/domain, sFlow router/gateway/MPLS/NAT
  records) as the `flow.*` field group, registered in `<prefix>fields` (`flowExtraFields=true`).
- Spooler `crates/spooler` (`ark-spool`): PCAP-over-IP server/client, TZSP, flow UDP, IPFIX / NetFlow v9 over TCP/SCTP
  (template replay per file) -> rolling atomic pcaps, disk-full back-pressure, kill -9 safe, coordinator
  registration.
- Verified by: `tests/flows/run.sh` (all pass: generated v1/v5/v7/v9-UDP/TCP/SCTP/IPFIX-UDP/TCP/SCTP/sFlow data verify
  exactly; nfcapd files written by real nfdump 1.6.25, 1.7.6 and 1.7.6 on big-endian s390x (qemu) in every
  compression equal nfdump's own record dump incl. the `flow.*` values, 14/14 files x 1668 records; every
  `flow.*` field each format carries verified exactly; stock viewer `flow.* == value` search = ES count for
  all 26 fields, IP fields mapped `ip` (docs/INPUTS.md §3); IPFIX and NetFlow v9 over TCP/SCTP
  through ark-spool), `cargo test --test flows` (fixtures, garbled inputs), `tests/flows/compare_perl.py`
  (vs contrib/netflow2arkime.pl), `tests/spool/spool_test.py`; stock viewer list/detail/spiview/
  connections/unique/tags pass on flow docs.
- Hash-partitioned streams (PLAN §4.4): the coordinator splits a batch into K partition leases (interface policy
  `partitions`, or automatic above `leases.partitionBytesPerHour`); each worker reads every file but keeps the
  sessions with `fp[0] % K == i` (other partitions' packets only drive the stream clock); merged complete
  (packets_read once, sessions/discards summed); one in-place files doc per input (summed session counters),
  per-partition rewritten outputs with keyed numbers. Verified by: `tests/shards.rs` (union of 2/3 partitions,
  1/2 threads == whole stream), coordinator `tests/partitions.rs`, `wtest.py partition` (mixed slice + mash,
  K=2, K=3 and K=3 with kill -9 of partition workers == K=1 by `_id`/`_source`, files docs equal, ledger done).
- Rewrite crash safety: mid-file progress checkpoints with open rewritten outputs (`PcapWriter::snapshot/resume`:
  durable prefix + the open block, byte-identical continuation, aes-ctr re-seeked; gzip continues the stream
  after the block's Z_FULL_FLUSH with a raw deflater and the checkpointed CRC-32), per-shard outputs so
  positions do not depend on thread interleaving, keyed output numbers recorded with the coordinator before use;
  at lease start unfinished files docs of this lease's outputs not continued by the checkpoint are removed with
  their pcap. Verified by: `wtest.py rewritechaos` (pcapWriteMethod=rewrite, 12 kill -9 incl. right after progress
  checkpoints, packetThreads 1 and 2, uncompressed + localPcapIndex, gzip: same docs as a clean run, every
  referenced packet reads back identical bytes, finished files byte-identical; no unfinished files docs);
  `roundtrip.rs resume_byte_identical` (resume before every 4th packet: gzip levels 1-9, zstd, none, encrypted,
  short header == uninterrupted bytes) and resumed gzip/zstd files in `viewer_compat.sh` (stock viewer).
- Spill throughput: pressure from counted allocator bytes (+ non-heap baseline), RSS only beyond
  `memoryRssMargin` (15% of the budget); batched spill writes. mixed.pcap at a 50% cgroup limit (68M):
  134 s -> 27 s (unconstrained 18-22 s on the same loaded box), identical output, maxrss 61 MB; 25% (34M):
  87 s, identical, no OOM (bench/NOTES.md 2026-11-22).

## Outputs: Kafka, ClickHouse, Arkime 7 schema 88 (docs/OUTPUTS.md): done
- `src/sink`: session documents go to ES `_bulk` (default), Kafka (`plugins=kafka.so`, `--features kafka`,
  payloads as capture/plugins/kafka.c `bulk|bulk1|doc`) or the dev7 ClickHouse sessions store
  (`sessionsDbUrl=clickhouse://`, db.ch.c INSERT, Arkime 7 doc layout with `index`/`_id` and `*Tokens`, incl.
  `hostTokens` inside dns objects); files/stats/sequence/fields stay in ES. All outputs are lossless and drive
  the same docs_ok/dup/dead-letter accounting (Kafka: idempotent producer, delivery reports; ClickHouse:
  retry until 200, `insert_deduplication_token`).
- Schema >= 88 (`schemaVersion` caps it): uncompressed single-section pcapng whose IDBs precede the first packet
  stays in place in `auto` mode, with `interfaceOffsets` in its files doc (others are still rewritten).
- Verified against dev7 capture b4ebe088a (30 pcaps incl. 2- and 3-interface pcapng, same config, ES prefix d7a
  vs d7b, `scripts/arkime7-compare.py`): files docs 30/30 identical (both pcapng with dev7's
  `interfaceOffsets`, same packetPos); ClickHouse rows 81 matched, 79 identical after ignoring fields only dev7's
  newer parsers set (ntlm.*, smb host/user/domain, http request/responseBodyLen, socks bound*, ldap op/result,
  email reply/date/header*, mqtt payloadLen, dhcp lease/server, tls.group, cert exponent/keyLength, protocol
  `ntlm`); the other 2 rows plus 8 dev7-only rows are igmp.pcap/pim.pcap, which dev7 splits into one session
  per group (89 vs 81 rows). `email.sha256` (2 rows) is missing on our side because the fields index marks it
  `disabled` (main capture honours that, dev7 does not). Output layer (index, `_id` format, tokens, packetPos,
  fileId): no differences.
- `tests/sinks.rs` (env-gated): ClickHouse exactly once (rows = unique `_id` = docs_built, tokens present, no
  ES sessions index); schema 90 vs 86 `interfaceOffsets`; Kafka 3.9 (KRaft) `bulk`/`bulk1`/`doc`, two runs:
  every `_id` exactly once per run, message key = `_id` of its first doc.

## Arkime 7: Postgres cluster db, dbPrefix, per-section files docs, parser profile (docs/OUTPUTS.md): done
- `dbUrl=postgres://` (dev7 #4430, `src/pgdb.rs`): files, stats, dstats, fields, sequence in Postgres with
  dev7's tables/statements; `dbPrefix`/`sessionsDbPrefix`/`dbUrl`/`sessionsDbUrl` as dev7 config.c.
- Multi-section pcapng in place at schema >= 88: one files doc per section (dev7 reader slots, incl. the
  per-slot close-update accounting); IDBs after packets in place too.
- `arkimeVersion=7`: dev7 capture behaviour (parsers, classifiers, per-mProtocol session tables, igmp/pim/l2
  session ids, TCP without handshake, IPv6 reassembly and fragment overlap rules, field docs).
- Verified against dev7 capture b4ebe088a (built with libpq): `scripts/all-oracles.sh arkime7` 203/203 files,
  1020/1020 sessions, 60720/60720 values (198 corpus pcaps + `oracle/arkime7/pcap` ip6/overlapping fragment
  and raw UTF-8 DNS/mDNS/LLMNR cases; goldens `oracle/arkime7/gen-goldens.sh`) while the Arkime 6 suites stay 100%. Postgres (18) + ClickHouse
  (26.3), both captures on the corpus plus generated 2-interface, 3-section and IDB-after-packet pcapng (201
  inputs, 202 files docs, 880 sessions): `scripts/arkime7-pg-compare.py` table schemas, files docs (per-section,
  `interfaceOffsets`, close updates, row versions), sequence and 863/863 field docs identical;
  `scripts/arkime7-compare.py --pg-a/--pg-b` 880/880 ClickHouse sessions identical with fileId/packetPos
  resolved through the Postgres files docs. dev7 itself drops the droppable file close updates queued behind
  a fresh fields table's ~860 writes (the comparison warms the tables first); ark-ingest never drops them.
- dev7 raw UTF-8 DNS labels under `arkimeVersion=7` (visible labels kept as sent and lowercased, IDNA/nameprep
  validity as glib, `dns:raw-utf8` in plain DNS, no `bad-hostname`/`dns:raw-utf8` in mDNS/LLMNR): glib 2.88
  tables generated by `scripts/gen-glib-unicode.c`; `oracle/arkime7/mkdnsutf8.py` -> `dns-utf8`, `mdns-utf8`,
  `llmnr-utf8` pcaps (93 sessions, 4355 values) identical to dev7 (part of the arkime7 suite).
- Postgres client TLS (rustls): `sslmode` disable/allow/prefer/require/verify-ca/verify-full, `sslrootcert`
  (file or `system`), dev7's remote default verify-full: `tests/pg_tls.rs` against a Postgres 18 cluster with
  `ssl = on` and a `hostssl`-only pg_hba (pg_createcluster on port 5544, self-signed CA): every mode, name and
  CA mismatches refused, the cluster db over verify-full.
- Lease worker with the Postgres cluster db (files/stats/sequence/fields in Postgres, sessions in ES or
  ClickHouse) and multi-section pcapng in place (one files doc per section, keyed `sec<k>` numbers, per-section
  close updates and partition session counters); coordinator `elasticsearch.clusterDbUrl` for delete jobs and
  merged counters; helm `clusterDb.*`. Verified by `tests/worker/wtest.py --only pgsplit,pgpart,pgchaos`
  (Postgres 18 + temporary ES 8.15 container, dev7 db.pl schema 90): split into 3-section pcapng (and classic
  parts) == unsplit (16232 + 488 + 488 sessions); K=2 partitions (kill -9; counters written by the coordinator
  or by the worker) == K=1 (13366 docs by `_id`/`_source`, 11 files docs incl. summed counters); 15 kill -9 runs
  == a clean run (44979 docs, 20 files docs); Postgres files docs/sequence consistent with the ledger, the
  input files (packet blocks inside each doc's section) and every session's fileId; coordinator
  `delete_interface_job_pg_cluster`.
- Coordinator Postgres TLS (`crates/coordinator/src/pgtls.rs`, tokio-rustls): its own `database.url` and
  `elasticsearch.clusterDbUrl` with the worker's libpq `sslmode`/`sslrootcert` semantics (cluster db: remote
  default verify-full); helm `postgres.caSecret` (CNPG CA). Verified by `crates/coordinator/tests/pg_tls.rs`
  against a temporary pg_createcluster (`ssl = on`, `hostssl`-only, self-signed CA): require/prefer/allow/
  verify-ca/verify-full succeed, disable refused, verify-full by IP and a wrong CA refused, migrations, pool
  and the cluster-db counter writes over verify-full.
- Durable merged partition counters: recorded in `files_counters` in the batch-commit transaction, applied
  by the coordinator (ES, or Postgres via `clusterDbUrl`; job runner retries) or, without `clusterDbUrl`, by
  the completing worker and else by any Postgres worker on a later lease answer until acknowledged.
  Verified by `crates/coordinator/tests/counters.rs` and `wtest.py --only pgpart,partition` (K=2 with the
  merging worker SIGKILLed before writing them: files docs == K=1, nothing pending).

## Benchmark (bench/RESULTS.md, bench/NOTES.md)
2-core ARM box, same config for both tools. Parse only (`--dryrun`, 1 thread): scan 4.4 vs 9.1 s, mixed 12.2 vs
16.9 s, bulk 2.4 vs 7.7 s; peak RSS ~10x lower (scan 339 MB vs 3.3 GB). scan5 (2.5M flows): ours 22.4 s at
1.23 GB, upstream killed at 6 GB. ES mode is ES-bound (mixed 39.9 vs 44.7 s) at half the client CPU; all runs
indexed exactly the expected docs. With `compressESLevel=6` mixed sends 51.9 MB vs upstream 53.1 MB.
Hostile ES (bench/ES-STRESS.md, `bench/es-stress.sh`): starved / restarted / toxiproxy / flood-stage / write-block /
mapping-conflict ES: ark-ingest 0 lost and 0 duplicated in every scenario (mapping: exit 4, exactly the rejected docs
dead-lettered); upstream silently lost up to 98% with exit 0 (12 of 14 runs). Fixed: item 403
`cluster_block_exception` (ES 7 / OpenSearch read-only block) is retried, not dead-lettered; an incomplete bulk
reply is resent. CI guard: `tests/es_chaos.rs` (in-process fake ES, ~20 s).

## Known gaps / future work
Inputs
- NetFlow v9 over TCP is framed by parsing (RFC 3954 defines no TCP mapping, the header has a record count,
  no length): a v9 packet whose data FlowSet has no known template yet cannot be framed and is skipped
  (counted, `stream_unframed`), unlike UDP/SCTP where it is buffered (docs/INPUTS.md §1 Transport).
  Encrypted nfcapd files do not exist (no nfdump version implements it).
Viewer at thousands of nodes (stock viewer, no code change; docs/DEPLOY.md §4)
- `/api/parliament` (`size: 1000`) and the Capture Stats retention column (files terms agg `size: 1000`) are
  per-viewer limits in the viewer code; solved config-only by node-group viewers (`viewer-scale.sh groups`:
  filtered aliases per group of <= 1000 nodes, one stock viewer each, one Parliament cluster each; helm
  `viewer.nodeGroups.count`). Cost: one extra viewer process per 1000 nodes, N Parliament clusters, retention
  spread over N Capture Stats pages, and a re-run of `groups` after adding interfaces (new nodes are invisible
  to the group viewers until then). Needs Parliament >= Arkime 6.9.0 (older ones stall on thousands of issues).
- With `dstatsNode` the per-interface Capture Graphs rows are flat (per-interface rates in Grafana).
Project infrastructure
- Code is pushed to the user's Gitea (nobot-gitea.devstack.vip/Public/ark-ingest, branches `main` and `master`).
  That instance has no Actions runner; per the user (2026-11-22) local verification is sufficient: CI
  (`.github/workflows/ci.yml`) passes all six jobs under nektos/act 0.2.97 (docs/CI.md) and every suite passes
  locally. act ran on aarch64 with a cold cache, so x86_64 runner timing and caching are unverified.
