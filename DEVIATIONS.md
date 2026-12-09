# Deviations from Arkime (candidate improvements / intentional differences)

Output parity with Arkime is the default. Items below are places where ark-ingest behaves differently,
or where Arkime behaviour looks like a bug that we currently *match*.

## Intentional differences (no effect on the corpus goldens)
| Area | Arkime | ark-ingest |
|---|---|---|
| `caplen != len` | process exits unless `readTruncatedPackets` | packets are always read (decoded as far as captured bytes allow); counted in reader stats |
| Unknown magic / unsupported DLT | exits | warning, rest of that file skipped (unsupported DLT -> corrupt sessions if `saveUnknownPackets` has `corrupt`) |
| pcapng with several IDBs | error on mixed linktypes, last IDB's tsresol for all EPBs | per-interface linktype and tsresol (identical for single-IDB files) |
| Packet dedup (`enablePacketDedup`) | on by default; window keyed by the monotonic wall clock (an offline pcap read fast drops a flow replayed an hour later in packet time; a slow read misses duplicates) | off by default (all input is offline); same key/window/capacity, keyed by the highest packet time seen so far: identical result when duplicates are within the window in both clocks (`oracle/dedup/run.sh`), a replay 1 h later is kept; counted as discard `duplicate_dropped` |
| Document `_id` / `rootId` | random uuid, bulk `index` | ES mode: `idMode=deterministic` (default) `<suffix>-`+base64url(blake3(node, session key, first packet ts, input-file quick fingerprint + offset, segment))[..24], bulk `create` (409 = duplicate, counted); `idMode=arkime` = random like upstream. `--tests`: stable stand-in (only visible as `rootId`) |
| ES write failures | bulk dropped after `esMaxRetries`, files close update and stats "droppable" | es-sink retries forever (default); per-item 400s dead-lettered; exit code 4 if anything was dead-lettered; files create/update and fields bulk are synchronous and checked |
| Fields registration | `_bulk` of docs of loaded parsers whose db field is missing | same docs, from `src/arkime_fields.tsv` (Arkime's own field docs, so unported parsers' fields exist too) + registry fields not in it; parsers in `disableParsers` skipped by field group |
| `stats` doc in offline mode | plain POST (external version only for live capture) | always external version (bumps past tombstones on 409) |
| `dstats` | intervals 5, 60, 600 | `dstatsIntervals` (default `60;600`) |
| `dstats` with thousands of nodes | one doc per node per slot (the viewer's Total/Average reads at most 100000 of them) | optional `dstatsNode=<name>`: no per-node dstats; every writer adds its deltas into the aligned slots of one pseudo-node (scripted upsert) and into a `<name>` stats doc, deltas flushed at exit (docs/DEPLOY.md §4). Default unset = upstream |
| Viewer / Parliament above 1000 nodes (deployment) | one viewer per cluster: Parliament lists at most 1000 nodes, Capture Stats retention at most 1000 | `scripts/viewer-scale.sh groups`: nodes hashed into groups of <= 1000, per-group filtered aliases `<prefix>vg<i>_*`, one stock viewer per group and one Parliament cluster per viewer (no viewer/Parliament code change; docs/DEPLOY.md §4). Cost: one viewer per 1000 nodes; re-run after adding interfaces |
| Files of a re-ingested pcap | new file number each run | same (file-level dedup is the ledger's job); session docs dedup by id |
| `--dryrun` | no file numbers, positions without markers | builds documents exactly like ES mode (local file numbers 1, 2, ...) and discards them |
| Array order of hash-backed fields | uthash/glib bucket order | insertion order (JSON arrays compare equal after sorting) |
| End-of-input flush order | hash bucket order | session creation order |
| Idle-thread extra timeout sweeps | depend on thread scheduling | exactly one `process_commands` per packet (deterministic) |
| Timeout clock with several packet threads | each thread uses its own last packet time (idle threads never expire sessions) | the dispatcher's stream clock is broadcast to every shard on each change |
| Timeout sweep caps (`timeoutMode=exact`, default when `packetThreads>1`) | per packet at most 10 sessions per idle/closing queue, 50 mid-saves, 10 timers | uncapped: every expired session is handled at the same clock value, so output is identical for any shard count. Differs when many sessions expire in the same second: Arkime first mid-saves a session (cap 50) that is also idle-expired (cap 10), producing an extra segment. mixed.pcap `--tests`: Arkime/`arkime` mode 369,164 docs incl. 178,328 spurious mid-save segments, `exact` 280,000 docs (in ES/dry-run mode both emit 280,000 docs since the empty second segment has no packets, but mid-saved docs carry `rootId`/`segmentCnt`). Corpus: only `arkime_synthetic` differs. `timeoutMode=arkime` (default for one shard) keeps Arkime's behaviour; `timeoutMode=arkime-strict` reproduces it with any shard count (below) |
| `maxStreams` | per packet thread, oldest session saved early | unchanged (per shard); with a memory budget, spilling makes it unnecessary |
| `maxMemPercentage` | process exits when host RAM use exceeds it | `memoryBudget` (default 80% of cgroup limit / RAM): spill idle sessions, then block input; never exits |
| Files doc creation (ES/dry-run) | at the file's first *written* packet | at the file's first dispatched (decoded) packet, so file numbers are assigned in stream order with any shard count (differs only when that packet is not written, e.g. stopped ESP) |
| `--tests` document id stand-in (`rootId`) | random | sha1 over the session id, first packet time and the stream sequence number of its first packet |
| `@timestamp` | wall clock | wall clock (unchanged) |
| PCAP storage default | offline `-r`: in place (`--copy` = writer-simple) | `pcapWriteMethod=auto`: in place for uncompressed classic pcap, writer-simple rewrite for pcapng, `.gz`/`.zst` inputs and (from that record on) inputs with caplen > 65535; `inplace`/`rewrite` force one. Viewer can't read pcapng or compressed originals, so Arkime's in-place output for those is unreadable |
| Records with caplen > 65535 | skipped; `packetLen` clamped at 65535, not wrapped (6.9.3 #4511) | `auto`/`rewrite`: kept, decoded and stored cut to 65535, session tagged `pcap-truncated-for-viewer` (`inplace`/`--tests`: skipped like Arkime) |
| Rewritten record header | writer-simple writes `pktlen` as caplen and orig_len | orig_len from the input record kept (lossless; caplen==len gives identical bytes) |
| Rewrite file layout | one file per packet thread, rotates by `maxFileSizeG` / wall-clock `maxFileTimeM` | one file per (input file, linktype) (pcapng with several linktypes -> several files), rotation by `maxFileSizeG` and *packet-time* `maxFileTimeM`; `<pcapDir>/<node>/` (`rewriteNodeDir=false` = `<pcapDir>/`); `pcapDir` entries chosen per file by `pcapDirAlgorithm` |
| Rewrite durability | close update "droppable", no fsync | per input: finish stream -> fsync file + dir -> files close update (retried) before the input is done; partial files = files doc without `finishTimestamp` |
| `simpleMaxQ` | packets are not saved while more than simpleMaxQ buffers wait for the disk thread | bounded queue of simpleMaxQ `pcapWriteSize` buffers: a full queue blocks the writer (back-pressure, input slows down), nothing is dropped |
| `simpleShortHeader` time overflow | packet before the file's base second stored with only its usec (wrong time); maxFileTimeM by wall clock | a packet that doesn't fit the 12 bit seconds field (earlier than first-60 s, or >= 4096 s later) starts a new file; maxFileTimeM capped at 60 like Arkime but on packet time |
| `localPcapIndex` | any writer-simple file | needs `pcapWriteMethod=rewrite` (sessions of in-place inputs can't have an index); index files in the first pcapDir's output dir (`<pcapDir>/<node>/` with `rewriteNodeDir`); appended (unbuffered) before the document is emitted, fsynced when an input finishes; a checkpoint replay appends the runs again (old bytes stay valid, unreferenced) |
| `pcapDirAlgorithm` free-space modes | a missing pcapDir entry can't be measured and is never chosen | entries are created before measuring |
| `everyPacket` rules | parsed, never run | run for every packet (BPF on the raw packet, ops on its session) |
| WISE failures | request retried once, then results dropped silently | retried with backoff until `wiseMaxHold` (600 s); then the document is saved with tag `wise-failed`, recorded in the coordinator's `wise_retry` table and backfilled later by `ark-ingest reenrich` (document re-indexed with the WISE fields, tag removed; docs/DEPLOY.md §8) |
| Field limit (WISE runtime fields) | `LOGEXIT` "Max Fields is too large" when a definition would exceed ARKIME_FIELDS_MAX (1024) | the definition is ignored with an error line (`field::RUNTIME_FIELDS_MAX`); capture keeps running |
| WISE in `--tests`/`--dryrun` | disabled (dryRun) | enabled (documents identical to ES mode) |
| WISE final-save hold | whole session kept | session detached, document parked; `wiseMaxParked` back-pressure |
| `_dropBy*`, `_dontSaveSPI` packets | dropped silently | counted discard reasons `drop_by_rule`, `dont_save_spi`; `[packet-drop-ips]` counted as `ip_dropped` |
| `_dontCheckYara` | stops yara | accepted, no-op (no yara) |
| Rules field from Arkime's field table not defined here | CONFIGEXIT | created on demand like an ES-known field (`fieldops::define_known`) |
| BPF compile | libpcap linked | libpcap `dlopen`ed when a BPF is configured; Rust cBPF interpreter |
| Rules `log: true` | logs matched field values | logs rule name and endpoints |
| Rules reload on file change | every 10 s, size-stable check, parse error exits | same check every `rulesReloadSeconds` (10, 0 = off); a reload that fails to parse keeps the old rules (error logged); old rule sets stay allocated |
| `filenameOps` regex | glib GRegex (PCRE2, UTF + UCP) | PCRE2 (`pcre2` crate, UTF + UCP); replacement is a port of `g_match_info_expand_references` (`\0`-`\99`, octal, `\x`, `\g<>`, `\l\u\L\U\E`, broken replacement = no op). Parity: oracle/filenameops `pcre-*` |
| Sessions index names | `<prefix>sessions3-<suffix>` | same with `indexMode=shared` (default); `indexMode=grouped` writes `<prefix>g<NNN>_sessions3-<suffix>` (viewer reads them via `queryExtraIndices`; ids become `x@<index>:<id>`; tags/hunts on them become searchable after the index refresh interval because the viewer only refreshes its own `sessions3*` pattern; `db.pl expire` ignores them -> `scripts/grouped-indices.py retention`) |
| Per-node cleanup (`db.pl rm-node`) | manual | coordinator delete job: sessions (delete_by_query or dropping dedicated group indices), files, `sequence fn-<node>`, `stats`, `dstats`, ledger, optional pcaps |

| Postgres cluster db (`dbUrl=postgres://`, Arkime 7) | libpq: any conninfo, TLS (remote defaults to `verify-full`), writes queued on a thread; droppable writes (file close updates, stats) dropped beyond 500 queued, a write lost after 30 tries | own client: URI form; TLS with rustls per libpq `sslmode` (disable/allow/prefer/require/verify-ca/verify-full) and `sslrootcert` (PEM file or `system` = the OS bundle file), remote default `verify-full` + system store like dev7; no client certificates, `sslnegotiation=direct` or channel binding (the coordinator's tokio-postgres connections, its own database and `elasticsearch.clusterDbUrl`, use the same `sslmode`/`sslrootcert` rules, URI or key=value form; `PGSSLMODE`/`PGSSLROOTCERT` as fallback); synchronous writes, nothing dropped (same 30 reconnecting tries, then an error); stats unversioned like an offline capture |
| Multi-section pcapng files docs (Arkime 7) | per-section `filesize`/`packetsSize` = bytes of the 1 MiB read chunks started in that section, create-time `filesize` 0 | same close update; create-time `filesize` = file size (overwritten by the close update) |
| `arkimeVersion=7` | dev7 capture | the profile matches dev7 b4ebe088a's documents, incl. the raw UTF-8 DNS labels |
| dev7 raw UTF-8 DNS labels (glib) | `g_unichar_type`, `g_utf8_strdown`, `g_hostname_to_unicode` (nameprep: NFKC + prohibited characters) of the linked glib | tables generated from glib 2.88 (`scripts/gen-glib-unicode.c`): identical for that glib's Unicode version; a capture linked against another glib may classify newly assigned characters differently. The nameprep check is per character (a character is rejected when its NFKC form has a prohibited one), which is what glib's whole-label NFKC amounts to since composition never creates prohibited characters |

## Parser buffer (Arkime 6.9.3 #4547)

`ParserBuf` mirrors the post-#4547 `ArkimeParserBuf_t`: an allocation (`mem`) plus a parse cursor
(`head`) into it, with `memSize` (was `bufSize`) as the logical size. `del`/`skip` advance the cursor
in O(1); `compact` slides the window back to the start and `add` calls it. Output is unchanged (corpus,
rules, python and arkime7 goldens stay byte-identical) — only the defence against crafted,
repeatedly-drained, buffer-filling traffic changed (upstream: "Fix crafted traffic being able to use
excessive CPU"). Python parsers reach the window through `buf`/`parser_buf_*`; the callback memoryview
is still a private copy (see below).

## Arkime behaviours matched for parity that look like bugs
* IPv4 session-id address ordering compares addresses as little-endian u32 (affects nothing visible except tie cases).
* `session->consumed[]` is a uint8 that wraps; classification re-runs only when `totalDatabytes == consumed`.
* TCP flag counters are uint16 and wrap; `packetLen` is `16 + pktlen` clamped at 65535 (6.9.3 #4511; older Arkime wrapped as uint16).
* MAC/OUI fields use the innermost ethernet header, but VLAN/ethertype are read from the outermost frame start.
* Re-decoded reassembled fragments keep tunnel/offset state from the first decode pass (we replicate by reusing `Meta`).
* `firstPacket` < 10 s is shifted by +10 s at save time (and permanently for later segments).
* Unregistered parsers still count towards the 31-parser limit.
* viewer/pcap.js caches decompressed blocks by the cipher-aligned read start (256 bytes for xor-2048, 16 for
  aes-256-ctr): two compressed blocks starting within the same window (blocks that compress below 256 bytes)
  collide and the second is read from the first one's data. Files are byte-identical to writer-simple, so
  Arkime's own xor-2048 + compression files have the same problem.
* ESP sessions save only the first packet's position (`stopSaving=1`) and are tagged `truncated-pcap`.
* `arp.so` is disabled by default, so ARP becomes `unknown-ether` sessions.
* smb.c: SMB1 TREE_CONNECT_ANDX reads PasswordLength big-endian (`BSB_IMPORT_u16`); the field is little-endian.
* smb.c: a full 8 KiB reassembly buffer that makes no progress would loop forever in C; ark-ingest unregisters instead (unreachable in practice).
* krb5.c: the TCP parser handles one length-prefixed record per call, so a segment carrying two records loses the second;
  the UDP/TCP classifiers register a parser without checking `has_parser` (duplicate parsers, harmless because fields are GHASH).
* ldap.c: after an ExtendedResponse (op 24) the remaining buffer is handed to the other parsers *and* still parsed as LDAP.
* `arkime_field_define` extras (`category`, `aliases`) are viewer-only and not stored by the Rust registry.
* pana.c: the AVP padded length is a uint16 (`(avpLen + 3) & ~3`), so AVP lengths 65533..65535 skip 0 bytes and the
  AVP body is re-read as headers (matched).
* radius.c: the classifier registers the parser on every classify call (deduped in C by func/uw); ark-ingest checks `has_parser`.
* isakmp.c: CERT payloads go to the named function `tls_process_single_certificate` (registered by the tls group via
  `ParserInit::add_named_func`); without it IKE certificates produce no cert fields.
* camel.c: the TBCD digit buffer is 32 bytes incl. NUL; 32+ digit numbers overflow and are dropped (matched).
* tls.c: a ClientHello whose cipher list is cut short records cipher `0` (the failed `BSB_IMPORT_u16` leaves `c = 0`) in JA3/JA4.
* tls.c/dtls.c: an SNI extension shorter than its headers passes the length checks with `sni == 0 == remaining`, so an empty
  `http.host` value is added and JA4 gets `d`; QUIC/OpenVPN SNI also lands in `http.host` (the TLS host field), not `quic.host`.
* tls.c: JA3S/JA3 are only emitted when no export buffer overflowed (13000 bytes); JA4_r is dropped when longer than 4095 bytes.
* certs.c: `remainingDays` mixes int64/uint64 (unsigned division); certs are deduped on serial + issuer/subject only (alt names
  are ignored), and emitted in Arkime's 13-bucket object-hash order (`FieldObject::hash32`).
* certs.c `publicAlgorithm`/`curve` use OpenSSL `OBJ_txt2nid`+`OBJ_nid2sn`; ark-ingest has a table generated from OpenSSL 3.5
  `obj_mac.h` (SN, else LN) — an OID unknown to that table is `unknown` exactly like an OID unknown to OpenSSL.
* quic.c: `quic_2445_udp_parser` loops over frames but returns on the first one (ported as a single check).

## Not ported (no open-source provider)
* The internal `cert.alt` rules field (`arkime_field_by_exp_add_internal`, needs the rules engine).
* adb.c: on port 5037, a client-server frame whose 4-byte length is not hex clears `isClientServer` but keeps the
  buffered bytes, which are then parsed as transport messages (usually dropped by the magic check).
* bacnet.c: object-name extraction scans byte-by-byte for anything that looks like a CharacterString tag, so a
  property value byte 0x38-0x3f/0x70-0x77 can produce a bogus `bacnet.objectName`.
* synchrophasor.c: the UDP parser unregisters on the first datagram that is shorter than 16 bytes or lacks the 0xAA sync.
* opcua.c: SenderCertificate parsing needs the certs parser to register "tls_process_single_certificate" via
  `add_named_func` (until then `cert` fields from OPN messages are missing).
* http.c / smtp.c / http2.c `magicMode`: libmagic is `dlopen`ed (`libmagic.so.1`, upstream flags and default database, one cookie per thread); without it `both`/`libmagic`/`libmagicnotext` fall back to the built-in table with a warning. Parity: `oracle/magic/run.sh` (73 pcaps x 3 modes).
* http.c: header names are truncated to 39 bytes (`char header[40]`) before lookup/tagging; a header line without a colon is
  appended to the next header's name (http_parser only calls on_header_field again).
* http.c: `g_base64_decode_inplace` does not NUL terminate, so a Basic credential without ':' keeps trailing base64 text.
* http.c: Digest auth skips only 5 bytes of "digest" (`str += 5`); harmless because it then searches for "username".
* http.c: the final-save EOF flush runs both http_parsers with `http->which` left at the last direction parsed, so an
  EOF-terminated body's md5 may be attributed to the wrong side.
* http.c: X-Forwarded-For parts are passed to `inet_aton` unstripped, so "a, b" drops `b` (leading space).
* http2.c: HPACK is a Rust reimplementation of nghttp2's inflater (same error/stickiness semantics, header-by-header processing).

## Timeout sweep caps with several shards (`timeoutMode=arkime-strict`)
Arkime's single packet thread runs `arkime_session_process_commands` before every packet with
`lps` = the previous packet's second (it can go backwards) and, per call, saves at most 10 heads of the
closing queue, 10 heads of each mprotocol LRU queue (`last_sec + timeout < lps` or queue longer than
`maxStreams`) and mid-saves at most 50 heads of the TCP write queue (`save_time < lps`), then `arkime_pq_run`
(10 timers per queue, this packet's second). The result depends on the global order of those queues and on
the packet index at which each capped batch runs, so per-shard queues (`timeoutMode=arkime` with N > 1) differ
from upstream when the caps bind (corpus: `arkime_synthetic`; mixed.pcap).

`timeoutMode=arkime-strict` (opt-in) reproduces the single thread with N shards (`src/engine/strict.rs`,
ARCHITECTURE.md "Threading"): shards log every queue change of a packet (creation/save, list push/remove,
deadlines, timer set/delete, incl. FIN/RST closing, `_closeNow`/parser `mark_for_close`, maxPackets and
JSON-size mid-saves made inside the shard) and send them back per batch; the dispatcher replays them in
packet order on one global copy of the queues, runs the capped sweep "before packet t" once packets < t are
replayed (`maxStreams` not divided by `packetThreads`), and sends save / mid-save / timer-fire commands to the
owning shards. Replay lags dispatch; a packet of session X is held back (barrier: all shards drained) only
when a not-yet-run sweep could act on X: an idle, closing, mid-save or timer deadline of X (or of its
in-flight packets) below the largest pending clock, or X's queue possibly over `maxStreams` with X possibly
within reach of the heads (bounded by X's queue rank). Verified: corpus 198/198 with 2 and 4 shards (also
spill-force), mixed.pcap identical to upstream with 2 and 4 shards, checkpoints restore across 1/2/3 shards.

Cost (mixed.pcap, 1.16M packets, `--dryrun`, `maxPackets=65535`, 2-core box shared with other jobs, load 4-7,
so +-20%):
* `maxStreams` not binding (production default 1.5M): 41 / 108 barriers (0.01% of packets), 2 shards 16.9 s,
  4 shards 17.0 s vs one shard 19.8 s and `exact` 2 shards 15.0 s: about the cost of `exact`.
* `maxStreams` binding (`oracle/compare.ini` maxStreams=1000 = 64 UDP sessions): every UDP queue head is
  evicted by count, so 35% of the packets wait for the shards (405,614 barriers): 2 shards 61.8 s, 4 shards
  82.1 s vs one shard 8.7 s (7-9x slower than one shard; each barrier is a thread round trip).
Python: `pythonMode=single` forces one shard (strict mode then is plain `arkime`); with `per-shard` (and
`free-threaded`) Python callbacks run on the shard threads and act on sessions only through the same logged
paths (`mark_for_close`, mid-save flags, `incref` holds after the session left the queues), so strict holds:
python oracle 35/35 files, 4657/4657 values with `-o pythonMode=per-shard|free-threaded -o packetThreads=2|4
-o timeoutMode=arkime-strict` (free-threaded: `target-ft` build on CPython 3.14.4t).
When to use: parity checks and replays that must equal an upstream `packetThreads=1` capture byte for byte
with more than one shard. Otherwise `exact` (shard-count independent, uncapped) is the cheaper choice. With
WISE, Python holds or `_dropBy*` rules, which act asynchronously or across sessions, strict mode is only as
deterministic as one shard is.

## Python host (`src/python`, API 609; dev7 API 703)
Parity: `oracle/python/run.sh compare` (upstream capture with `disablePython=false` on Arkime's own
`tests/plugins/python*.py` + our parsers in `oracle/python/plugins`) — 35/35 files identical in every mode (`single`; `per-shard` and `free-threaded` with packetThreads 1, 2, 4).

| Area | Arkime | ark-ingest |
|---|---|---|
| Interpreters | one sub-interpreter per packet thread and per reader thread, every script run in each | `pythonMode=single` (default): one interpreter, scripts run once (module globals shared by packet and session callbacks), forces one shard. `pythonMode=per-shard` (Python >= 3.12): the thread that started Python (decoder: packet callbacks, single inline shard) uses the main interpreter; every other callback thread (shard threads) gets an isolated sub-interpreter with its own GIL (`_PyInterpreterConfig_INIT`) running every script, pooled and reused by later threads; scripts' module globals are per interpreter like Arkime. Python objects are released on their own thread (sub-interpreter modules are built with plain `setattr`, never through pyo3's cross-thread deferred-decref pool or its interned `__all__`). `pythonMode=free-threaded`: one interpreter without GIL, scripts run once, callbacks of every shard thread run concurrently (module globals shared: scripts that mutate them need their own locks), only on a `Py_GIL_DISABLED` build (refused otherwise; tested with CPython 3.14.4t, docs/DEPLOY.md §2) |
| Callback registry key | `"<name>:<__name__>"`: a second registration with the same key (e.g. a loop registering one function on several patterns, or two scripts both naming their hook `pre_save`) is silently dropped and the first registration calls the newest function | keyed by registration (every call registers); `pythonCallbackNameKeys=true` restores Arkime's behaviour (covered by the `*-namekeys` parity cases) |
| Handles | raw pointers as ints; any int is dereferenced | opaque ids validated on every call: sessions while one of their callbacks runs or while held by `incref`, parser-buf/packet/batch handles during their callback, and only on the thread running that callback (a handle another shard is using right now is invalid here); anything else raises `ValueError("Invalid Arkime handle")` |
| memoryviews | point into packet memory; a kept view reads freed memory later | view of a private copy, `release()`d after the callback (a kept view raises `ValueError`); `free-threaded`: not released (CPython's `release()` is not safe against a read of the same view on another thread), a kept view reads its own old copy |
| Python heap accounting (`heap_bytes`, memory budget) | none | RAW domain + pymalloc arenas (all of it); `free-threaded`: RAW domain only — the MEM/OBJ domains are CPython's private mimalloc heaps, which expose no size hooks, so object memory reaches the budget only through its RSS term (`memoryRssMargin`) |
| `run_ethernet_cb`/`run_ip_cb` data | any buffer | must be (a slice of) the memoryview of the running packet callback, else `ValueError` |
| Unknown field expression (`field_get`, `add_*`, `get`) | process exits (`expr ... wasn't defined`) | -1 / False / None with a one-time warning |
| `arkime_session.get(s, int)` | TypeError (field must be str) | accepted (stub documents `int | str`) |
| Callback exceptions | `PyErr_Print` to stderr (corrupts `--tests` output) | logged to stdout with script name and traceback, rate limited (first 10 per script+callback kind, then powers of 2), counted in the final `python:` stats line |
| Registration after start up (classifiers, save hooks, packet callbacks) | allowed from packet threads (racy) | ignored with a warning |
| `incref` without `decref` (e.g. hook raised in between) | session never saved, capture never exits | held sessions are saved at end of input with a warning |
| `decref` without `incref` | uint16 wraps, session never saved | ignored with a warning |
| Parser return < -1 | added to the uint8 `consumed` counter | treated as 0 |
| Packet callback returning an out-of-range PacketRC | out-of-bounds stats write | treated as CORRUPT with a warning; `DONT_PROCESS_OR_FREE` == `DONT_PROCESS` |
| Internal field positions (`field_get("dns.host")`, `field_get("x.cnt")`) | counted down from 1024 in registration order | same numbers: `.cnt` of every non-fake CNT define call and parser getters are allocated in Arkime's order (`protocols.cnt` last, nothing for a disabled `arp.so`); `get()` of a `.cnt` position is None like Arkime |
| `arkime_packet.get` `writerFileNum`, `writerFilePos`, `copied` | writer state (0 when packet callbacks run: before the writer) | 0; `readerPos` = reader slot of the input file (1 for the first) |
| `.py` in `parsersDir` | loaded interleaved with `.so` files | loaded after the Rust parsers (sorted), plugins after `[custom-fields]` like Arkime |
* dns.c: puny names are looked up by the raw name but stored lower-cased, so an upper-case `XN--` name repeats in `dns.puny`;
  CAA `valueLen` is `rdlength - tagLen - 2` as uint16 (wraps); svcb (HTTPS) compression pointers are relative to the rdata;
  parameters with unknown keys are counted in the JSON estimate but never printed; `dns_name` consumes a truncated label's
  length byte and keeps parsing from the next byte.
* smtp.c: a header line without ':' drops the first byte of the next line; the DATA terminator "." and a STARTTLS command
  are left in the line buffer (the next command is appended to them); `needStatus` leaves the state in CMD_RETURN for one byte.
* smtp.c `firstInContent` is only cleared by a base64 line, so magic is taken from the first base64 line of a later part.
* g_hostname_to_unicode does not validate punycode output: invalid code points produce glib's loose UTF-8 (5/6-byte forms).

## Approximations (no effect on the corpus goldens)
* smtp RFC 2047 charsets: utf-8, iso-8859-1, us-ascii and CP1252 are exact ports of glibc iconv; any other charset is decoded
  with encoding_rs (WHATWG tables, e.g. gb2312 as GBK); charsets unknown to encoding_rs fall back to the raw value like an
  iconv error.
* smtp float header values (`headers-email` with `type:float`) use a Rust float prefix parse instead of glibc `atof`.

## Flow sources (`src/flows`, vs contrib/netflow2arkime.pl)
See docs/INPUTS.md §2 for the field-by-field comparison. Intentional differences: ECS/sessions3 field names
(`source.packets`, `network.community_id`, ...) instead of the script's legacy `srcPackets`/`communityId`;
deterministic `<suffix>-` ids (re-ingest = duplicates, viewer can tag); merge clock = datagram receive time
(not wall clock) and key includes the exporter; ICMP type/code in `icmp.*` with ports 0 (echo request and
reply merge); exact times (no forced end = start + 1 s); biflow/initiator-responder counters, IPFIX 2-byte
tcpControlBits, systemInitTime-relative times and v5 First/Last decoded; NetFlow/IPFIX counters scaled by
the sampling interval (`flowScaleSampling`); dedup (`flowDedup`, off) uses an exact key instead of the
start minute; tags add `ipfix`/`nfcapd`/`sflow`/`sampled`; index suffix from `lastPacket` with `rotateIndex`
(script: daily from `firstPacket`).
Transport: IPFIX and NetFlow v9 also over TCP and SCTP (the script reads UDP only); NetFlow v9 over TCP
has no length field and is framed by parsing, so a v9 packet whose template is not yet known on that
connection is skipped and counted (`stream_unframed`) instead of buffered as over UDP/SCTP.
`flow.*` fields (`flowExtraFields=true`, default; no Arkime equivalent, the script drops these values): next hop,
BGP next hop, src/dst/prev/next AS, in/out ifIndex, masks, ToS, end reason, NAT addresses/ports/event, in/out
VLAN, MPLS labels, sampling rate, exporter, domain id, sFlow AS path/communities/local pref (docs/INPUTS.md);
zero values are treated as "not reported" (ToS 0 is not stored); a merged reverse record's src/dst and in/out
values are swapped; `flowExtraFields=false` writes no `flow` object and no field docs (all other output unchanged).

## Lease worker (`src/worker`, PLAN §4.3, §4.6.4, §4.8)
| Area | Arkime / PLAN | ark-ingest worker |
|---|---|---|
| Sessions across input files | a capture process flushes at exit; separate runs split sessions | held open across files and leases in checkpoints (`fileBoundaryPolicy=hold`): split delivery gives the same sessions as one file (tested 2–10 splits) |
| `fileBoundaryPolicy=midsave` | — | real Arkime mid-save segments at the end of each batch; output then depends on batch boundaries (delivery timing) |
| Drafts (`drafts=true`) | PLAN: after `draftAfter` wall clock | `draftAfter` is packet time (stream clock − first packet), evaluated at the end of each batch: deterministic. Draft = what a save now would write, `index` op, same `_id` as the next save |
| Document `_id` in the worker | — | always `idMode=deterministic`, `autoGenerateId=false` forced |
| Arkime file numbers | allocated at a file's first written packet | in place: the ledger's number (allocated before reading, recorded with the coordinator at once), files doc created up front with `first` = the ledger's first packet time (Arkime 7 multi-section pcapng: one files doc per section, sections > 0 numbered under key `sec<k>`, `first` = the section's first packet); rewrite: every output gets a number recorded under its key (linktype, shard, rotation; partition) with the coordinator before the file is created: stable across replays |
| Rewritten files with several packet threads | one writer thread, outputs shared by all packet threads | one output per (input, linktype, **shard**): positions are reproducible for any thread interleaving (with `packetThreads=1` the layout is writer-simple's) |
| Progress checkpoints with rewrite storage | — | taken mid-file: open outputs are fsynced and their durable prefix + open block recorded; a resume truncates and continues byte-identically (zstd, gzip or none, any encryption; needs the same `packetThreads`) |
| Crash leftovers of rewritten files | a files doc without `finishTimestamp` stays | removed (pcap + files doc) at the next lease start unless the checkpoint continues the file |
| Hash-partitioned streams | — | K workers each keep the sessions of one hash partition; output identical to one worker with `timeoutMode=exact` (forced for partitioned leases) as long as `maxStreams` (a per-shard/partition cap) does not bind and the stream clock does not jump back across open sessions (as for the shard count: Arkime's FIFO idle queues let a session with a far-future last packet hold back the sweep of the sessions queued behind it in the same shard or partition); `stats`/`dstats` of the node are written by partition 0 only (its packet counters cover the whole input, session counters only its partition); in-place files docs get the summed session counters, recorded in the coordinator's database with the batch commit and applied afterwards (idempotent absolute values): by the coordinator (Elasticsearch, or a Postgres cluster db through its `elasticsearch.clusterDbUrl`; retried by the job runner), else by the worker completing the last partition and, if it dies before acknowledging, by any Postgres worker on a later lease request; until then the files doc shows the counters of the partition that closed it |
| WISE at a checkpoint | — | outstanding WISE answers are waited for before a checkpoint is written (pending documents are not stored in it) |
| Python per-session state at a checkpoint | — | `set_attr` values and parser callables pickled into the record (functions by reference to `__main__`: the restoring process must load the same scripts); sessions with unpicklable state or an outstanding `incref` are saved (closed) at the checkpoint and counted |
| `maxStreams` and the shard count | per packet thread | per shard; a stream restored with another `packetThreads` produces different output only if `maxStreams` binds |
| Late files | — | `separate`: mini-stream closed at the end of the group, tag `late-data`. `reparse-window`: files handed back as `queued`, a re-parse job for the window in whole seconds (±1 s); a file that comes back again is processed separately. Re-parse also deletes docs overlapping the window (`firstPacket <= to && lastPacket >= from`, by `node`) and rewrites with `index`; sessions of re-parsed files entirely outside the window may be duplicated if their boundaries change (tag `reparse`) |
| Late detection | — | watermark sent to the coordinator = newest packet − `lateSlackSeconds` (60) |
| Overlap accounting | per file | for overlap groups the balanced record is per group (`accounting.group`), each file reports its own packets/bytes/duplicates |
| `budget_exhausted` | — | released once per stream and process when the engine admitted input over budget (nothing spillable); `wtest.py budget` |

## JA4+ (`ja4plus=true`, off by default)
Arkime gets JA4S, JA4X and JA4SSH from its closed `ja4plus` plugin through the named functions
`tls_process_server_hello`/`dtls_process_server_hello`, `tls_process_certificate_wInfo` and `ssh_counting200`.
ark-ingest implements them (`src/parsers/ja4plus.rs`) from FoxIO's public description (github.com/FoxIO-LLC/ja4:
README examples and the technical_details diagrams), not from the plugin, so values are not oracle-checked.

Licence: JA4 (`tls.ja4`, always on) is BSD-3-Clause. JA4S/JA4X/JA4SSH are JA4+, patent-pending and licensed under the
FoxIO License 1.1 (https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE): use, modify and distribute for non-commercial
purposes only — personal use, academic research, testing/evaluation, and internal business use that does not monetize
it; offering it as a hosted/managed service, or using it to give value to paying customers, needs an OEM licence from
FoxIO; recipients must get the licence terms or its URL; JA4+ is a FoxIO trademark. Hence opt-in: with `ja4plus` unset
no field is defined, nothing is computed and output is byte-identical to before.

Fields (Arkime db.pl mappings): `tls.ja4s`, `tls.ja4s_r` (with `ja4Raw=true`), `cert.ja4x`/`cert.ja4x_r` (`ja4x_r` with
`ja4Raw=true`; keys appended to each cert object like `arkime_field_certsinfo_update_extra`), `ssh.ja4ssh`.
Friendly names/help text are ours (the plugin's field docs are not public).

| Fingerprint | ark-ingest | Notes |
|---|---|---|
| JA4S | `{t\|q\|d}{ver}{#ext:02}{alpn}_{cipher:04x}_{sha256_12(ext types in wire order)}`; ver from supported_versions else legacy (DTLS `d1/d2/d3`); raw keeps the comma list | matches FoxIO's Sliver/SoftEther/IcedID examples; GREASE extension types are skipped (servers do not send them); `q` for TLS over other UDP (OpenVPN) like JA4 |
| JA4X | sha256_12 of the comma-joined hex OID bytes of issuer RDN types, subject RDN types, extension ids, in order; raw keeps the lists | matches FoxIO's Cobalt Strike/SoftEther/Sliver/Qakbot examples. An empty list is `000000000000` (current README); FoxIO's older diagram shows `e3b0c44298fc` (sha256 of "") for Qakbot. Certs that fail strict DER parsing get no JA4X |
| JA4SSH | `c{mode}s{mode}_c{pkts}s{pkts}_c{acks}s{acks}` over a window | the window is Arkime's ssh.c hook: 200 *payload* packets (FoxIO: 200 packets incl. ACKs), emitted every window and on each save (partial window, not reset, like ssh.c); the parser only sees payload, so bare ACKs are the session's other packets per direction from the window's first payload packet on (a FIN/RST counts too); mode ties go to the smaller length (FoxIO does not define ties); ssh2.pcap = `c16s23_c7s6_c2s4` |
