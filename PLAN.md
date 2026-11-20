# Ark-Ingest: Arkime-compatible, lossless PCAP ingestion — design & build plan

Status: v1, 2026-11-20. Based on upstream Arkime `origin/main` @ `da152a668` (6.9.3-dev, db schema version 86).
Audience: an autonomous coding agent working in a loop, plus the humans reviewing its PRs.
All `path:line` references point into the upstream Arkime repo at that commit.

---

## 0. How to use this document (instructions for the agent)

1. This plan is the source of truth. Read §1–§4 completely before writing code. §5 is the work plan; §6 is
   the test strategy; §7–§11 are the reference specification you must conform to.
2. Work phase by phase (§5). Each phase has a **Definition of Done (DoD)** with commands that must pass.
   Do not start a phase until the previous phase's DoD passes in CI.
3. Keep three living files in the new repo, updated in every PR:
   - `PROGRESS.md` – phase/task checklist, what is done, what is next, known failures.
   - `DECISIONS.md` – every design decision not fixed by this plan (date, options, choice, why).
   - `DEVIATIONS.md` – every place where output intentionally differs from Arkime, with the config flag
     that restores Arkime behaviour ("parity mode") and the test that covers it.
4. Never weaken, skip or delete a parity/golden test to get green. If Arkime's behaviour is a bug, keep the
   parity test under `--parity`, add an "improved mode" test, and record it in `DEVIATIONS.md`.
5. Open questions in §12 have a **default assumption**. Build with the default; do not block. If a default
   turns out to be costly to reverse, stop and ask the humans before going past the phase where it hardens.
6. Small PRs (≲600 lines diff excluding generated/test data), each green on CI. Commit messages: short
   single line, or title + blank line + bullet list.
7. Arkime upstream is the oracle, not this document: when this document and Arkime's code disagree about
   *output format*, Arkime's code wins — fix the document in the same PR.

---

## 1. Goals, non-goals, and the user's requirements

### 1.1 Requirements (from the user, numbered as given)

| # | Requirement | Where addressed |
|---|---|---|
| R1 | Accuracy over speed: never drop sessions, packets or ES documents | §3.1, §4.7, §4.9, §8 |
| R2 | Mostly separate PCAP/PCAPNG files (KB – 100 GB); streaming also supported | §4.2, §4.3 |
| R3 | Predictable RAM; offload to disk / S3 / elsewhere | §4.6 |
| R4 | Parse multiple PCAPs as one (possibly delivered by different producers, at different times) | §4.3, §4.4 |
| R5 | Scale on k8s; thousands of interfaces; hourly / near-realtime / weekly delivery; data- and session-heavy (scans) | §4.1, §4.10 |
| R6 | Language that fits (not C) | §3.2: **Rust** (user confirmed) |
| R7 | Real support for truncated pcaps; NetFlow later/bonus | §4.5, Phase 10 |
| R8 | (ours) **Provable completeness and reproducibility**: every input packet is accounted for, output is deterministic, any time window of any interface can be re-parsed idempotently | §3.1, §4.8, §6 |
| R9 | Per-interface data deletion while keeping balanced shards | §4.11 |
| R10 | Parsing the same pcap twice must not create duplicate records | §4.8 |
| R11 | Existing custom Python parsers (written against Arkime's `python.c` API) keep working with low memory | §4.12, §10 |
| R12 | Compatible with the unmodified Arkime viewer, WISE, db.pl. Viewer **config**, ES templates/aliases/ILM may change; viewer **code** may not | §2, §7 |

### 1.2 Confirmed context from the user

- Search backend: **Elasticsearch** (8.x/9.x). Language: **Rust**.
- Volume: < 10 TB pcap/day, but today needs hundreds of parallel pods (one temporary pod per pcap). A
  PCAP-over-IP attempt kept OOM-ing — memory could not be budgeted. ⇒ The design must make the RAM of
  a worker a *configured constant*, independent of file size and traffic shape.
- All interfaces are indexed into the same sessions index today (to keep shards balanced).
- PCAP bytes must stay retrievable by the viewer; storage is a **shared filesystem** (RWX volume).
- Interface identity and ordering come from **path/filename conventions and/or manifest messages**.
- Files of one interface: **hold open sessions across files with a configurable wait**; optionally write
  **draft** session documents to ES while a session is held.
- Python parsers use **Arkime's built-in `python.c` API** (modules `arkime`, `arkime_session`, `arkime_packet`).

### 1.3 Non-goals (v1)

- Live packet capture from NICs (AF_PACKET etc.). Live streams are supported only as "spooled to files" (§4.2).
- Replacing the viewer, WISE service, cont3xt or parliament.
- ClickHouse / Postgres sessions backends of Arkime 7 (`origin/dev7`). Keep the sink pluggable (§4.9) so
  this can be added; v1 targets ES + schema version 86.
- Lua plugin compatibility (experimental upstream). Rules YAML is in scope (Phase 8).

---

## 2. What we learned from Arkime (research summary)

This section is the condensed result of a full read of `capture/`, `viewer/`, `db/db.pl`, `wiseService/`,
the CHANGELOG back to Moloch 0.x, ~1,800 capture commits and the GitHub issue tracker. It explains *why*
the design in §4 looks the way it does. Items marked [verified] were reproduced with the built capture binary.

### 2.1 Architecture of Arkime capture (keep the good parts)

- One process: a reader thread decodes L2–L4, does dedup and IPv4 defrag, hashes the symmetric session key
  and hands packets in batches to `packetThreads` (≤24) packet threads; each thread owns its sessions
  lock-free; cross-thread work goes through a per-thread command queue (`capture/DESIGN.md`, `packet.c:1675-1793`).
- Session key: sorted endpoints (+ optional VLAN/VNI), one table per L4 type (`session.c:107-247`).
  **Interface/file is not in the key.**
- Timeouts are driven by *packet time* per packet thread (`packet.c:239`), with per-protocol timeouts
  (tcp 480 s, udp 60 s, icmp 10 s, …) and mid-saves at `maxPackets` (10 000) or `tcpSaveTimeout` (480 s)
  producing multiple documents linked by `rootId`.
- Offline: reader throttles itself on writer queue >10, ES queue >30, packet queue (`reader-scheme.c:504-548`).
- PCAP is either referenced in place (`writer-inplace`, `locked=1`) or rewritten (`writer-simple`,
  zstd-blocked by default). Sessions point to packets via `fileId[]` + gap-encoded `packetPos[]` with
  negative file-number markers.
- Field system: ~432 fields self-described in the ES `fields` index; one "field ops" mechanism powers WISE,
  rules, tagger, override-ips and the control pseudo-fields (`field.c:1639-1966`).

Keep: symmetric key, shard-per-thread ownership, packet-time timeouts, reader back-pressure, in-place
file references, classifier tables, rootId segments, data-quality tags, self-describing fields, field ops.

### 2.2 Where Arkime loses or corrupts data (why R1 needs a new design)

| Area | Behaviour upstream | Evidence |
|---|---|---|
| ES bulk | Non-200 bulk reply only logged; per-item `errors:true` never inspected; retries only on transport failure (`esMaxRetries`=2); bulks dropped when outstanding > 2×`maxESRequests` | `db.c:408-426`, `http.c:433`, `http.c:835-851` |
| Exit status | Exit code 0 after losses; no checkpoint | — |
| Session without written packets | Whole SPI doc silently not saved | `db.c:654-670` |
| Truncated (snaplen) packets | Default: `caplen != len` **kills the process**; with `readTruncatedPackets` the IP layer rejects them as corrupt and they fall out of the flow [verified] | `reader-scheme.c:1027`, `packet.c:937,1118` |
| Truncated file | Partial last record dropped with no log (scheme reader) [verified] | `reader-scheme.c:162-165` |
| caplen > 65535 | Silently skipped | `reader-scheme.c:1050,801,842` |
| pcapng | Mixed linktypes abort the rest of the file; per-interface tsresol/tsoffset ignored; blocks >64 KiB skipped | `reader-scheme.c:654,709-751` |
| Viewer | Reads **classic pcap only** — pcapng processed in place cannot be viewed | `viewer/pcap.js:304-313` |
| IPv6 fragments | Always dropped | `packet.c:1229` |
| IPv4 frags | Limits 10 000 datagrams / 50 frags; overlapping/duplicate frags appear to lose the datagram | `packet.c:640-751` |
| Mid-stream TCP | Flows without SYN/SYN-ACK are **never parsed** (only `tcp` protocol, 0 data bytes) [verified]; up to 256 packet copies queued per such flow | `tcp.c:129`, `tcp.c:386-390` |
| Packet dedup | On by default, keyed on **wall-clock** time: the same flow replayed 1 h later in packet time is dropped entirely [verified] | `config.c:1336`, `dedup.c:85` |
| `maxStreams` | Over the per-thread cap, sessions are saved early (split) — UDP/ICMP caps are tiny (/20, /200) [verified] | `config.c:1338-1343`, `session.c:1210` |
| Time | Idle packet threads never advance their clock offline; one bogus future timestamp times out a whole thread | `packet.c:239,547` |
| Disk writer | Over `simpleMaxQ` pcap is skipped but SPI kept; ENOSPC exits | `writer-simple.c:531,834` |
| WISE | Failures (5 s server timeout, overload drop, 500) ⇒ session saved without enrichment; held sessions stay in RAM | `wise.c:242-280,701` |
| Files / SQS | `--skip` skips half-processed files after a crash (files doc written at first packet); SQS message deleted right after read; `read()` errors treated as success (then `--delete` unlinks) | `writer-inplace.c:46`, `reader-scheme-sqs.c:333-342`, `reader-scheme-file.c:318-339` |
| Re-ingest | Random `_id` (pid+uuid) ⇒ duplicates; `autoGenerateId=consistent` exists but is keyed by node+fileNum+offset and uses `index` (overwrites viewer tags) | `db.c:743-786` |
| Determinism | `hashSalt=time()`, readdir order, random ids ⇒ two runs differ | `main.c:1312` |

### 2.3 Why Arkime memory is unpredictable (R3)

- ~5.7 KB per one-packet session (500k SYN sessions → 2.89 GB RSS [verified]): 416 B struct + an
  8×`maxDbField` (~2.6 KB) pointer array + a 100-entry `filePosArray` + per-session MAC/OUI/TTL/DSCP fields.
- Unbounded: field value counts, OOO TCP queues (256 full packet copies per flow), WISE-held sessions,
  frag table, hash tables pre-sized to `maxStreams` and rehashed at 4× load.
- The only guard, `maxMemPercentage`, makes the process kill itself and measures host RAM, not the cgroup
  limit (`db.c:1669,1808-1812`).
- Session count = traffic shape × 8-minute TCP timeout ⇒ scan traffic dominates.
- (Local experiment, *not upstream*: spilling idle sessions to disk held RSS under a limit at 50 % of peak,
  but left an unspillable floor — preallocated dedup table, reader queue, hash-set fields, parser state.
  Lesson: **every** consumer must be budgeted and spillable or fixed-size from day one.)

### 2.4 History lessons (CHANGELOG / issues)

- Bulk overload/429 loss: #1371, #3030, #4409, #2311. Offline hangs at end of input: #2744, #4185, #4347, #4376.
  S3 reader/writer reliability problems for 11 years: #716, #3401, #4091, #4315. File lifecycle split across
  capture/viewer/db.pl caused id collisions and orphans: #1586, #3316, #4301, #4476.
  Session splitting bugs: #2854, #3946, #4019, #4313. NetFlow ingest requested since 2013 (#155, #1160, #1617):
  only `contrib/netflow2arkime.pl` exists (writes packet-less sessions3 docs directly).
- ~40 hardening PRs in 2026 alone (OOB reads, wraps, crafted-packet hangs) ⇒ memory-safe language.
- Sample config defaults disagree with code (tcpTimeout 600 vs 480, udpTimeout 30 vs 60, …) ⇒ one source of
  truth for defaults, strict config validation.
- Arkime 7 (`origin/dev7`, rc1 2026-11-12) adds ClickHouse sessions, Postgres for files/stats/sequence,
  multi-interface pcapng with `interfaceOffsets` (db version 88). Track it; target 86 now.

### 2.5 The compatibility surface (details in §7)

The viewer needs: `sessions3` docs in the exact shape `capture/db.c` writes; `files` docs; `sequence`
numbering; `fields` docs; `stats` docs (and optionally `dstats`); readable classic-pcap files; the parser
`*.detail.jade` templates (shipped with the viewer's own Arkime install). WISE needs the binary v2 protocol.

---

## 3. Key decisions

### 3.1 Principles

1. **Lossless by construction.** Every queue is bounded and *blocks*; nothing is dropped on overload.
   Inputs are files, so back-pressure is always possible. Live sources are spooled to files first.
2. **Every packet is accounted for.** For each input file:
   `packets_read = packets_in_sessions + Σ discards[reason]`, persisted in the ledger. A non-zero discard
   of an unexpected reason fails the file's reconciliation (configurable).
3. **A file is "done" only when every document derived from it is acknowledged by ES** and the stream
   checkpoint that follows it is durable. Until then it will be replayed after a crash.
4. **Deterministic output**: same inputs + same config ⇒ byte-identical documents and the same `_id`s.
   No time-based salt, no random ids, file order by content timestamps, not readdir.
5. **Constant memory per worker** = configured budget. Exceeding it spills, then blocks. Never aborts.
6. **Arkime-compatible output by default**, improvements behind flags documented in `DEVIATIONS.md`.

### 3.2 Language and libraries: Rust

Why: no GC (memory is exact and accountable via a custom global allocator), memory safety for hostile
packet data, serde for spillable/serialisable state, PyO3 for embedding CPython, strong async/HTTP stack.

Suggested crates (agent may substitute, record in `DECISIONS.md`): `tokio` (I/O only — packet processing
runs on dedicated OS threads), `crossbeam-channel` (bounded queues), `pcap-parser` or a hand-written
streaming reader (hand-written preferred: exact offsets, truncation handling), `etherparse` (or own decoder),
`reqwest` + `flate2` (ES bulk, gzip), `zstd`, `serde`/`serde_json` (but see §7: JSON **must** be emitted by
our own writer to control key order and number formatting), `postcard`/`bincode` + `zstd` (spill format),
`blake3` (fingerprints/ids), `pyo3` (Python), `sqlx` (Postgres), `prometheus`, `tracing`, `maxminddb`
(GeoIP/ASN), `regex`, `yaml-rust2`/`serde_yaml` (rules), `kube` (optional, coordinator).

### 3.3 Topology decision

Replace "one temporary pod per pcap" with **long-lived workers that each have a fixed memory budget and
claim work units**. A work unit is "the next file(s) of one interface stream". Session state that must
survive between files is **checkpointed to the shared filesystem**, so any worker can continue any stream.

---

## 4. Architecture

### 4.1 Components

```
                 ┌───────────── sources ─────────────┐
 path watcher ─┐ │  (inotify/poll of shared FS dirs) │
 manifest bus ─┼─┤  (Kafka/NATS/SQS/HTTP API)        │
 spooler     ──┘ │  (PCAP-over-IP / TZSP → files)    │
                 └────────────────┬──────────────────┘
                                  ▼
                 ┌─────────────────────────────────┐        ┌───────────────┐
                 │ ingest-coordinator (2 replicas,  │◀──────▶│ Postgres      │
                 │ leader-elected)                  │        │ (control DB)  │
                 │ - registers files in ledger      │        └───────────────┘
                 │ - fingerprints, dedup            │
                 │ - orders files into streams      │
                 │ - schedules stream leases        │
                 │ - interface→node/index-group map │
                 │ - deletion / re-parse jobs       │
                 └──────────────┬──────────────────┘
                                │ leases (pull)
          ┌─────────────────────┼─────────────────────┐
          ▼                     ▼                     ▼
   ingest-worker #1      ingest-worker #2  …   ingest-worker #N   (Deployment + KEDA on backlog)
   fixed RAM budget, local NVMe/emptyDir spill, embedded CPython
          │  reads pcaps / writes pcap (if rewriting) / checkpoints  ─────▶ shared FS (RWX)
          │  bulk docs ─────────────────────────────────────────────▶ Elasticsearch
          │  lookups ────────────────────────────────────────────────▶ WISE (stock)
          ▼
   stock Arkime viewer(s) mount the same shared FS at the same path, read pcaps locally
```

- **ingest-coordinator**: stateless Rust service; all state in Postgres. Exposes an HTTP API (manifest
  submit, status, re-parse, delete interface) and Prometheus metrics.
- **ingest-worker**: the parser. One process = one budget. Handles one stream lease at a time by default
  (configurable `streamsPerWorker` for many small interfaces; budget is split).
- **Postgres** (e.g. CloudNativePG): ledger, streams, leases, checkpoints index, sequences mirror, jobs.
  Chosen over ES for transactional leases (`FOR UPDATE SKIP LOCKED`). ES remains only the Arkime contract.
- **Shared FS** (RWX): original pcaps (read), rewritten pcaps (write, when needed), stream checkpoints,
  dead-letter files. Path layout in §4.13.
- **Stock Arkime viewer**: config only (§7.9). **Stock WISE**.

### 4.2 Inputs ("sources")

All inputs become **files registered in the ledger**. Source adapters:

1. **Path convention** (default): a configurable template, e.g.
   `/data/incoming/{interface}/{yyyy}/{mm}/{dd}/{any}.{pcap|pcapng|pcap.gz|pcap.zst}` → interface id.
   Detected by inotify + periodic full scan (inotify is unreliable on network filesystems — the scan is
   the source of truth). A file is "ready" when unchanged for `readyQuietSeconds` (default 60) **or** a
   sidecar `*.done` marker exists (configurable), never just on CLOSE_WRITE.
2. **Manifest messages** (HTTP POST and/or a queue consumer): JSON
   `{"interface":"…","path":"…","sha256?":"…","first_ts?":…,"last_ts?":…,"sequence?":N,"final?":bool,"meta?":{…}}`.
   Messages are acknowledged only after the ledger insert commits (at-least-once; the ledger dedups).
3. **Spooler** (later phase): PCAP-over-IP / TZSP receivers that write rolling pcap files (e.g. every 60 s
   or 1 GiB) to the shared FS and register them. This turns live streams into file streams, so overload
   becomes disk usage instead of drops or OOM — the failure mode the user hit with PCAP-over-IP.

Supported containers: classic pcap (µs/ns, both endians), pcapng (multiple sections, multiple IDBs with
different linktypes, per-IDB `if_tsresol` and `if_tsoffset`, EPB/SPB/OPB; other blocks skipped and
counted), transparent `.gz`/`.zst` input. Linktypes: at least those the viewer can decode
(0,1,12,101,107,113,127,228,239,274,276 — `viewer/pcap.js:1111-1150`); others are decoded if we can,
otherwise stored as `unknown` sessions/discards with a reason.

### 4.3 Streams, ordering, merging (R2, R4)

- **Stream** = one logical interface (`interface_id`). All files of a stream are processed by exactly one
  lease holder at a time, in time order, through one session table. This is how "multiple pcaps are parsed
  as one" and how sessions survive hourly file boundaries.
- **File order**: by first packet timestamp (read cheaply at registration: header + first record; for
  pcapng first EPB), tie-break by manifest `sequence`, then by path. Never by readdir.
- **Overlapping files** (two producers delivering pieces of the same interface, or files whose time ranges
  overlap): the worker opens all files of the current *overlap group* and does a **k-way merge by packet
  timestamp**, each packet keeping its provenance (file id, byte offset) so `packetPos` still points into
  the original file. Exact-duplicate packets across overlapping files (same ts, same bytes) are detected by
  a packet-time–keyed dedup window and counted as `discard.duplicate_overlap` (configurable off).
- **Bounded reorder within a file**: a reorder buffer of `reorderWindowMs` (default 2000 ms, budgeted)
  sorts slightly out-of-order packets (multi-queue capture). Packets older than the window are processed
  anyway (never dropped) and counted as `late_packet`.
- **Stream watermark**: a single packet-time clock per stream = min(packet ts of all open inputs) minus the
  reorder window. Timeouts are evaluated against the watermark, broadcast to all shard threads (fixes
  Arkime's per-thread clock). Timestamps more than `tsOutlierSeconds` (default 1 day) away from the file's
  median are tagged `ts-anomaly` and do not advance the watermark.
- **Holding sessions across files**: at the end of the last file of the current batch, the stream does
  **not** flush. It writes a checkpoint (§4.6.4) and releases the lease in state `waiting`. When the next
  file arrives, any worker resumes from the checkpoint; sessions idle relative to the new file's first
  timestamp time out normally.
- **Max wait**: if no new file arrives within `streamMaxWait` (wall clock, per interface, default
  `2 × expected delivery interval`, learned from history, with min/max bounds), the coordinator schedules a
  **finalize** job: load checkpoint, close all sessions, write docs. A manifest with `final:true` finalizes
  immediately.
- **Late files** (a file whose time range lies before already-finalized data):
  - default `lateFilePolicy=separate`: processed as an independent mini-stream; sessions get tag
    `late-data`; no merging with already-finalized sessions.
  - optional `lateFilePolicy=reparse-window`: the coordinator schedules a **re-parse** of the affected time
    window of that interface (§4.8.4), producing exactly what an in-order delivery would have produced.
- **Draft documents** (user request, optional, off by default): when a session has been held open longer than
  `draftAfter` wall-clock (default 15 min) — typically across a file boundary — the worker writes a draft
  document (same deterministic `_id` rule, `tags:["ingest-draft"]`). On finalization the final document is
  written with the same `_id`; if the final document belongs to a different index (index is chosen by
  `lastPacket`), the worker deletes the draft from the old index *after* the final doc is acknowledged.
  The checkpoint records which drafts exist so this survives crashes. Drafts double ES write volume for
  long sessions; measure in Phase 6 before enabling by default.
  (Alternative that needs no deletes: Arkime's own mid-save, i.e. emit a real segment with `rootId` at the
  file boundary. Offer as `fileBoundaryPolicy=midsave`.)

### 4.4 Inside a worker: pipeline

```
 file readers (1 per open file, streaming, O(1) memory)
   → merge + reorder buffer (budgeted)            [stage A, 1 thread]
   → decode L2–L4, defrag (v4+v6), tunnel decap,   [stage B, N decode threads, order-preserving
     session key + hash, accounting                  via sequence numbers]
   → shard by hash → shard threads (S of them)     [stage C: session table, TCP reassembly,
     each owns its sessions                          classify, parsers, Python, field ops, rules]
   → document builder (JSON, deterministic)        [in shard thread]
   → WISE stage (async, holds docs not sessions)   [stage D]
   → ES sink (bulk, acked, retries, back-pressure) [stage E]
   → pcap writer (only when rewriting)             [stage F]
   → commit: ledger + checkpoint                   [stage G]
```

- All channels bounded; producers block. Memory of every channel counts toward the budget.
- The shard hash uses a **fixed** key (no time salt) so assignment is reproducible; `S` is configurable
  and does not change output.
- Throughput target: ≥ 300 MB/s per worker on 8 cores for typical mixed traffic with Rust parsers only
  (measure; this is a goal, not a requirement — correctness wins).
- Very large files (100 GB) are processed by one worker; memory does not depend on file size. Optional
  later optimisation: hash-partitioned parallel processing of one stream across K workers (each reads the
  whole file but keeps only its flow-hash partition; costs K× read I/O) — only if a single worker is too slow.

### 4.5 Truncated data (R7)

Truncated pcaps are a first-class input, not an error:

- **Snaplen-truncated packets** (`caplen < orig_len`): decoded as far as captured bytes allow; session key
  from headers if present (≥ L4 header), otherwise counted as `discard.truncated_before_l4` *and* stored in an
  `unknown`/`corrupt` session like Arkime's `saveUnknownPackets`, so the packet is still retrievable.
  Byte counters (`network.bytes`, `source.bytes`, …) use **orig_len** (wire length; matches Arkime when
  caplen==len). Payload bytes actually seen vs. claimed are both tracked.
- **TCP with gaps**: reassembly delivers contiguous data and signals gaps to parsers (`gap(direction,len)`
  callback). Rust parsers implement resynchronisation where the protocol allows (HTTP: find next request
  line; TLS: record header scan; DNS-over-TCP: length prefix). Parsers without gap support are
  unregistered at the first gap and the session is tagged `parser-gap:<name>`.
- **Mid-stream TCP** (no SYN seen, e.g. first file of a stream or after restart): pick up sequence numbers
  from the first data packet per direction (improved mode, default ON; parity mode reproduces Arkime's
  "no parse" behaviour). Tag `midstream`.
- **Truncated files** (cut inside a record or block): process every complete record; the partial tail is
  counted as `discard.truncated_file_tail` with its byte count; ledger `status=done_with_warnings`.
  No session is tagged: the partial packet never becomes a packet; only the ledger records it.
- **Corrupt record headers** (caplen > snaplen of file, caplen > 256 KiB, negative/absurd ts):
  resynchronise by scanning for a plausible next record header (classic pcap) or next block (pcapng);
  bytes skipped are counted (`discard.corrupt_skip_bytes`).
- **caplen > 65535**: stored; the viewer rejects records > 0xffff (`viewer/pcap.js:457-465`), so when such
  packets exist and in-place mode is used, the file must be rewritten (§4.13) with the packet truncated to
  65535 in the rewritten copy and the session tagged `pcap-truncated-for-viewer`.
- New tags (all registered as normal `tags` values): `snaplen-truncated`, `midstream`, `parser-gap:<p>`,
  `ts-anomaly`, `late-data`, `ingest-draft`, `wise-failed`, `evicted-by-budget` (should never appear; see §4.6).

### 4.6 Memory model (R3)

#### 4.6.1 Budget

- `memoryBudget` (bytes) per worker, default = 80 % of the cgroup memory limit (read from
  `/sys/fs/cgroup/memory.max`), leaving room for allocator overhead, Python, and the page cache that
  belongs to dirty spill writes.
- A tracking global allocator counts live bytes per **subsystem tag** (thread-local tag set at stage
  boundaries): reader buffers, reorder buffer, decode queues, session cores, session field values,
  reassembly buffers, parser state, Python heap (via `PyMem_SetAllocator` routed to our allocator),
  WISE pending, ES bulk in-flight, pcap writer buffers, frag table.
- Every subsystem has a **soft share** (configurable %) and can borrow from free budget.
- Pressure levels: `<70 %` normal; `70–90 %` spill idle sessions/OOO buffers; `>90 %` stop admitting input
  (reader blocks) and spill aggressively; `>100 %` hard block of all producers until sinks drain. **No
  abort, no drop.** If the worker is stuck at 100 % with nothing spillable for `stuckSeconds`, it
  checkpoints, releases the lease with reason `budget_exhausted`, and the coordinator reschedules that
  stream on a worker class with a bigger budget (§4.10). This is the only escape hatch and it is visible.

#### 4.6.2 Compact sessions

- Session core in RAM: fixed small struct (target ≤ 256 B) — key, timestamps, counters, flags, shard-local
  ids. Fields are **not** a fixed array of all possible fields (Arkime's 2.6 KB/session); they are a sparse
  small-vec of `(field_id, value_ref)` in a per-shard arena. Target: ≤ 600 B per one-packet scan session
  (vs ~5.7 KB upstream).
- Packet references (fileId, offset, len) delta-encoded in a growable byte buffer, not a 100-entry array.
- Per-session first-packet fields (MAC, OUI, TTL, DSCP, VLAN) interned per shard.

#### 4.6.3 Spill tiers

| Tier | What | Where | Format |
|---|---|---|---|
| T0 | active sessions | RAM | native |
| T1 | idle sessions (LRU by last packet time), OOO segment queues, parked WISE docs | local NVMe/emptyDir spill file per shard | `postcard` + zstd, append-only log with free-space compaction |
| T2 | stream checkpoint between files / on lease release | shared FS (or S3) | versioned, checksummed snapshot (§4.6.4) |

- **Spillable means serialisable**: all session state, including Rust parser state, must be
  `serde::Serialize + Deserialize`. This is a hard rule for parser authors and is checked by a test that
  round-trips every session through serialisation at every packet (`--spill-force`, like Arkime's own
  internal test idea) and requires byte-identical output.
- Python per-session state (`set_attr` objects, Python parser objects) is pickled; unpicklable objects pin
  the session to RAM and are counted as `unspillable_bytes` (metric + warning with the script name).
- Restores are transparent: any access to a spilled session (packet arrival, timer, WISE answer) restores it first.
- Disk full on T1 ⇒ treated as memory pressure (block), not as an error that loses data.
- Lesson from the local experiment: do not preallocate big tables (dedup, hash tables sized to max
  streams); grow incrementally and count them.

#### 4.6.4 Checkpoints (T2)

- Written at end-of-batch (lease release), at `checkpointEvery` (default 5 min wall or 10 GB input) during
  long files, and on SIGTERM (pod eviction; `terminationGracePeriodSeconds` sized accordingly).
- Content: stream watermark, per-input-file read position, all open sessions (spill format), pending
  draft ids, accounting counters, WISE-pending docs, a schema version and the parser-set version hash.
- Atomic: write to temp, fsync, rename, then commit `streams.checkpoint_ref` in Postgres in the same
  transaction that marks preceding files done.
- Resume after crash: load the last committed checkpoint, re-read input from the recorded positions.
  Documents produced between checkpoint and crash are re-emitted with identical `_id`s ⇒ idempotent.

### 4.7 Back-pressure and the no-drop chain (R1)

Every place Arkime drops (§2.2) has a defined lossless behaviour:

| Arkime drop | Ark-Ingest behaviour |
|---|---|
| ES overload / 429 / 5xx / timeouts | retry with exponential backoff + jitter, unlimited by default (`esRetryForever=true`), producers block |
| ES per-item error | 429/503 items retried; mapping/parse errors (400) → dead-letter file (NDJSON with reason) + counter + file status `done_with_errors`; never silent |
| Packet queue overflow | impossible: bounded blocking queues |
| `maxStreams` early save | replaced by memory budget + spill |
| `maxTcpOutOfOrderPackets` | OOO buffers budgeted and spillable; after `maxOooBytesPerSession` (default 16 MiB) the gap is declared, parsers get `gap()`, session tagged — packets are still recorded |
| Frag limits | budgeted; incomplete datagrams at timeout are **released as raw fragments** into an `ip-fragments` session, not freed |
| Dedup (wall clock) | off by default; optional packet-time dedup within overlapping inputs only |
| Disk writer queue | blocking |
| Session without written packets | only possible for flow inputs; then written with empty `packetPos` like `netflow2arkime.pl` |
| WISE failure | retry until `wiseMaxHold` (default 10 min); then save with tag `wise-failed` and record the session id in a `wise_retry` table so enrichment can be backfilled by a re-enrich job (`_update` of the doc) |
| Field value > 16 KiB | keep Arkime behaviour (truncate + `truncated-field-<db>` tag) — ES keyword limits make full values unindexable; full value optionally stored to a sidecar dead-letter |
| Document > ES `http.max_content_length` | split values to multiple segments (mid-save) — never drop |

Exit/lease status reflects losses: a file with any data-quality error is `done_with_errors` and listed in
the coordinator API; nothing is reported as success silently.

### 4.8 Idempotency and duplicates (R10, R8)

#### 4.8.1 File level: the ledger

- `files_ledger` table: `fingerprint` (unique), `quick_fingerprint`, `blake3_full`, `path`, `size`,
  `interface_id`, `first_ts`, `last_ts`, `packets`, `status` (`registered|queued|processing|done|done_with_warnings|done_with_errors|skipped_duplicate|failed`),
  `arkime_node`, `arkime_file_num`, `accounting jsonb`, timestamps.
- At registration: `quick_fingerprint = blake3(size ‖ first 1 MiB ‖ last 1 MiB)`. If it matches an
  existing entry, compute the full BLAKE3 (streamed) and compare; equal ⇒ `skipped_duplicate` (counted,
  visible), different ⇒ new file. During processing the full BLAKE3 is computed anyway (cheap at
  GB/s) and stored.
- Same content, different path or different interface: by default skipped as duplicate (`dupScope=global`);
  configurable `dupScope=interface`.

#### 4.8.2 Document level: deterministic `_id`

```
_id = <suffix> "-" base64url( blake3( "ark-ingest/v1" ‖ interface_id ‖ canonical_session_key
                                      ‖ first_packet_ts_ns ‖ first_packet_provenance ‖ segment_no ) )[0..24]
```
- `<suffix>` = the index date suffix of the doc's index (Arkime rule: from `lastPacket`, UTC; §7.2).
  With the suffix the id is ≥ 31 chars and satisfies the viewer's `3@<_id>` rule (`viewer/db.js:1698-1720`).
- `first_packet_provenance` = (file BLAKE3, byte offset) of the session's first packet; makes ids unique
  even for identical 5-tuples at identical timestamps.
- `rootId` = `_id` of segment 0 (Arkime: segment 1's own id). Note: segment 0's suffix may differ from
  later segments' suffixes — that is how Arkime behaves too.
- Characters `[A-Za-z0-9_-]` only, never `:` (`viewer/db.js:1722-1733`).
- Bulk op: **`create`** (409 = already present ⇒ counted as `dup_doc`, not an error; viewer-added tags and
  hunt results are preserved). Re-parse jobs and draft finalisation use `index` deliberately.

#### 4.8.3 Why both levels are needed

Deterministic ids only dedup if session boundaries are identical. Re-submitting one hourly file on its
own would produce different boundaries than the original in-stream processing; the ledger catches that.
The ids catch replays after crashes and accidental double scheduling.

#### 4.8.4 Re-parse (also R8)

`POST /reparse {interface, from, to, reason}`: the coordinator marks the affected files, a worker deletes
existing docs of that interface in that time range (`_delete_by_query` on `node` + `firstPacket` range,
restricted to the relevant indices), then reprocesses the files as a stream from a fresh state (sessions
that started before `from` are picked up mid-stream and tagged `reparse-boundary`). Used for parser
upgrades, late files and fixing bad data.

### 4.9 Output sinks

- `Sink` trait: `submit(doc) -> Ack future`; implementations: `EsBulkSink` (v1), `NdjsonFileSink`
  (tests, dead-letter, offline export), later `KafkaSink`/`ClickHouseSink`.
- `EsBulkSink`: gzip bodies, target 5–10 MB per bulk (configurable, Arkime clamps 0.5–15 MB),
  `maxInflightBulks` per worker, per-item response parsing, retry policy as §4.7, optional
  `_bulk?refresh=false`. Tracks which source files each doc belongs to so file completion can be acked.
- Stats/dstats/fields/files/sequence writes go through the same retrying client (not "droppable").

### 4.10 Kubernetes and scaling (R5)

- **Worker classes**: `small` (e.g. 2 GiB / 2 CPU, many small interfaces, `streamsPerWorker=8`),
  `standard` (8 GiB / 8 CPU), `large` (32 GiB / 16 CPU, for scan-heavy or 100 GB files). The coordinator
  assigns streams to a class from history (bytes/hour, peak open sessions, spill volume) with
  automatic promotion after a `budget_exhausted` release.
- **Autoscaling**: KEDA ScaledObject per class on the Postgres backlog query (bytes waiting × class).
  Scale to zero allowed for weekly/sparse interfaces (the checkpoint keeps their state).
- **Leases**: `streams.lease_owner, lease_expires` with heartbeat every 10 s, TTL 60 s. A worker that
  loses its lease stops writing (fencing token = lease generation, included in checkpoint names and
  verified before commit).
- **Pod lifecycle**: SIGTERM ⇒ stop admitting input, checkpoint, release lease. A killed pod (OOM should
  not happen; node loss can) ⇒ lease expires ⇒ resume from last checkpoint ⇒ idempotent replay.
- **Fairness**: weighted by backlog age so near-realtime interfaces are not starved by weekly bulk loads;
  per-priority classes configurable per interface.
- **ES protection**: global `esMaxConcurrentBulks` token bucket in the coordinator (workers request
  tokens) so hundreds of workers don't stampede ES; ES 429 rate feeds back into the bucket.
- Expected sizing for < 10 TB/day: ~0.12 GB/s average. A handful of `standard` workers handles average
  load; KEDA absorbs bursts. The real constraint is ES ingest.
- Deliverables: Helm chart (coordinator, workers per class, KEDA objects, PodDisruptionBudgets, RBAC,
  ConfigMaps, Postgres via CloudNativePG or external), Grafana dashboard JSON.

### 4.11 Index layout and per-interface deletion (R9)

Facts from the viewer (verified, `viewer/db.js`, `viewer/db.es.js:778-922`):
- The viewer lists concrete indices matching `<prefix>sessions3-*` (+ `partial-`, `sessions2-*`) **plus the
  `queryExtraIndices` patterns**, and parses a date from each name to prune by time. Names like
  `arkime_sessions3-g1-251120` or rollover `-000001` are silently excluded from time-bounded searches.
- `queryExtraIndices` names are pruned by a date at the **end** of the name (`YYMMDD`, `YYMMDDhHH`,
  `YYwWW`, `YYmMM`); their session ids become `x@<index>:<id>`, and updates/deletes (tags, hunts, scrub)
  work by index+id. `isSessionsIndex` matches `(^|_)sessions[23]($|[-*])`.
- Arkime never uses custom `_routing`; viewer updates/deletes by id without routing ⇒ **do not use routing**.
- Rollover / data streams break time pruning and per-index `_id` idempotency ⇒ **do not use them**.

Two supported modes (`indexMode`):

1. **`shared`** (default, matches today): standard `<prefix>sessions3-<suffix>` indices. Per-interface
   deletion = `_delete_by_query` with `term node:<interface-node>` (slices=auto, conflicts=proceed,
   throttled, async task tracked by the coordinator), then optional
   `_forcemerge?only_expunge_deletes=true` on affected indices during off-peak, plus cleanup of files docs,
   rewritten pcaps, checkpoints, ledger rows, `sequence fn-<node>`, `stats`/`dstats` (= `db.pl rm-node`).
   Works with the existing data immediately once old data has a usable per-interface field (see §12 Q2).
2. **`grouped`**: indices `<prefix>g<NNN>_sessions3-<suffix>` with viewer config
   `queryExtraIndices=<prefix>g*_sessions3-*`. Interfaces are bin-packed into groups by bytes/day so each
   group-day index has one primary shard of 10–50 GB; total primary shards per day stays ≈ today's.
   Deleting an interface touches only its group's indices (much cheaper delete-by-query), and an interface
   (or set of interfaces) that owns a whole group can be deleted by dropping indices. Requires: cloned
   index templates for the new pattern (re-applied after each Arkime upgrade), our own retention
   (ILM policy or coordinator job — `db.pl expire` ignores these names), a versioned
   interface→group mapping table (an interface may move groups over time; deletion uses the history).
   Cost: more indices/cluster state (e.g. 40 groups × 365 days ≈ 15k indices → watch
   `cluster.max_shards_per_node` and master heap; prefer daily rotation).

Recommendation: implement `shared` first (Phase 9a), `grouped` second (Phase 9b), and let the user
choose after seeing delete-by-query timings on their cluster (Phase 9 DoD includes that benchmark).

### 4.12 Python parsers (R11)

- Embed CPython ≥ 3.12 with PyO3; provide modules `arkime`, `arkime_session`, `arkime_packet` with
  **exactly** the API 608 surface (§10). User scripts run unmodified.
- Memory: Arkime runs one sub-interpreter per packet thread **and** per reader thread and executes every
  script in each (memory × threads). Ark-Ingest default: **one** interpreter for all shards, guarded by the
  GIL, with Python callbacks only invoked for sessions a Python classifier has claimed (classifier gating),
  batched per shard tick where semantics allow. Options (record measurements in `DECISIONS.md`):
  `pythonMode=single` (default), `per-shard-subinterpreters` (Arkime-like; parallel, more memory),
  `free-threaded` (3.13t/3.14t when the user's dependencies support it).
- `arkime_packet` callbacks (reader-level) run in stage B; if any script registers them, that stage runs
  with Python attached (documented throughput cost).
- Python heap counted in the budget via `PyMem_SetAllocator`; per-script CPU time and memory metrics;
  exceptions logged with script name and rate-limited; a callback that raises is unregistered for that
  session (Arkime behaviour) and counted.
- Fix Arkime hazards without breaking the API: release memoryviews after each callback; unknown field in
  `field_get` raises `KeyError`/returns -1 instead of killing the process; callback registry keyed by
  object identity, not `__name__` (keep a parity flag if a user relies on replacement semantics).
- Hard requirement before Phase 4 is done: the user's real parsers + sample pcaps run with identical
  output under C Arkime (with `disablePython=false`) and Ark-Ingest.

### 4.13 PCAP storage and viewer access

- **In-place (default for classic pcap)**: the files doc `name` = absolute path of the original file on the
  shared FS, `locked=1`, `packetPosEncoding` as chosen, positions = record-header offsets in the original
  file. Viewer pods mount the shared FS at the **same path**. No copy.
- **Rewrite** (required for pcapng, compressed inputs, caplen > 65535; optional for everything):
  write Arkime `writer-simple` format (classic pcap header + 16-byte records, zstd blocks of 64000 bytes,
  `uncompressedBits=16`, optional aes-256-ctr) to `pcapDir/<node>/…`, `locked=0`. One rewritten file per
  input file (keeps provenance and deletion simple). Note: a single classic-pcap file has one linktype, so
  pcapng inputs with several linktypes produce one rewritten file per linktype.
- Viewer config: `isLocalViewRegExp=.*` (every node is "local" because the FS is shared,
  `viewer/viewerUtils.js:491-496`), `pcapDir` = the rewrite root. The viewer's free-space expiry
  (`freeSpaceG`) should be disabled for our nodes (it deletes oldest files and leaves SPI behind); retention
  is owned by the coordinator (delete pcaps + docs together).
- Shared FS layout:
  ```
  /data/incoming/<interface>/...            originals (read-only for workers if in-place)
  /data/arkime/pcap/<node>/<node>-YYMMDD-<num>.pcap.zst   rewritten pcaps
  /data/arkime/checkpoints/<interface>/<generation>.ckpt
  /data/arkime/deadletter/<date>/<worker>-<n>.ndjson
  ```

### 4.14 Arkime identity mapping: node = interface

- Arkime's `node` is the unit of: files numbering (`sequence fn-<node>`), files `_id` (`<node>-<num>`),
  stats docs, and the viewer's "which viewer serves this pcap" logic. Arkime requires exactly one live
  writer per node name (stats use external versioning, `db.c:1920-1928`).
- Ark-Ingest uses **`node` = sanitized interface id** (configurable template, e.g. `if-<id>`). The stream
  lease guarantees one writer per node. Benefits: per-interface delete is `term node`, files and pcaps are
  per interface, `db.pl rm-node` works.
- Cost: one `stats` doc per interface (thousands of rows on the viewer's Capture Stats page) and `dstats`
  (3 intervals × 1440 slots per node ≈ 13 M docs for 3000 interfaces). Default: write `stats` (required by
  the viewer for node discovery), write `dstats` only for the 60 s and 600 s intervals and only while a
  stream is active (`dstatsIntervals` configurable, `[]` allowed). Workers additionally write their own
  operational metrics to Prometheus, not ES.
- `stats.hostname` = a constant (e.g. `shared-fs`); with `isLocalViewRegExp` the viewer never proxies.

---

## 5. Work plan (phases)

Each phase lists tasks, then a DoD. "Oracle" = upstream Arkime capture built from `da152a668`.

### Phase 0 — Foundations and the oracle (1–2 weeks)

1. New repo `ark-ingest` (Cargo workspace): crates `ark-pcap` (readers), `ark-decode`, `ark-session`,
   `ark-parsers`, `ark-fields`, `ark-doc` (JSON builder), `ark-sink`, `ark-python`, `ark-worker`,
   `ark-coordinator`, `ark-cli`, `ark-testkit`.
2. Vendor Arkime at the pinned commit as a git submodule `oracle/arkime` (read-only). Script
   `oracle/build.sh` builds `capture` in a container (Dockerfile pinned), so goldens are reproducible.
3. Golden generator: run oracle capture in `--tests` mode (stderr JSON, `tests/config.test.ini`) over every
   `oracle/arkime/tests/pcap/*.pcap`; store as `goldens/arkime/<name>.json`. (Arkime already ships
   `tests/pcap/*.test`; regenerate anyway to pin the exact build.)
4. `ark-testkit compare`: re-implementation of `tests/tests.pl --fix` normalisation (delete `_id`;
   `rootId`/`@timestamp` → "SET"; sort arrays except `packetPos`, `packetLen`, `cert`, `dns`,
   `dns.answers`, `vlan.id`; sort sessions by first/last packet and endpoints — see
   `tests/tests.pl:132-270`) and a structural JSON diff with readable output.
5. CI (GitHub Actions or the user's CI): `cargo fmt --check`, `clippy -D warnings`, `cargo test`,
   `cargo deny`, golden comparison, fuzz smoke (cargo-fuzz, 60 s per target).
6. Dev environment: `docker compose` with ES 8.x, stock Arkime viewer (same pinned version), WISE, Postgres,
   `db.pl init` run against ES. Scripts `dev/up.sh`, `dev/down.sh`.

DoD: `make oracle && make goldens` reproducible; `ark-testkit compare goldens/arkime/x.json goldens/arkime/x.json`
passes for all; compose stack starts and the viewer UI loads.

### Phase 1 — Reading and decoding (2–3 weeks)

1. Streaming readers: classic pcap (all magics), pcapng (multi-section, multi-IDB, per-IDB
   tsresol/tsoffset, EPB/SPB/OPB), `.gz`/`.zst` transparent; exact record offsets; truncation and
   resynchronisation (§4.5); per-file accounting.
2. Decoder: Ethernet, VLAN/QinQ, MPLS, PPPoE, raw IPv4/IPv6, Linux SLL/SLL2, loopback, and the
   tunnels Arkime handles (GRE, ERSPAN, VXLAN, Geneve, GTP, NSH, ciscometadata, PPP) — use
   `oracle/arkime/capture/parsers/{gre,erspan,vxlan,geneve,gtp,nsh,mpls,ciscometadata,ppp}.c` as the spec.
3. IPv4 + IPv6 defrag (budgeted; raw-fragment release at timeout).
4. Session key identical to Arkime (`session.c:107-247`), incl. `sessionIdTracking`, `[vlan-vni-collapse]`.
5. Fuzz targets for readers and decoder.

DoD: for every oracle test pcap, the set of session keys and per-session packet counts equals the
golden; fuzzers run 10 min each without findings; a 10 GB synthetic file reads with RSS < 100 MB.

### Phase 2 — Sessions, core document, ES contract (3–4 weeks)

1. Session table, timeouts per protocol, watermark clock, mid-save rules (`maxPackets`, `tcpSaveTimeout`,
   big-field split), rootId/segmentCnt, `tcpflags`, `initRTT`, `tcpseq`, SYN validation, port reuse.
2. TCP reassembly (Arkime-compatible ordering semantics in parity mode; per-direction gap handling in
   improved mode), classifier framework (§9.5), `arkime_parser_buf` equivalent.
3. Document builder: exact key order, number formatting and string escaping of `db.c` (§7.1), GeoIP/ASN/RIR
   enrichment (MaxMind files, same config keys), OUI, community-id.
4. ES sink (§4.9), `fields`, `files`, `sequence`, `stats`, `dstats` writers (§7.3–7.6), template version
   check (`molochDbVersion ≥ 83`).
5. pcap reference modes: in-place, and `writer-simple` rewrite with zstd/gzip and gap0 `packetPos` (§7.4).
6. `ark-cli parse --tests` producing the oracle's stderr JSON format.

DoD: core fields (everything except parser-specific groups) match goldens for 100 % of oracle pcaps
under `--parity`; end-to-end test in compose: ingest oracle pcaps with Ark-Ingest, then for 20 random
sessions the viewer API (`/api/sessions`, `/api/session/<node>/<id>/detail`, `/api/sessions/pcap`)
returns the same content as for the same pcaps ingested by the oracle (packet bytes identical).

### Phase 3 — Protocol parsers (6–10 weeks, parallelisable)

Port in waves; each parser's DoD is golden parity on all oracle pcaps touching it, plus a fuzz target and
spill round-trip test. Waves (by field yield and user value):
1. `tcp`, `udp`, `icmp`, `misc` (one-pattern classifiers), `dns` (UDP/TCP/mDNS/LLMNR), `http`
   (incl. header→field maps, body md5/sha256, magic), `tls` + `certs` (ja3/ja3s/ja4/ja4x **must** match),
   `quic` (initial decryption), `dhcp`, `ssh`.
2. `smtp` (MIME, attachments), `smb`, `krb5`, `ldap`, `ntlm` helpers, `http2`, `sip`, `rdp`, `dtls`, `stun`,
   `snmp`, `radius`, `ftp`, `imap`, `pop3`, `socks`, `mysql`, `postgresql`, `tds`, `oracle`, `irc`, `mqtt`,
   `websocket`, `openvpn`, `isakmp`, `dcerpc`, `nfs`, `rpc`, `tftp`, `ssdp`, `nbns`.
3. ICS/telecom and the rest: `bacnet`, `modbus`, `dnp3`, `enip`, `s7comm`, `c1222`, `opcua`, `synchrophasor`,
   `diameter`, `m3ua`/`tcap`/`camel`, `sctp`, `bgp`, `ospf`, `isis`, `esis`, `pim`, `igmp`, `lldp`, `arp`,
   `ptp`, `pana`, `xid`, `ah`, `esp`, `adb`.
Use `oracle/arkime/capture/parsers/*.c` as the spec; read the C carefully (bounds checks there were the
subject of many 2026 hardening fixes — the Rust version must not reproduce OOB-read *behaviour* that
happened to emit garbage; record such cases in `DEVIATIONS.md`).

DoD: 100 % golden parity across the oracle corpus in parity mode (allowing only `DEVIATIONS.md` entries).

### Phase 4 — Python host (2–3 weeks)

Implement §10 exactly; run Arkime's own Python tests (`tests/plugins/python*.py`, `tests/python.t`
expectations) and the **user's parsers** (§12 Q1) against oracle output. Measure memory/throughput of the
three `pythonMode`s.

DoD: identical output to oracle (with `disablePython=false`) for the user's parsers on their sample
pcaps; per-worker Python memory overhead reported and within the budget.

### Phase 5 — Memory budget and spill (3 weeks)

Implement §4.6.1–4.6.3. Tests:
- `--spill-force` mode (spill/restore every session before every packet) ⇒ byte-identical output on the
  whole corpus.
- Synthetic workloads: (a) 5 M one-packet SYN scan flows over 60 s; (b) mixed 20k HTTP sessions with 12
  requests 10–30 s apart + 200k scan flows + 20k DNS; (c) 1 M long-lived UDP flows. Run inside a cgroup
  (`systemd-run -p MemoryMax=…` or a k8s pod) at 25 %, 50 %, 100 % of unconstrained peak.

DoD: in every run RSS stays ≤ the cgroup limit (no OOM kill), output identical to the unconstrained run;
throughput penalty documented; `unspillable_bytes` metric ≈ 0 for Rust-only parsing.

### Phase 6 — Streams, ledger, checkpoints, coordinator core (3–4 weeks)

1. Postgres schema (§8.2), migrations (`sqlx migrate`).
2. Source adapters: path convention + manifest HTTP API (queue consumer optional).
3. Fingerprinting and duplicate skipping; deterministic ids; `create` op.
4. Stream scheduling, leases with fencing, hold-open across files, `streamMaxWait`, finalize, late files,
   drafts (flagged), checkpoints.
5. Chaos tests: kill -9 the worker at 50 random points while ingesting a 3-file stream; final ES state
   (all `_source`s keyed by `_id`) must equal a clean run. Re-submit every file twice ⇒ zero new docs.
   Split a pcap at arbitrary packet boundaries into 2–10 files ⇒ same sessions as the unsplit file
   (except `fileId`/`packetPos`). Interleave two overlapping producer files ⇒ same as the merged original.

DoD: all chaos/split/duplicate tests pass in CI on the compose stack.

### Phase 7 — Kubernetes (2 weeks)

Helm chart, worker classes, KEDA, PDBs, graceful termination, Grafana dashboard. Test on `kind` with a
shared `hostPath`/NFS volume: 200 synthetic interfaces, hourly files, random pod kills, a scale-to-zero
period. DoD: zero data-quality errors, backlog drains, viewer shows sessions and pcaps for every interface.

### Phase 8 — WISE, rules, field ops, custom fields (2–3 weeks)

WISE v2 client with hold semantics and §4.7 retry policy; `[wise-types]`; field ops incl. pseudo-fields
(§9.3); rules YAML (all `when` types that work upstream; `everyPacket` implemented properly as an
improvement); `[custom-fields]`, `[custom-fields-remap]`, `[override-ips]`, `[packet-drop-ips]` (packet-drop
counts as a configured discard reason), `dontSaveBPFs`/`minPacketsSaveBPFs`, `extraTags`/`extraOps`,
tagger-equivalent optional. DoD: parity with oracle + stock WISE on the corpus (`tests/wise*.t` setups);
WISE outage test ⇒ sessions held then saved with `wise-failed`, backfill job enriches them.

### Phase 9 — Deletion and index modes (2 weeks)

9a `shared` mode deletion job (API + CLI), with progress, throttling, verification count = 0 afterwards.
9b `grouped` mode: template cloning, group assignment/bin-packing, retention job, viewer config generation.
DoD: on a test cluster with ≥ 50 M docs, measure delete of one interface in both modes; report to the user.

### Phase 10 — Improvements and inputs (ongoing)

Spooler for PCAP-over-IP/TZSP (§4.2.3), NetFlow v5/v9 + IPFIX + sFlow (+ nfcapd files) as **flow sources**
producing packet-less sessions (shape of `contrib/netflow2arkime.pl`, tag `netflow`, empty
`fileId`/`packetPos`), hash-partitioned processing of single huge streams, Kafka sink, Arkime 7 targets.

---

## 6. Test and verification strategy

1. **Golden parity** (Phase 0+): oracle vs Ark-Ingest per pcap, parity mode. Runs on every PR.
2. **Improved-mode goldens**: our own goldens for deviations, reviewed by humans when changed.
3. **Viewer E2E**: compose stack; API-level assertions (not screenshots) for session list, detail, pcap
   download, tags, hunts (hunts exercise pcap reading by node), delete/scrub.
4. **Property tests**: split/merge invariance, spill round-trip, determinism (run twice ⇒ identical bytes),
   accounting invariant per file.
5. **Fuzzing**: readers, decoder, every parser (cargo-fuzz; nightly 1 h per target).
6. **Chaos**: worker kills, ES 429 injection (toxiproxy), ES down for 10 min, WISE down, shared FS full,
   Postgres failover.
7. **Performance**: fixed benchmark corpus + synthetic workloads; track throughput and peak RSS per PR
   (fail on > 10 % regression).
8. **Scale**: kind cluster run (Phase 7) and a staging run on the user's real data (opt-in).

---

## 7. Reference: Arkime output contract (schema version 86)

`P` = prefix (default `arkime_`; `_` appended if missing). All times UTC.

### 7.1 Session document (`capture/db.c:837-1189`, `field.c`)

- Bulk header `{"index":{"_index":"<P>sessions3-<suffix>","_id":"<id>"}}` (we use `create`).
- Key order (emit in exactly this order; the viewer does not care, but parity diffing and byte-identity do):
  1. `packetRange{gte,lte}` (ms; only when template version ≥ 85; swap if lastPacket < firstPacket)
  2. `firstPacket`, `lastPacket` (ms), `length` (ms), `ipProtocol`
  3. `ethertype` (if non-zero)
  4. TCP: `tcpflags{syn,syn-ack,ack,psh,fin,rst,urg,ece,cwr,ae,srcZero,dstZero}`, `initRTT`
     (=(ackTime-synTime)/2 when known), `tcpseq{src?,dst?}`, `tcpSynValidated`, `tcpSynAckValidated`,
     `srcISNCnt` (if non-zero)
  5. `srcPayload8`, `dstPayload8` (lowercase hex of first ≤ 8 payload bytes)
  6. `@timestamp` (wall clock at save, ms — **the only non-deterministic field**; in tests "SET")
  7. `source` / `destination`: `{ip, port, bytes, packets, geo{country_iso_code?,region_iso_code?,city_name?}?, as{number,full:"AS<n> <org>",organization{name}}?, mac[], mac-cnt}`; non-IP sessions only `{bytes,packets,mac,mac-cnt}`
  8. `srcRIR`, `dstRIR`
  9. `network{packets,bytes,community_id:"1:<b64>" (not for "other"),vlan{id-cnt,id[]}}`
  10. `client{bytes}`, `server{bytes}` (payload bytes), `totDataBytes`, `segmentCnt`, `node`
  11. `rootId` (if split)
  12. `packetPos`, `packetLen` (only with `enablePacketLen`), `fileId`
  13. `event{provider,dataset}` (if configured)
  14. generic fields, sorted by full db name (strcmp), grouped on the first `.` into one object
- Generic field serialisation: ints `%d`/`%u`, floats `%f`, strings JSON-escaped with `\u00XX` for controls;
  invalid UTF-8 bytes transcoded as Latin-1 → UTF-8 (`db.c:158-230`); arrays/sets as JSON arrays;
  `<x>Cnt` when the field has the CNT flag, `<x>-cnt` for the ECS ones (source.mac, destination.mac,
  network.vlan.id); IP fields add `<base>GEO`, `<base>ASN`, `<base>RIR` (base = name minus last 2 chars;
  parallel arrays for IP sets, missing `---` / `""`, at most 2000 IPs); OBJECT fields (`cert`, `dns`,
  `zeekintel`) as `<x>Cnt` + array of objects (shapes in `parsers/dns.c:1669`, `parsers/certs.c`).
- Mid-saves re-emit only LINKED_SESSIONS fields in later segments; counters reset per segment.
- Strings > 16384 bytes truncated + tag `truncated-field-<db>`; when one field's output grows past 20000 bytes
  the session is split at the next packet (`field.c:33-46`).
- Example (normalised golden, `tests/pcap/arkime_synthetic.test`): see Arkime repo; use goldens, not prose.

### 7.2 Index name and id

- Suffix from `lastPacket` (UTC): hourly `YYMMDDhHH` (hourlyN floors HH), daily `YYMMDD` (default),
  weekly `YYwWW` (WW = tm_yday/7), monthly `YYmMM` (`db.c:702-741`).
- Viewer id rules (`viewer/db.js:1698-1789`): ids ≥ 31 chars must start with `<suffix>-`; shorter ids are
  addressed as `3@<suffix>:<id>`; ids in `queryExtraIndices` indices as `x@<index>:<id>`. No `:` in ids.

### 7.3 Files index (`<P>files`, `db.c:2170-2366`, `db.pl:743-804`)

- `_id` = `<node>-<num>`, created with `?refresh=true` before any session referencing it is sent.
- Body: `num`, `name` (absolute path), `first` (s), `node`, `locked` (0/1), `filesize`, `startTimestamp`,
  `firstTimestamp` (ms), `packetPosEncoding` (`gap0`), and for rewritten files `compression`
  (`zstd|gzip`), `uncompressedBits`, optional encryption fields (`encoding`, `iv`, `dek`, `kekId`,
  `dekEncoding`, `dekSalt`, `dekIv`, `dekTag`).
- On close `_update` with `filesize`, `packetsSize`, `packets`, `finishTimestamp`, `lastTimestamp`,
  `sessionsStarted`, `sessionsPresent`. (Arkime sends this "droppable" — we must not.)
- The viewer checks `files` maps `name` as keyword. `files` mapping has a catch-all `index:false`
  dynamic template — extra fields we add are stored but not searchable.

### 7.4 PCAP positions and on-disk format

- `packetPos`: runs of `-fileNum` followed by record-header offsets (first packet of classic pcap at 24).
  `packetPos[0]` must be negative. Encoding chosen by the **first** file's `packetPosEncoding`:
  - `gap0`: delta from previous offset; `0` means "same gap as previous". The viewer does **not** reset its
    last-gap on a file marker ⇒ never emit `0` as the first gap after a marker (`viewer/db.js:453-545`).
  - absent: raw absolute offsets.
- Compressed files: position = `(compressedBlockStart << uncompressedBits) + offsetInBlock`; blocks of 64000
  uncompressed bytes (`uncompressedBits=16`); a record never spans blocks; zstd = one frame per block, first
  frame is the 24-byte header; gzip = one stream with Z_FULL_FLUSH per block (`writer-simple.c:503-758`,
  `viewer/pcap.js:82-470`).
- Encryption (optional): aes-256-ctr over the compressed stream, counter = offset/16 in iv[12..15] BE; DEK
  wrapped with PBKDF2-SHA256 (350000 it.) + AES-256-GCM using a KEK from the viewer `[keks]` section.
- Records: 16-byte header, viewer rejects caplen > 0xffff. Viewer magics: a1b2c3d4, a1b23c4d (ns),
  d4c3b2a1, 4d3cb2a1, a1b2c3d5 (Arkime short header). **No pcapng.**
- pcapng in-place: impossible for the viewer ⇒ rewrite (§4.13).

### 7.5 Sequence (`<P>sequence`)

`POST <P>sequence/_doc/fn-<node> {}` → returned `_version` is the file number; seed with
`?version_type=external&version=100` if missing (numbers start at 101) (`db.c:2043-2133`). The ledger stores
the number so re-parses reuse it (in-place) or allocate fresh ones (rewrite; old files deleted).

### 7.6 Stats / dstats (`db.c:1716-1948`)

- `stats/_doc/<node>` with external version: `ver, nodeName, hostname, interval, currentTime (s),
  usedSpaceM, freeSpaceM, freeSpaceP, monitoring, memory, memoryP, cpu, diskQueue, esQueue, packetQueue,
  fragsQueue, frags, needSave, closeQueue, totalPackets, totalK, totalSessions, totalDropped,
  tcp/udp/icmp/sctp/esp/otherSessions, deltaPackets, deltaBytes, deltaWrittenBytes, deltaUnwrittenBytes,
  deltaSessions, deltaSessionBytes, deltaDropped, deltaFragsDropped, deltaOverloadDropped, deltaESDropped,
  deltaDupDropped, esHealthMS, deltaMS, startTime`. Viewer needs `hostname`, `nodeName`, `currentTime`,
  deltas + `deltaMS`, `startTime`. Drop counters must reflect our accounting (normally 0).
- `dstats/_doc/<node>-<(now/iv)%1440>-<iv>` for iv ∈ {5, 60, 600} (we make the set configurable).
- Viewer refuses to start without `stats`, `dstats`, `sequence` indices (db.pl creates them).

### 7.7 Fields index (`<P>fields`, `db.c:2764-2823`)

`_id` = expression; body `friendlyName, group, help, dbField2, type` + optional `category, transform,
aliases, regex, fieldECS, …`. Load existing docs at start (`size` ≥ 3000) and honour `disabled`,
`fieldECS`/`dbField2` overrides. Register missing fields incl. `.cnt` and GEO/ASN/RIR companions. Core
fields (ip, port, node, rootId, …) come from `db.pl` — don't overwrite. Kinds: `integer, seconds, float,
ip, termfield, lotermfield, uptermfield, textfield, lotextfield, uptextfield, date`.

### 7.8 Startup checks

`GET /_template/<P>sessions3_template?filter_path=**._meta` → `molochDbVersion` ≥ 83 (we require 86 and
log the version). Fail fast with a clear message if indices/templates are missing.

### 7.9 Viewer configuration (no code changes)

```ini
[default]
elasticsearch=...
prefix=arkime_
isLocalViewRegExp=.*            # all nodes read from shared FS
pcapDir=/data/arkime/pcap
freeSpaceG=0                    # retention owned by ark-ingest coordinator (verify semantics in Phase 2)
# grouped mode only:
queryExtraIndices=arkime_g*_sessions3-*
[keks]                          # only if encryption enabled
```
The viewer's own Arkime install provides parser `*.detail.jade` templates; custom Python fields need
`[custom-views]` entries for the session detail page.

---

## 8. Reference: accounting, ledger, control DB

### 8.1 Per-file accounting record

```
packets_read, bytes_read, packets_in_sessions,
discards: { truncated_file_tail{bytes}, corrupt_skip_bytes, truncated_before_l4, unsupported_linktype,
            duplicate_overlap, packet_drop_ips (configured), bpf_filtered (configured), ... },
tags_count: { snaplen-truncated, midstream, ts-anomaly, late-data, ... },
docs: { emitted, acked, dup_409, dead_lettered }, wise: { lookups, failed, backfilled },
spill: { bytes_out, bytes_in }, timings
```
Invariant: `packets_read == packets_in_sessions + Σ discards.packets`.

### 8.2 Postgres tables (initial)

`interfaces(id, node_name, group_id, class, max_wait, policies jsonb)`,
`interface_groups(id, valid_from, valid_to, interface_id, group_no)`,
`files_ledger(...)` (§4.8.1), `streams(interface_id, state, lease_owner, lease_gen, lease_expires,
checkpoint_ref, watermark, last_file_id)`, `stream_files(stream, file, order_key, overlap_group)`,
`jobs(id, kind{ingest,finalize,reparse,delete,reenrich}, state, params, progress)`,
`wise_retry(doc_index, doc_id, values, attempts)`, `deadletters(file, path, count)`.

---

## 9. Reference: extensibility contracts

### 9.1 WISE (capture side `capture/plugins/wise.c`, server `wiseService/wiseService.js`)

- Bootstrap `GET /fields?ver=1`; lookups `POST /get?ver=2&hashes=<h1,h2>` body per item:
  `u8 type (0 ip,1 domain,2 md5,3 email,4 url,5 tuple,6 ja3,7 sha256 | 0x80|nameLen + name for custom)`,
  `u16 BE len`, value. Response: `u32 fieldsTS, u32 ver, [v2: char hash[32], u16 fieldCnt, defs…]`, then
  per item `u8 numOps, {u8 fieldIdx, u8 len(incl NUL), value}`.
- Values sourced from: ip.src/ip.dst/http.xffIp; http.host/dns.host/mailserver (validation & exclusions
  `wise.c:556-622`); http.md5/email.md5 (`md5;contentType`); email src/dst; http.uri (scheme stripped, query
  cut); tuple `firstPacketSec;protos;ip1;port1;ip2;port2` (opt-in); tls.ja3; sha256 (opt-in); custom
  `[wise-types]` (≤ 24, names ≤ 12 chars).
- Lookups at **pre-save**; final save waits on outstanding lookups; mid-save does not wait (results land in
  the next segment). Results applied as field ops with match-position remap (`[custom-fields-remap]`).
- WISE field definitions in replies create fields at runtime ⇒ write them to the `fields` index.
- Ark-Ingest: WISE holds the **document**, not the session (parked docs are small and spillable).

### 9.2 Rules YAML (`capture/rules.c`, `tests/rules.yaml`)

`when`: `sessionSetup`, `afterClassify`, `fieldSet`, `beforeMiddleSave`, `beforeFinalSave`,
`beforeBothSave` (`everyPacket` accepted but never run upstream). Match by `bpf` or `fields` (exact,
`startsWith`/`endsWith`/`contains`, int ranges, CIDR, `!field`). `ops` = field ops.

### 9.3 Field ops and pseudo-fields (`field.c:1639-1966`)

`_dontSaveSPI`, `_maxPacketsToSave` (tag `truncated-pcap`), `_minPacketsBeforeSavingSPI`,
`_dropBySrc|Dst|Session` (in Ark-Ingest: counted configured discards), `_dontCheckYara`, `_closeNow`,
`_flipSrcDst`, `_maxPackets`. Integer ops `=N`, `<N`/`min`, `>N`/`max`.

### 9.4 Field registry (`field.c`)

Types INT, INT_ARRAY, INT_ARRAY_UNIQUE, INT_HASH, INT_GHASH, STR, STR_ARRAY, STR_HASH, STR_GHASH, IP,
IP_GHASH, FLOAT, FLOAT_ARRAY, FLOAT_GHASH, OBJECT. Flags LINKED_SESSIONS, FORCE_UTF8, NODB, FAKE, DISABLED,
NOSAVE, CNT, ECS_CNT, IPPRE, DIFF_FROM_LAST. Text definitions (`kind:…;db:…;friendly:…;help:…;count:…;
category:…;transform:…;aliases:…;nolinked;noutf8;fake;shortcut`) map integer/seconds→INT_GHASH,
ip→IP_GHASH, float→FLOAT_GHASH, else STR_HASH. Internally key fields by expression; expose positions only
at WISE/Python boundaries (positions must be stable within a process run; Arkime assigns them in load
order: parsers alphabetically, plugins, custom-fields).

### 9.5 Parser framework (`capture/parsers.c`)

Classifiers per TCP/UDP/SCTP: offset patterns, 1-byte and 2-byte prefix tables, src/dst port tables,
SCTP PPID table; run on first payload per direction (UDP byte patterns skipped on port 53). ≤ 31 parsers
per session. Parser returns -1 (unregister) or bytes consumed. `parser_buf` per direction 1 KiB→8 KiB
(TLS 64 KiB) with del/skip (skip may extend into future bytes). Named-function hooks between parsers
(tls_process_*, dhcp_packet, …) and HTTP/SMTP plugin callbacks.

---

## 10. Reference: Python API 608 (must be reproduced exactly)

Stubs: `oracle/arkime/capture/parsers/stubs/{arkime,arkime_session,arkime_packet,types}.pyi`.
Tests: `oracle/arkime/tests/plugins/python*.py`, `tests/python.t`.

`arkime`: `field_define(expr, def)->int` (load time only), `field_get(expr)->int`,
`register_tcp_classifier(name, offset, bytes, cb)`, `register_udp_classifier`, `register_sctp_classifier`,
`register_sctp_protocol_classifier(name, ppid, cb)`, `register_port_classifier(name, port, kind, cb)`
(`kind` = OR of `PORT_{TCP,UDP,SCTP}_{SRC,DST}`), `register_pre_save(cb)`, `register_save(cb)`
(`cb(session, final)`), constants `VERSION`, `CONFIG_PREFIX`, `API_VERSION`, `PORT_*`.
Classifier callback: `cb(session, memoryview, len, which)` (SCTP: direction bit 0, stream id above).

`arkime_session`: `register_parser(s, cb)` with `cb(s, mv, len, which)->int` (-1 unregister, 0 continue,
>0 consumed); `register_parser_buf(s, cb)` with `cb(s, pb, mv, which)->int` + `parser_buf_del(pb, which, n)`,
`parser_buf_skip(pb, which, n)`; `add_tag`, `add_protocol`, `has_protocol`; `add_int(s, pos|expr, int)`,
`add_string(s, pos|expr, str)` → bool; `get(s, pos|expr)` → scalar/list/None incl. getter fields
(`ip.src`, `port.*`, `tcpflags.*`, `packets.*`, `databytes.*`, `communityId`, `dst.ip:port`);
`incref(s)`/`decref(s)` (delay final save); `set_attr(s, key, obj)`/`get_attr(s, key)` (global key namespace).

`arkime_packet`: `set_ethernet_cb(ethertype, cb)`, `set_ip_cb(proto, cb)` with
`cb(batch, packet, mv, len)->PacketRC`; `run_ethernet_cb`, `run_ip_cb`; `get(pkt, name)`/`set(pkt, name, int)`
for copied, direction, etherOffset, ipOffset, ipProtocol, mProtocol, outerEtherOffset, outerIpOffset,
outerv6, payloadLen, payloadOffset, pktlen, readerFilePos, readerPos, tunnel, v6, vlan, vni, wasfrag,
writerFileNum, writerFilePos; constants `DO_PROCESS, CORRUPT, UNKNOWN_ETHER, UNKNOWN_IP, DONT_PROCESS,
DONT_PROCESS_OR_FREE`.

Handles are opaque ints (upstream: raw pointers). Ark-Ingest uses opaque handle ids validated on every
call (no use-after-free from Python).

---

## 11. Configuration

- One config file (YAML or INI accepted; INI keys identical to Arkime where semantics match, so existing
  `config.ini` sections like `[custom-fields]`, `[wise-types]`, `[override-ips]` can be reused).
- Every option documented in code with its default (single source of truth); unknown keys are an error
  (with `--allow-unknown` for migration); `ark-cli config dump` prints the effective config.
- Arkime options that no longer exist (e.g. `maxPacketsInQueue`, `maxMemPercentage`, `maxStreams`,
  `enablePacketDedup`) are accepted with a warning explaining the replacement.

---

## 12. Open questions (with default assumptions — build with the default)

| # | Question | Default assumption |
|---|---|---|
| Q1 | Can you share the Python parsers and representative sample pcaps (incl. truncated and scan-heavy ones)? Which third-party Python packages do they import? | Pure-Python, stdlib only; `pythonMode=single` |
| Q2 | Existing data: is there already a field identifying the interface on today's docs (e.g. `node` per interface, a tag, `interfaceOps` field)? Needed to delete old data per interface. | `node` already differs per interface — else a one-time `_update_by_query` backfill job is added to Phase 9 |
| Q3 | Keep delivered pcaps forever as the packet store (in-place), or rewrite to compressed Arkime pcaps and allow deleting originals? | In-place for classic pcap; rewrite for pcapng/compressed/oversize |
| Q4 | Per-interface deletion frequency and acceptable latency (minutes? hours?) | Rare (weekly), hours acceptable ⇒ `shared` mode first |
| Q5 | Retention: who deletes old data today (`db.pl expire`, ILM, cron)? | Coordinator owns retention for pcaps + files docs; ES indices via existing ILM/`db.pl expire` in `shared` mode |
| Q6 | Delivery metadata: what do manifest messages look like today, and which bus (Kafka/NATS/SQS/RabbitMQ/HTTP)? | HTTP API first, Kafka consumer second |
| Q7 | Typical delivery delay per interface and acceptable time-to-searchable? | `streamMaxWait` learned, bounded [15 min, 26 h]; drafts off |
| Q8 | Shared filesystem type (NFS, CephFS, Lustre, …)? Affects inotify vs polling and write patterns. | NFS-like: polling scan every 30 s, no inotify reliance, fsync+rename for checkpoints |
| Q9 | ES version, cluster size, current shard count/size per day, and ingest headroom? | ES 8.x; ingest is the bottleneck; coordinator token bucket enabled |
| Q10 | Must the Arkime "Capture Stats" page remain useful with thousands of nodes, or can `dstats` be reduced? | `stats` always, `dstats` 60 s/600 s while active |
| Q11 | Is WISE in use, and is a WISE outage allowed to delay saving sessions (hold) or should sessions save immediately and be backfilled? | Hold up to 10 min, then save + backfill |
| Q12 | Same pcap delivered for two different interfaces (e.g. mirrored) — duplicate or legitimate? | Duplicate (`dupScope=global`) |
| Q13 | Will you upgrade to Arkime 7 (ClickHouse/Postgres metadata, db version 88) soon? | Stay on 6.x/ES contract; keep sink pluggable |

---

## 13. Risks

- **Parser parity effort** (≈26k lines of C parsers; dns/http/smtp/tls/quic are subtle). Mitigation:
  golden-driven waves, parallel agents per parser, fuzzing.
- **ES ingest capacity**, not parsing, will bound throughput; lossless back-pressure means backlog grows
  instead of data loss — must be visible (backlog-age alerts).
- **Shared FS performance** for many concurrent readers/writers; checkpoints and spill must not go through
  it in the hot path (spill is local; checkpoints only at boundaries).
- **Upstream drift** (Arkime 7 changes files/stats/sessions backends). Pin the oracle; re-run goldens on
  upgrade; keep the contract layer isolated (`ark-doc`, `ark-sink`).
- **Python extension modules** that are incompatible with sub-interpreters/free-threading; default single
  interpreter avoids that.
- **Draft documents** may double write load; measured before enabling.
- **Thousands of nodes** in the viewer (stats page, node lists) — test viewer UX with 3000 synthetic nodes
  in Phase 7.
