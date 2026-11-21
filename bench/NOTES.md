# Benchmark notes

## 2026-11-20 Arkime ES loss observation (scan.pcap, 500k one-packet flows, packetThreads=1)
- `capture --tests` on the file emits exactly 500,000 sessions (parser is complete).
- ES run 1: 483,884 docs indexed (16,116 = 3.2% lost), exit code 0, nothing logged at default level
  besides `_bulk ... 0/0 0ms 10000ms` timeout lines.
- ES run 2 (same file, same config): 500,000 docs indexed.
- Cause: bulk requests time out (10 s) against a busy single-node ES; capture retries `esMaxRetries` (2)
  times on response code 0, then drops the bulk (capture/http.c:433, db.c:408-426).
- Loss is silent and non-deterministic.

## 2026-11-21 Ground truth (bench/ground-truth.json, upstream capture --tests)
- scan 500,000 sessions; mixed 369,164 sessions (178,328 mid-save segments); bulk 48 docs.
- scan5 (2.5M one-packet SYN flows): upstream capture was SIGKILLed (OOM) twice at ~927k open sessions,
  ~11 s in, on an 11 GB machine (ES + a compile job also running). No output at all was produced.

## 2026-11-21 Memory model and threads (perf-memory, 2-core box shared with other jobs; short runs)
Bytes per open session (scan.pcap, 500k one-packet SYN sessions, end of input before flush, `--mem-report`):

| | heap B/session | RSS B/session | peak RSS |
|---|---|---|---|
| before (6d79ac2) | 3390 | 3696 | 1.95 GB |
| after | 605 (88 B slot + 488 B body + 48 B field pointers + table) | 636 | 339 MB |

cgroup runs (`scripts/cgroup-run.sh LIMIT ...`, `MemoryMax=LIMIT MemorySwapMax=0`, budget default 80% of the
limit, spillDir on disk; `--tests` output written outside the cgroup; digest = doc count + sha256 of sorted docs
with @timestamp masked):

| run | limit | wall | maxrss (VmHWM, incl. mapped files) | spills | result |
|---|---|---|---|---|---|
| scan unconstrained | - | 4.5 s | 339 MB | 0 | 500000 docs, 07e7b364... |
| scan 50% | 170M | 13.2 s | 123 MB | 464k | identical, no OOM |
| scan 25% | 85M | 14.2 s | 90 MB (anon 66 MB) | 500k | identical, no OOM |
| mixed unconstrained | - | 13.0 s | 137 MB | 0 | 369164 docs, 75bded1a... |
| mixed 50% | 68M | 110 s | 59 MB | 556k | identical, no OOM |
| scan5 (--dryrun) | 2G | 42.7 s | 1.22 GB | 729k | 2,500,000 docs, balanced (upstream: OOM-killed) |

A first scan run at 170M was OOM-killed by page cache of the `--tests` output file in writeback (62 MB) charged
to the cgroup; spill writes are therefore written back and dropped from the cache every 4 MiB, and the test
script writes the output from outside the cgroup.

Threads (`--dryrun`, wall s for packetThreads 1/2/4, machine load ~2.5): mixed 12.7 / 14.1 / 10.2,
scan 4.5 / 4.1 / 3.6. The single read/decode/dispatch thread bounds scaling on this box. Sorted outputs are
identical for 1/2/4 shards (`timeoutMode=exact`): mixed 280000 docs fd8fed26..., corpus 198/198 files.

## 2026-11-21 Definitive benchmark (bench/RESULTS.md, results-final.jsonl/csv, run-final.sh)
- Dedicated bench-es (8.15.0, 2 GB heap), user's app containers stopped. No ES doc loss by either tool in 56 runs;
  the 3.2% upstream loss above did not reproduce without ES pressure.
- mixed.pcap ES-mode expectation is 280,000 docs, not 369,164: upstream db.c:664 skips sessions without packet
  positions unless --dryrun (89,164 empty trailing mid-save segments). ark-ingest applies the rule in --dryrun too.
- run-final.sh pitfall fixed before the final run: a helper's loop variable `t` clobbered the caller's thread count
  (bash dynamic scoping).

## 2026-11-21 ES gzip level (`compressESLevel`, default 6 = upstream zlib `Z_DEFAULT_COMPRESSION`)
Single runs, mixed.pcap ES mode, 1 thread, temporary ES 8.15 (1 GB heap) on the same 2-core box, 280,000 docs each,
448 MB of uncompressed NDJSON. Client CPU = user time of ark-ingest (parse-only run: ~12.2 s).

| level | bytes on the wire | vs upstream (53.1 MB) | client user CPU s | gzip CPU over level 1 |
|---|---|---|---|---|
| 1 (previous default) | 70.2 MB (15.7%) | +32% | 16.1 | - |
| 3 | 55.0 MB (12.3%) | +4% | 18.5 | +2.4 s |
| 6 (new default) | 51.9 MB (11.6%) | -2% | 21.1 | +5.0 s |

Trade-off: level 6 matches upstream's wire size (slightly smaller) for ~5 CPU-s per 450 MB of documents
(~11 ms per MB of raw NDJSON). Choose 1 when the client is CPU bound and the network is local; 3 gets most of the size
gain at half the CPU. Wall times (52-71 s) were dominated by ES indexing and are not comparable between runs.
