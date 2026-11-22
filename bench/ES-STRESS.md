# Hostile Elasticsearch: document loss, upstream capture vs ark-ingest (2026-11-22)

Question: does any document get lost or duplicated when Elasticsearch misbehaves? The trigger was the 3.2% silent
upstream loss in bench/NOTES.md (2026-11-20). Answer: **ark-ingest lost and duplicated nothing in every scenario
(780,000 docs per scenario, ids identical to its clean run); upstream capture lost between 0.2% and 98% in 12 of
14 runs, always with exit code 0** — including on a healthy, idle ES (baseline scan: 43,817 / 44,174 lost in two
runs). One ark-ingest bug was found and fixed on the way (403 read-only blocks were dead-lettered, see below).

## Setup

| | |
|---|---|
| box | 2-core aarch64, 11 GB; the user's ES (:9200) and arkime-* containers kept running, untouched |
| upstream | /home/ubuntu/arkime/capture/capture, da152a668, `bench/conf/arkime-es.ini` (its defaults: `esMaxRetries` 2 on timeouts, no retry of item errors) |
| ark-ingest | branch es-stress (0ba0256 + harness), `cargo build --release`, `bench/conf/ours-es.ini` (defaults: retry transient errors forever, dead-letter only permanent 4xx, 4 bulks in flight, `esRequestTimeout` 120 s) |
| ES | temporary container `ark-stress-es`, elasticsearch 8.15.0, single node, 127.0.0.1:9311, security off, 1.5 GB heap / 2.5 GB limit (starved: 512 MB heap / 1 GB, `--cpus 0.5`, `thread_pool.write.size=1`, `thread_pool.write.queue_size=10`); a fresh container per scenario, removed afterwards |
| schema | `db.pl --prefix st<scen><tool><pcap> init` per run (separate index prefixes) |
| inputs | /home/ubuntu/bench-data scan.pcap (500k one-packet flows → 500,000 docs), mixed.pcap (→ 280,000 ES docs, RESULTS.md §1) |
| counting | after the tool exits and ES is healed: `_refresh`, `_count`, then a scroll over every `_id` of `<prefix>_sessions3-*` → indexed, unique ids, sha256 of the sorted ids |

Run: `bench/es-stress.sh [scenario...]` (driver `bench/es_stress.py`; raw rows `bench/es-stress-results.jsonl`,
logs, configs and dead-letter files under /home/ubuntu/bench-logs/es-stress/<scenario>-<tool>-<pcap>-<ts>/).

## Scenarios (fault timeline relative to the tool's start)

| scenario | fault |
|---|---|
| baseline | none (control) |
| starved | starved container (above) for the whole run: bulk 429 `es_rejected_execution_exception`, slow bulks |
| starved16 | same ES, ark-ingest with `-o esMaxInflightBulks=16`: its default 4 in-flight bulks never overflow the write queue of 10, so this forces 429s onto ark-ingest too |
| restart | `docker restart -t 5` at 12 s: connection refused / resets until ES is healthy again 25-46 s later |
| toxi | toxiproxy 2.9.0 (`ghcr.io/shopify/toxiproxy`, host network, :9312 → ES): latency 2000 ± 1000 ms on replies all run; `reset_peer` (timeout 500 ms, toxicity 0.3, both directions) 10-20 s; `timeout` toxic (blackhole, both directions) 25-45 s |
| watermark | at 8 s `cluster.routing.allocation.disk.watermark.{low,high,flood_stage}=1000tb` (`cluster.info.update.interval=10s`); ES puts `index.blocks.read_only_allow_delete` on every index 3-7 s later; 30 s after it appears the settings are reset and the block removed. ES 8 answers items with 429 `cluster_block_exception` |
| writeblock | `index.blocks.write=true` on the run's sessions indices from 8 s to 38 s: items 403 FORBIDDEN/8 `cluster_block_exception` — the same status ES 7 and OpenSearch use for the flood-stage block |
| mapping | ingest pipeline (`index.default_pipeline` via an order-1000 template) turns `source.port` into the string `conflict-<port>` when `source.port % 500 == 0`: those docs (scan 1,000, mixed 560) fail with 400 `document_parsing_exception`, a real mapping conflict |

## Results

| scenario | pcap | tool | expected | indexed | lost | dup | dead-lettered | exit | retries / bulk errors | same ids | wall s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | scan | upstream | 500,000 | 456,183 | 43,817 | 0 | 0 | 0 | 51 'Bulk issue' logs | n/a | 52.6 |
| baseline | scan | ark-ingest | 500,000 | 500,000 | 0 | 0 | 0 | 0 | 0 retries, 0 409 | yes | 42.4 |
| baseline | mixed | upstream | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 0 'Bulk issue' logs | n/a | 45.5 |
| baseline | mixed | ark-ingest | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 0 retries, 0 409 | yes | 43.2 |
| starved | scan | upstream | 500,000 | 10,399 | 489,601 | 0 | 0 | 0 | 597 'Bulk issue' logs | n/a | 30.0 |
| starved | scan | ark-ingest | 500,000 | 500,000 | 0 | 0 | 0 | 0 | 0 retries, 0 409 | yes | 149.8 |
| starved | mixed | upstream | 280,000 | 39,607 | 240,393 | 0 | 0 | 0 | 380 'Bulk issue' logs | n/a | 32.4 |
| starved | mixed | ark-ingest | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 0 retries, 0 409 | yes | 130.4 |
| starved16 | scan | ark-ingest | 500,000 | 500,000 | 0 | 0 | 0 | 0 | 911 retries, 0 409 | yes | 197.3 |
| starved16 | mixed | ark-ingest | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 795 retries, 0 409 | yes | 164.9 |
| restart | scan | upstream | 500,000 | 26,798 | 473,202 | 0 | 0 | 0 | 585 'Bulk issue' logs | n/a | 17.0 |
| restart | scan | ark-ingest | 500,000 | 500,000 | 0 | 0 | 0 | 0 | 29 retries, 0 409 | yes | 83.1 |
| restart | mixed | upstream | 280,000 | 28,744 | 251,256 | 0 | 0 | 0 | 404 'Bulk issue' logs | n/a | 32.6 |
| restart | mixed | ark-ingest | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 31 retries, 0 409 | yes | 90.3 |
| toxi | scan | upstream | 500,000 | 218,611 | 281,389 | 0 | 0 | 0 | 348 'Bulk issue' logs | n/a | 83.9 |
| toxi | scan | ark-ingest | 500,000 | 500,000 | 0 | 0 | 0 | 0 | 4 retries, 0 409 | yes | 428.8 |
| toxi | mixed | upstream | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 0 'Bulk issue' logs | n/a | 117.8 |
| toxi | mixed | ark-ingest | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 4 retries, 379 409 | yes | 419.1 |
| watermark | scan | upstream | 500,000 | 16,781 | 483,219 | 0 | 0 | 0 | 0 'Bulk issue' logs | n/a | 19.5 |
| watermark | scan | ark-ingest | 500,000 | 500,000 | 0 | 0 | 0 | 0 | 32 retries, 0 409 | yes | 91.3 |
| watermark | mixed | upstream | 280,000 | 41,868 | 238,132 | 0 | 0 | 0 | 0 'Bulk issue' logs | n/a | 28.1 |
| watermark | mixed | ark-ingest | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 32 retries, 0 409 | yes | 84.3 |
| mapping | scan | upstream | 500,000 | 421,751 | 78,249 | 0 | 0 | 0 | 92 'Bulk issue' logs | n/a | 58.4 |
| mapping | scan | ark-ingest | 500,000 | 499,000 | 1,000 (0 unaccounted) | 0 | 1,000 | 4 | 0 retries, 0 409 | yes | 54.0 |
| mapping | mixed | upstream | 280,000 | 279,440 | 560 | 0 | 0 | 0 | 0 'Bulk issue' logs | n/a | 53.8 |
| mapping | mixed | ark-ingest | 280,000 | 279,440 | 560 (0 unaccounted) | 0 | 560 | 4 | 0 retries, 0 409 | yes | 50.6 |
| writeblock | scan | upstream | 500,000 | 16,664 | 483,336 | 0 | 0 | 0 | 0 'Bulk issue' logs, 1176 FORBIDDEN | n/a | 19.4 |
| writeblock | scan | ark-ingest | 500,000 | 500,000 | 0 | 0 | 0 | 0 | 32 retries, 0 409 | yes | 91.3 |
| writeblock | mixed | upstream | 280,000 | 19,087 | 260,913 | 0 | 0 | 0 | 0 'Bulk issue' logs, 858 FORBIDDEN | n/a | 26.6 |
| writeblock | mixed | ark-ingest | 280,000 | 280,000 | 0 | 0 | 0 | 0 | 32 retries, 0 409 | yes | 84.0 |

Columns: *lost* = expected − unique ids in ES (for mapping: `(n unaccounted)` subtracts the docs in the dead-letter
file); *dup* = ids seen more than once across the sessions indices; *retries* = ark-ingest `--stats-json`
retry rounds and `create` answers 409 (a resend of a doc ES had already stored, e.g. the reply was lost: counted,
not duplicated); upstream: `Bulk issue` (whole-request failure) and `FORBIDDEN` log lines; *same ids* = ark-ingest's
sorted id set (plus dead-lettered ids) equals its baseline run's (ids are deterministic).

Findings

- **Upstream drops silently and exits 0 everywhere.** It retries a bulk only on response code 0 (no reply), twice,
  then frees it (http.c:433); a whole-request 429/5xx is logged once as `Bulk issue` and dropped; **item-level
  failures inside a 200 reply are not even logged** (db.c:407 only logs non-200 codes and the word FORBIDDEN): in
  *watermark* it lost 483,219 of 500,000 docs with zero log lines. In *restart* it finished 5 s after the restart,
  while ES was still down (95% lost). The baseline loss (43,817 / 44,174 on scan in two runs, all `Code: 0`) is the
  NOTES.md 2026-11-20 mechanism: bulk timeouts under its burst of concurrent bulks. *mapping*: the 560 conflicting
  mixed docs vanished without a trace.
- **ark-ingest: 0 lost, 0 duplicated, exit 0** in all transient scenarios, ids identical to the clean run. Resent
  docs that ES had already indexed came back as 409 and were counted as duplicates-avoided (toxi mixed: 379).
  *mapping*: exit 4, exactly the conflicting docs (1,000 / 560, all `400 document_parsing_exception`, full doc
  bodies) in the dead-letter file, none of them in ES, every other doc in ES, and ES ids ∪ dead-letter ids = the
  clean id set.
- **Bug found and fixed (0ba0256).** es-sink classified item status 403 as permanent, so a read-only block on ES 7 /
  OpenSearch (flood stage) or a write block on any version dead-lettered every doc sent while it lasted. With the
  pre-fix binary (dd16f2f) *writeblock* scan gave exit 4 and 11,133 docs (`403 cluster_block_exception`) in the
  dead-letter file — accounted for, not lost, but not delivered either. Now item 403 with type
  `cluster_block_exception` is retried like 429 (real-ES rerun above: 32 retries, 0 dead letters). Also changed: a
  200 bulk reply without one item per op (only possible from something between client and ES) is resent instead of
  assumed successful.
- **Cost of not losing:** ark-ingest waits for ES. Starved 130-150 s vs upstream's 30 s (which indexed 2-14%);
  restart +40 s; toxi ~420 s: with 2 s per reply and 4 bulks in flight throughput is ~2 bulks/s
  (`esMaxInflightBulks` raises it). The in-flight budget (64 MB) bounds client memory while it waits.

## Regression test without docker

`tests/es_chaos.rs` (part of `cargo test --release --workspace`, ~20 s): ark-ingest on a generated pcap (12,000
one-packet TCP flows, `dbBulkSize=500000` → ~20 bulks, `esRequestTimeout=5`) against an in-process fake ES.
Every other session `_bulk` gets one of: whole 429, whole 503, applied-then-timeout, connection closed before the
reply (applied and not applied), partial item failures (429 / 503 / 500 per item), 502 HTML from a proxy, applied
with a truncated 200 body; plus 1-3 s read-only window (item 429 `cluster_block_exception`, ES 8), 3-5 s (item 403,
ES 7 / OpenSearch), and a 503 on the first call of every other endpoint. Asserts: exit 0, no dead letters, the
fake's doc set equals a fault-free run's, each created exactly once in the same index, ok + 409 = built, 409 > 0,
and every fault kind was injected. Second test: the fake also rejects docs with `destination.port % 97 == 0`
(400 `document_parsing_exception`): exit 4, `documents were dead-lettered` on stderr, exactly those 120 docs in
the dead-letter file (status, error type, index, full body), none in the fake, landed ∪ dead-lettered = the clean set.
Before the fix the first test failed with 9,332 docs dead-lettered (403 window).
