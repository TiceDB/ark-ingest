# ark-ingest vs upstream Arkime capture — definitive benchmark (2026-11-21)

Raw data: `bench/results-final.jsonl` (one line per run), chart-friendly `bench/results-final.csv`.
Driver: `bench/run-final.sh` (phases dryrun, python, mem, es, es-mp), measurement: `bench/measure.py`,
tables: `bench/summarize.py`. Cells are **median (min–max)** over the repeats.

## Environment

| | |
|---|---|
| CPU / RAM | 2 × ARM Neoverse-N1 (OCI), 11.6 GB RAM, no swap, kernel 7.0.0-1015-oracle |
| upstream | arkime-capture 6.9.3-GIT, commit da152a668 (`capture --version`: last-commit6-2-gda152a668) |
| ark-ingest | master d455c84, `cargo build --release` (rustc 1.93.1) |
| Elasticsearch | dedicated container `bench-es`: elasticsearch 8.15.0, single node, heap 2 GB (`-Xms2g -Xmx2g`), container limit 3 GB, port 9201; prefixes `bencha_` (upstream) and `bencho_` (ours) initialised with `db.pl init` |
| other load | user's docker app containers (viewer, wise, cont3xt) stopped for the runs and restarted afterwards; the user's ES (:9200, idle) kept running; bench-es stopped during the parse-only / python / memory phases |
| inputs | /home/ubuntu/bench-data: scan.pcap (35 MB, 500k one-packet SYN flows), scan5.pcap (175 MB, 2.5M flows), mixed.pcap (481 MB, 1.16M pkts, tcp/udp/dns/http/tls), bulk.pcap (661 MB, 456k pkts, 48 large HTTP flows); all in page cache |

## Method

- Config: `bench/conf/arkime-es.ini` and `bench/conf/ours-es.ini` are identical except `prefix`; the driver only
  rewrites `packetThreads` and `elasticsearch`. Both: `dbBulkSize` default 1,000,000, `compressES` default true,
  `enablePacketLen=false`, `gapPacketPos=false` (plain packetPos, no gap encoding), maxStreams=1,500,000.
  Ours runs with its defaults: `idMode` deterministic + `create`, `timeoutMode=auto` (arkime with 1 thread,
  exact with 2).
- Implementation differences that the config does not equalise (documented, not changed):
  - gzip level: upstream zlib `Z_DEFAULT_COMPRESSION` (6), ours flate2 `Compression::fast()` (1) → ours sends
    ~33% more bytes on mixed (70.1 MB compressed of 449 MB raw vs upstream 53 MB).
  - concurrency: upstream `maxESConns` 20 / `maxESRequests` 500; ours 4 in-flight bulks, 64 MB in-flight budget.
  - flush: upstream `dbFlushTimeout` 5 s; ours flushes a partial bulk after 1 s.
  - failures: upstream retries a bulk `esMaxRetries`=2 times on connection errors, then drops it; ours retries
    with backoff and dead-letters (exit 4) instead of dropping.
  - op type: upstream `index` with its own ids; ours `create` with deterministic ids (409 = duplicate).
- Upstream `-o maxPackets=65535 -o maxPacketsInQueue=40000` (variant **mp**, oracle/large/RESULTS.md §A) was run
  for both tools (same options) in dryrun (3 repeats) and ES mode (1 repeat). With maxStreams=1.5M there is no
  eviction pressure, so it changes no doc counts except bulk.pcap (maxPackets=65535 → 8 docs instead of 48 mid-saves).
- Every run is wrapped in a transient systemd scope with `MemoryMax` (`MemorySwapMax=0`) so a runaway process
  cannot take the box down: 6 GB in the parse-only phase, 4 GB in the ES phase (bench-es holds ~2.5 GB),
  the stated limit in the memory phase. GNU time runs outside the scope: wall, user+sys CPU, peak RSS (VmHWM).
- ES metrics: container cgroup CPU (`usage_usec`) and eth0 rx bytes from tool start until ES is idle again
  (<5% of a core for 2 s) after the final refresh; node `_bulk` request delta; sessions index docs, primary
  store size, `index_time_in_millis`. Sessions indices are deleted by exact name and files/stats/dstats/sequence
  emptied before every ES run. Store size depends on when merges happen and is noisy.
- Expected doc counts. Ground truth (`bench/ground-truth.json`, upstream `--tests`): scan 500,000, mixed 369,164,
  bulk 48; scan5 2,500,000 (oracle/large, compare.ini). **ES mode saves fewer docs on mixed:** upstream db.c:664
  skips a session without packet positions unless `--dryrun` (`if (!config.dryRun && !session->filePosArray->len)`),
  i.e. the 89,164 empty trailing mid-save segments (0 packets) on mixed.pcap. Expected ES docs: mixed **280,000**
  (both tools index exactly that). ark-ingest applies the same rule in `--dryrun` (docs_built 280,000), upstream
  `--dryrun` still builds those 89,164 tiny extra docs; upstream dryrun does not report a count, so the docs
  column shows the `--tests` ground truth for upstream.
- Packets/s use the pcap packet counts (scan 500k, scan5 2.5M, mixed 1,160,884, bulk 456,252).

## 1. Parse only (`--dryrun`, no ES), 3 repeats

Default settings:

| workload | thr | tool | runs ok | wall s | CPU s (user+sys) | peak RSS MB | MB/s | kpkt/s | docs |
|---|---|---|---|---|---|---|---|---|---|
| scan | 1 | arkime | 3/3 | 9.1 (8.9–9.1) | 9.9 (9.7–9.9) | 3308 (3308–3310) | 3.9 (3.9–3.9) | 55.2 (55.0–56.0) | (--tests: 500000) |
| scan | 1 | ours | 3/3 | 4.4 (4.4–4.4) | 4.4 (4.4–4.4) | 339 (337–343) | 7.9 (7.9–7.9) | 113.0 (112.9–113.4) | 500000 |
| scan | 2 | arkime | 3/3 | 5.4 (5.4–5.4) | 9.9 (9.8–10.0) | 3310 (3310–3311) | 6.5 (6.5–6.5) | 92.6 (92.3–93.0) | (--tests: 500000) |
| scan | 2 | ours | 3/3 | 3.1 (3.0–3.1) | 5.7 (5.7–5.7) | 352 (351–353) | 11.4 (11.1–11.5) | 162.6 (159.1–164.3) | 500000 |
| scan5 | 1 | arkime | 0/3 (killed, rc 137) | 5.3 (5.2–5.4) | - | 6146 (6146–6146) at kill | - | - | - |
| scan5 | 1 | ours | 3/3 | 22.4 (22.3–22.6) | 22.4 (22.3–22.6) | 1233 (1233–1234) | 7.8 (7.8–7.8) | 111.6 (110.8–111.9) | 2500000 |
| scan5 | 2 | arkime | 0/3 (killed, rc 137) | 3.5 (3.5–3.8) | - | 6146 (6146–6146) at kill | - | - | - |
| scan5 | 2 | ours | 3/3 | 15.7 (15.5–15.8) | 29.3 (29.2–29.4) | 1242 (1237–1246) | 11.2 (11.1–11.3) | 159.7 (158.2–161.6) | 2500000 |
| mixed | 1 | arkime | 3/3 | 16.9 (16.9–17.2) | 20.9 (20.6–21.1) | 925 (922–925) | 28.4 (27.9–28.5) | 68.5 (67.4–68.9) | (--tests: 369164) |
| mixed | 1 | ours | 3/3 | 12.2 (12.2–12.3) | 12.2 (12.2–12.3) | 123 (119–127) | 39.3 (39.0–39.3) | 94.9 (94.1–94.9) | 280000 |
| mixed | 2 | arkime | 3/3 | 10.0 (10.0–10.2) | 19.1 (19.0–19.4) | 924 (922–928) | 47.9 (47.1–48.1) | 115.7 (113.8–116.3) | (--tests: 369164) |
| mixed | 2 | ours | 3/3 | 7.3 (7.2–7.7) | 14.1 (13.8–14.8) | 137 (134–142) | 65.5 (62.7–66.9) | 158.2 (151.3–161.5) | 280000 |
| bulk | 1 | arkime | 3/3 | 7.7 (7.3–7.7) | 3.9 (3.9–4.0) | 113 (107–130) | 85.5 (85.4–90.0) | 59.0 (58.9–62.1) | (--tests: 48) |
| bulk | 1 | ours | 3/3 | 2.4 (2.4–2.4) | 2.4 (2.4–2.4) | 18 (18–22) | 271.3 (270.0–272.5) | 187.2 (186.3–188.1) | 48 |
| bulk | 2 | arkime | 3/3 | 2.7 (2.7–2.7) | 4.9 (4.9–5.0) | 335 (335–337) | 242.9 (242.8–245.0) | 167.6 (167.5–169.1) | (--tests: 48) |
| bulk | 2 | ours | 3/3 | 2.3 (2.3–2.4) | 2.7 (2.7–2.8) | 25 (24–30) | 284.0 (281.0–285.8) | 196.0 (193.9–197.3) | 48 |

Variant mp (`-o maxPackets=65535 -o maxPacketsInQueue=40000`, both tools):

| workload | thr | tool | runs ok | wall s | CPU s (user+sys) | peak RSS MB | MB/s | kpkt/s | docs |
|---|---|---|---|---|---|---|---|---|---|
| scan | 1 | arkime | 3/3 | 8.9 (8.8–8.9) | 9.0 (8.8–9.1) | 3296 (3295–3296) | 3.9 (3.9–4.0) | 56.2 (56.1–57.1) | (--tests: 500000) |
| scan | 1 | ours | 3/3 | 4.4 (4.4–4.4) | 4.4 (4.4–4.4) | 339 (338–344) | 8.0 (7.9–8.0) | 113.8 (112.5–114.2) | 500000 |
| scan | 2 | arkime | 3/3 | 5.2 (5.2–5.2) | 9.6 (9.5–9.6) | 3298 (3297–3300) | 6.7 (6.7–6.7) | 95.7 (95.3–96.2) | (--tests: 500000) |
| scan | 2 | ours | 3/3 | 3.2 (3.1–3.4) | 5.7 (5.7–5.8) | 351 (350–352) | 10.9 (10.3–11.4) | 156.3 (146.8–163.5) | 500000 |
| scan5 | 1 | arkime | 0/3 (killed, rc 137) | 5.6 (5.5–5.6) | - | 6146 (6146–6146) at kill | - | - | - |
| scan5 | 1 | ours | 3/3 | 22.1 (22.0–22.5) | 22.1 (22.0–22.4) | 1234 (1232–1234) | 7.9 (7.8–7.9) | 113.0 (111.3–113.4) | 2500000 |
| scan5 | 2 | arkime | 0/3 (killed, rc 137) | 3.7 (3.6–3.7) | - | 6144 (6144–6146) at kill | - | - | - |
| scan5 | 2 | ours | 3/3 | 15.5 (15.5–15.8) | 29.2 (29.2–29.6) | 1242 (1241–1242) | 11.3 (11.1–11.3) | 161.2 (158.7–161.2) | 2500000 |
| mixed | 1 | arkime | 3/3 | 16.7 (16.4–16.7) | 17.7 (17.4–17.8) | 844 (842–845) | 28.8 (28.7–29.3) | 69.6 (69.3–70.8) | (--tests: 369164) |
| mixed | 1 | ours | 3/3 | 12.3 (12.0–12.4) | 12.3 (11.9–12.4) | 122 (120–127) | 39.1 (38.8–40.1) | 94.4 (93.8–96.9) | 280000 |
| mixed | 2 | arkime | 3/3 | 9.5 (9.5–9.6) | 17.9 (17.9–18.1) | 846 (845–846) | 50.7 (50.3–50.9) | 122.4 (121.4–122.8) | (--tests: 369164) |
| mixed | 2 | ours | 3/3 | 7.3 (7.2–7.4) | 14.0 (13.9–14.2) | 140 (131–149) | 65.9 (64.7–67.0) | 159.2 (156.3–161.7) | 280000 |
| bulk | 1 | arkime | 3/3 | 3.6 (3.6–3.6) | 4.1 (4.1–4.1) | 100 (100–100) | 181.1 (181.1–181.6) | 125.0 (125.0–125.3) | (--tests: 48) |
| bulk | 1 | ours | 3/3 | 2.4 (2.4–2.5) | 2.4 (2.4–2.5) | 19 (19–24) | 270.2 (267.8–270.7) | 186.5 (184.9–186.8) | 8 |
| bulk | 2 | arkime | 3/3 | 3.2 (3.2–3.3) | 4.1 (4.1–4.1) | 100 (100–101) | 204.6 (202.7–207.2) | 141.2 (139.9–143.0) | (--tests: 48) |
| bulk | 2 | ours | 3/3 | 2.3 (2.3–2.4) | 2.7 (2.7–2.8) | 26 (24–30) | 284.4 (279.3–286.9) | 196.3 (192.8–198.0) | 8 |

## 2. Elasticsearch mode, 3 repeats (mp: 1 repeat)

Default settings:

| workload | thr | tool | runs ok | wall s | CPU s | peak RSS MB | docs per run (expected) | ES CPU s | ES rx MB | store MB | index time s | bulk reqs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| scan | 1 | arkime | 3/3 | 44.9 (44.0–45.6) | 16.5 (16.3–16.8) | 3427 (3427–3433) | 500000, 500000, 500000 (500000) | 58.1 (57.4–63.3) | 52.9 (52.9–52.9) | 168.3 (168.2–169.0) | 59.3 (58.3–61.2) | 665 (664–676) |
| scan | 1 | ours | 3/3 | 37.9 (37.4–40.0) | 7.8 (7.7–8.1) | 491 (490–492) | 500000, 500000, 500000 (500000) | 57.0 (56.9–62.9) | 54.0 (54.0–54.0) | 110.8 (109.6–153.6) | 53.0 (52.2–55.6) | 628 (622–635) |
| scan | 2 | arkime | 3/3 | 44.6 (43.0–45.4) | 16.6 (16.5–16.6) | 3477 (3474–3483) | 500000, 500000, 500000 (500000) | 58.3 (58.3–64.3) | 53.0 (52.9–53.0) | 168.1 (162.5–168.1) | 60.8 (58.8–61.0) | 762 (756–765) |
| scan | 2 | ours | 3/3 | 37.7 (37.6–40.8) | 8.6 (8.6–8.6) | 539 (536–545) | 500000, 500000, 500000 (500000) | 58.4 (57.3–64.3) | 55.7 (55.6–55.7) | 156.8 (118.7–157.3) | 52.6 (51.9–55.9) | 741 (702–806) |
| scan5 | 1 | arkime | 0/3 | 15.2 (9.6–17.8) | 4.3 (4.3–4.4) | 4019 (4002–4030) | 0, 0, 0 (2500000) | 1.7 (0.9–1.9) | 0.0 | 0.0 | 0.0 | 9 |
| scan5 | 1 | ours | 3/3 | 192.9 (191.9–195.2) | 40.2 (40.0–40.2) | 1401 (1401–1402) | 2500000, 2500000, 2500000 (2500000) | 331.6 (329.3–339.6) | 263.3 (263.2–263.4) | 1231.9 (1168.1–2112.0) | 286.7 (284.8–289.6) | 3235 (3184–3250) |
| scan5 | 2 | arkime | 0/3 | 8.9 (5.0–14.8) | 4.5 (4.2–5.5) | 3992 (3985–4024) | 0, 0, 0 (2500000) | 0.3 (0.2–2.5) | 0.0 | 0.0 | 0.0 | 9 (8–9) |
| scan5 | 2 | ours | 3/3 | 199.9 (199.1–200.8) | 45.7 (45.6–46.1) | 1442 (1435–1444) | 2500000, 2500000, 2500000 (2500000) | 335.6 (335.1–339.5) | 266.5 (266.5–266.5) | 769.7 (732.9–769.7) | 286.4 (285.2–288.3) | 4330 (4279–4426) |
| mixed | 1 | arkime | 3/3 | 44.7 (44.5–45.4) | 28.6 (28.1–28.9) | 997 (988–1003) | 280000, 280000, 280000 (280000) | 53.0 (52.4–54.8) | 53.1 (53.1–53.1) | 187.5 (136.0–188.0) | 67.0 (66.5–67.4) | 523 (518–523) |
| mixed | 1 | ours | 3/3 | 39.9 (38.4–40.3) | 15.7 (15.3–15.7) | 256 (255–256) | 280000, 280000, 280000 (280000) | 52.6 (52.1–55.7) | 70.7 (70.6–70.7) | 189.6 (166.7–189.6) | 58.3 (55.8–58.7) | 573 (567–581) |
| mixed | 2 | arkime | 3/3 | 42.9 (42.8–43.6) | 24.5 (24.4–25.5) | 1038 (1020–1043) | 280000, 280000, 280000 (280000) | 53.5 (52.1–54.6) | 53.3 (53.3–53.4) | 187.7 (162.9–188.1) | 62.9 (62.8–65.7) | 539 (535–544) |
| mixed | 2 | ours | 3/3 | 39.5 (39.1–39.5) | 17.7 (17.6–17.8) | 299 (298–301) | 280000, 280000, 280000 (280000) | 52.2 (51.6–53.4) | 68.7 (68.6–68.7) | 182.1 (163.8–182.4) | 58.0 (57.9–58.8) | 598 (582–620) |
| bulk | 1 | arkime | 3/3 | 7.9 (7.9–8.1) | 4.4 (4.4–4.4) | 114 (108–129) | 48, 48, 48 (48) | 0.8 (0.7–1.4) | 1.7 | 5.0 (5.0–5.0) | 0.2 (0.2–0.2) | 20 |
| bulk | 1 | ours | 3/3 | 2.8 (2.7–2.8) | 2.5 (2.5–2.6) | 41 (40–41) | 48, 48, 48 (48) | 0.8 (0.8–0.9) | 1.7 | 5.0 (5.0–5.0) | 0.2 (0.2–0.2) | 15 |
| bulk | 2 | arkime | 3/3 | 3.7 (3.6–3.7) | 5.3 (5.3–5.4) | 342 (341–342) | 48, 48, 48 (48) | 0.8 (0.7–0.9) | 1.7 | 5.0 (1.7–5.0) | 0.3 (0.3–0.3) | 18 |
| bulk | 2 | ours | 3/3 | 2.7 (2.7–2.7) | 2.8 (2.8–2.8) | 47 (46–48) | 48, 48, 48 (48) | 0.7 (0.7–1.0) | 1.7 | 5.0 (0.7–5.0) | 0.2 (0.2–0.3) | 15 |

Variant mp:

| workload | thr | tool | runs ok | wall s | CPU s | peak RSS MB | docs per run (expected) | ES CPU s | ES rx MB | store MB | index time s | bulk reqs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| scan | 1 | arkime | 1/1 | 44.3 | 15.7 | 3430 | 500000 (500000) | 57.6 | 52.9 | 167.3 | 59.8 | 677 |
| scan | 1 | ours | 1/1 | 38.7 | 7.9 | 491 | 500000 (500000) | 57.3 | 54.0 | 152.7 | 53.7 | 628 |
| scan | 2 | arkime | 1/1 | 43.1 | 16.0 | 3441 | 500000 (500000) | 58.1 | 53.0 | 168.6 | 58.6 | 768 |
| scan | 2 | ours | 1/1 | 38.0 | 8.6 | 563 | 500000 (500000) | 58.4 | 55.7 | 114.1 | 52.5 | 731 |
| scan5 | 1 | arkime | 0/1 | 29.9 | 4.3 | 3987 | 0 (2500000) | 1.9 | 0.0 | 0.0 | 0.0 | 9 |
| scan5 | 1 | ours | 1/1 | 197.1 | 40.1 | 1401 | 2500000 (2500000) | 333.0 | 263.4 | 1656.1 | 291.3 | 3267 |
| scan5 | 2 | arkime | 0/1 | 5.6 | 4.4 | 4024 | 0 (2500000) | 0.2 | 0.0 | 0.0 | 0.0 | 9 |
| scan5 | 2 | ours | 1/1 | 202.2 | 45.5 | 1438 | 2500000 (2500000) | 338.4 | 266.4 | 768.5 | 289.9 | 4329 |
| mixed | 1 | arkime | 1/1 | 43.8 | 23.3 | 914 | 280000 (280000) | 53.5 | 53.1 | 187.7 | 65.3 | 519 |
| mixed | 1 | ours | 1/1 | 38.5 | 15.9 | 257 | 280000 (280000) | 52.5 | 70.6 | 189.5 | 56.6 | 557 |
| mixed | 2 | arkime | 1/1 | 42.2 | 23.9 | 928 | 280000 (280000) | 53.0 | 53.3 | 150.6 | 63.5 | 546 |
| mixed | 2 | ours | 1/1 | 40.4 | 18.1 | 300 | 280000 (280000) | 53.5 | 68.7 | 182.0 | 60.0 | 614 |
| bulk | 1 | arkime | 1/1 | 8.5 | 4.4 | 98 | 8 (n/a) | 0.8 | 1.7 | 4.8 | 0.2 | 22 |
| bulk | 1 | ours | 1/1 | 2.8 | 2.5 | 43 | 8 (n/a) | 0.5 | 1.7 | 4.7 | 0.2 | 14 |
| bulk | 2 | arkime | 1/1 | 3.7 | 4.6 | 105 | 8 (n/a) | 0.7 | 1.7 | 4.8 | 0.2 | 19 |
| bulk | 2 | ours | 1/1 | 2.7 | 2.8 | 48 | 8 (n/a) | 0.6 | 1.7 | 4.9 | 0.2 | 14 |

One additional upstream scan t1 run (rep 2) died after 6.6 s with 0 docs because `sudo` (sudo-rs, used to start the
systemd scope) segfaulted (crash report /var/crash/_usr_lib_cargo_bin_sudo.1001.crash). It is a harness failure, kept
in the jsonl with an `excluded` note, and was replaced by a rerun (44.9 s, 500,000 docs).

## 3. Memory-limited (`systemd-run --scope -p MemoryMax=X -p MemorySwapMax=0`, `--dryrun`, 1 thread), 2 repeats

| workload | limit | tool | result per run | wall s | peak RSS MB | docs |
|---|---|---|---|---|---|---|
| scan5 | 2G | arkime | killed (rc 137), killed (rc 137) | 1.7 (1.7–1.8) | 2059 (2059–2060) | none |
| scan5 | 2G | ours | ok, ok | 36.9 (36.2–37.7) | 1182 (1169–1194) | 2500000 |
| scan5 | 1G | arkime | killed (rc 137), killed (rc 137) | 0.9 (0.9–0.9) | 1038 | none |
| scan5 | 1G | ours | ok, ok | 58.5 (57.9–59.0) | 622 (621–623) | 2500000 |
| scan5 | 512M | arkime | killed (rc 137), killed (rc 137) | 0.5 (0.5–0.5) | 526 | none |
| scan5 | 512M | ours | ok, ok | 69.6 (68.6–70.5) | 337 (336–337) | 2500000 |
| mixed | 2G | arkime | ok, ok | 16.5 (16.5–16.5) | 922 (922–922) | completed (= ground truth) |
| mixed | 2G | ours | ok, ok | 11.9 (11.9–12.0) | 120 (119–120) | 280000 |
| mixed | 1G | arkime | ok, ok | 16.7 (16.1–17.2) | 922 (922–923) | completed (= ground truth) |
| mixed | 1G | ours | ok, ok | 12.1 (12.0–12.2) | 120 (119–120) | 280000 |
| mixed | 512M | arkime | killed (rc 137), killed (rc 137) | 3.2 (3.2–3.3) | 527 (527–527) | none |
| mixed | 512M | ours | ok, ok | 12.1 (12.0–12.1) | 120 | 280000 |

ark-ingest uses its default `memoryBudget` (80% of the cgroup limit) and spills sessions to /var/tmp. For upstream a
completed mixed run builds the same docs as the ground truth (no eviction at maxStreams=1.5M; upstream dryrun
does not print a count).

## 4. Python overhead (mixed, `--dryrun`, 1 thread, 3 repeats)

Classifier `bench/py/benchget.py`: `register_tcp_classifier(..., b"GET ", cb)` that adds one tag
(`-o disablePython=false -o pluginsDir=bench/py -o plugins=benchget.py`). Both tools ship with `disablePython=true`
by default; the same script runs unchanged on both.

| tool | python | runs ok | wall s | CPU s | peak RSS MB |
|---|---|---|---|---|---|
| arkime | off | 3/3 | 16.4 (16.2–17.2) | 20.2 (20.0–21.1) | 921 (921–922) |
| arkime | on (benchget.py) | 3/3 | 16.7 (16.6–16.8) | 20.8 (20.4–20.8) | 935 (935–935) |
| ours | off | 3/3 | 12.3 (12.2–12.5) | 12.3 (12.2–12.5) | 120 (120–120) |
| ours | on (benchget.py) | 3/3 | 12.5 (12.4–12.7) | 12.5 (12.5–12.7) | 128 (127–128) |

## 4b. pythonMode throughput with a CPU-heavy parser (mixed, `--dryrun`, one run each, 2026-11-22)

Script `bench/py/benchcpu.py`: per-session parser on TCP sessions starting with `GET `/`HTTP`/TLS that FNV-hashes up
to 1 KB of every chunk byte by byte in pure Python, plus a pre-save hook doing fixed work for every session.
GIL build = Ubuntu's libpython3.14 (3.14.4, distro build); free-threaded build = CPython 3.14.4t built from the
Ubuntu source with `--disable-gil` (plain `-O3`, no PGO/LTO), docs/DEPLOY.md §2. **The box was shared with two other
agents' builds/tests (load average 3.4–8.3 on 2 cores), so wall times are inflated and noisy; CPU seconds per
callback are the comparable number.** With 2 shards `timeoutMode=auto` is `exact` (fewer mid-saves), hence fewer
callbacks.

| build | mode | packetThreads | callbacks | wall s | user CPU s | CPU ms / callback | peak RSS MB |
|---|---|---|---|---|---|---|---|
| GIL | single | 1 | 930,055 | 494 | 293.6 | 0.316 | 136 |
| GIL | per-shard | 2 | 840,891 | 188 | 237.7 | 0.283 | 148 |
| free-threaded | single | 1 | 930,055 | 656 | 355.6 | 0.382 | 130 |
| free-threaded | free-threaded | 1 | 930,055 | 418 | 343.9 | 0.370 | 135 |
| free-threaded | free-threaded | 2 | 840,891 | 286 | 271.4 | 0.323 | 141 |
| free-threaded, before the fix below | free-threaded | 2 | 840,891 | 328 | 538.3 | 0.640 | 146 |

An earlier, less loaded round (load ~2.5) gave GIL single 317.5 s and per-shard t2 119.6 s wall.
- The free-threaded interpreter costs ~15–20% more CPU per callback than the distro GIL build (no PGO/LTO and the
  free-threading overhead), so on 2 cores it only beats `single` by its parallelism and stays behind
  `per-shard` (separate GILs: same parallelism, cheaper interpreter). Its advantage is shared module state
  across shards (one interpreter), not speed.
- Fixed: scripts were compiled with `builtins.compile()`, which on a free-threaded build leaves code constants
  mortal; both threads then contended on the atomic refcounts of the same int constants (perf: 23% in
  `__aarch64_ldadd8_acq_rel` from `_Py_NewRef`), 2 threads burning 2x the CPU of one. Now compiled with
  `Py_CompileStringExFlags` (constants immortalized): 2 threads use the same CPU as one (300k-packet slice:
  64.4 s vs 64.2 s user).
- `heap_bytes` is ~0.1 MB in free-threaded builds: only the RAW domain is counted (mimalloc heaps are not
  hookable, DEVIATIONS.md).

## 5. Correctness checks

- Corpus parity (`scripts/parity.sh`, all 198 upstream test pcaps vs upstream goldens): 905/905 sessions identical,
  0 missing, 0 extra, 198/198 files identical, 54,176/54,176 field values (100.00%).
- e2e with the stock viewer (`e2e/run-e2e.sh`, ours on the 10 baseline pcaps into bench-es, prefix `benche2eo`,
  then `compare-reports.py baselines/upstream-sample10.json`): 19/19 sessions matched, **0 hard, 0 soft
  differences**, all viewer checks pass (sessions, SPI, pcap, raw src).
- ES doc counts: every completed run of either tool indexed exactly the expected number of docs (table 2).

## Findings

- **Parse speed.** ark-ingest is 1.4–3.2× faster single-threaded (scan 4.4 vs 9.1 s, mixed 12.2 vs 16.9 s,
  bulk 2.4 vs 7.7 s) and uses 44–62% of upstream's CPU seconds. With 2 threads the gap narrows: scan 3.1 vs 5.4 s,
  mixed 7.3 vs 10.0 s, bulk 2.3 vs 2.7 s. Upstream gains more from the second thread (scan 1.68× vs ours 1.42×;
  mixed 1.69× vs 1.67×; bulk: ours is already at ~280 MB/s and gains almost nothing). Ours' CPU grows more with
  2 threads (scan 4.4 → 5.7 s, mixed 12.2 → 14.1 s), upstream's stays flat or drops.
- **Memory.** Upstream peak RSS is ~10× ours: scan 3.3 GB vs 0.34 GB, mixed 0.92 GB vs 0.12 GB, bulk (t2)
  335 MB vs 25 MB. Upstream cannot process scan5 at all on this box: killed at the 6 GB cap after 3.5–5.6 s in every
  dryrun run and at 4 GB in every ES run (one of those was a global OOM kill at 20:16 because the 4 GB cap exceeded
  free memory with bench-es running; the kernel picked capture, nothing else was affected). Ours processes scan5
  in 22.4 s (t1) / 15.7 s (t2) at 1.23 GB, and still completes it under 2 GB / 1 GB / 512 MB limits by spilling
  (37 / 58 / 70 s, all 2,500,000 docs). On mixed upstream completes at 2 GB and 1 GB (922 MB peak) and is killed at
  512 MB; ours needs 120 MB.
- **Elasticsearch mode is ES-bound for both.** Wall time is set by indexing in the 2 GB-heap ES: scan 37.9 vs 44.9 s,
  mixed 39.9 vs 44.7 s (ours 11–16% faster), scan5 ~193–200 s for ours (upstream OOM). bulk (48 huge sessions) is
  parse-bound: 2.8 vs 7.9 s. ES CPU is the same within noise (scan ~57–58 s, mixed ~52–53 s); ES indexing time
  is a little lower for ours (scan 53 vs 59 s, mixed 58 vs 63–67 s). Client CPU is about half of upstream's
  (scan 7.8 vs 16.5 s, mixed 15.7 vs 28.6 s), and client RSS 3.4 GB → 0.5 GB on scan.
- **Where ark-ingest is worse:** it sends more bytes to ES — mixed 70.7 vs 53.1 MB (+33%), scan 54.0 vs 52.9 MB
  (+2%) — because it gzips with level 1 instead of zlib's default 6; it issues somewhat more bulk requests on mixed
  (573 vs 523; on scan it issues fewer, 628 vs 665); its 2-thread scaling on scan is lower than upstream's; and it prints a cosmetic
  `WARNING - ES client still referenced at exit` at the end of ES runs.
- **Data completeness.** No doc loss by either tool in this run: all 24 completed upstream ES runs and all 32 ours
  ES runs indexed exactly the expected docs (scan 500,000, mixed 280,000, bulk 48 / 8 with mp; ours scan5
  2,500,000). The 3.2% silent upstream loss recorded in NOTES.md (2026-11-20) happened against the user's busy
  1 GB-heap ES; it did not reproduce against the dedicated 2 GB-heap ES (no `_bulk` timeouts in the logs). Upstream's
  only failures here are scan5 OOM kills, which produce no docs at all. Ours reported 0 retries, 0 duplicates,
  0 dead letters and a balanced packet accounting in every run.
- **Python.** The trivial classifier costs ours +0.2 s wall (+1.6%) and +8 MB RSS on mixed; upstream +0.3 s
  (+1.8%) and +14 MB.
- **Variant mp** (upstream throttle off) changes nothing material at maxStreams=1.5M except bulk.pcap, where
  upstream t1 drops from 7.7 s to 3.6 s (dryrun) and both tools emit 8 docs instead of 48.

## 7. Hostile Elasticsearch (bench/ES-STRESS.md, 2026-11-22)
`bench/es-stress.sh`: scan + mixed into a temporary ES 8.15 under baseline, starved (512 MB heap, 0.5 CPU, write
queue 10), docker restart mid-ingest, toxiproxy (2 s latency, connection resets, 20 s blackhole), forced disk
flood-stage block, index write block (403), and mapping conflicts. ark-ingest: 0 lost, 0 duplicated, exit 0 in every
transient scenario, ids identical to its clean run; mapping conflicts → exit 4 with exactly the rejected docs
(1,000 / 560) in the dead-letter file. Upstream: exit 0 in every run, silent loss in 12 of 14 (starved 98% / 86%,
restart 95% / 90%, flood stage 97% / 85% with no log line at all, baseline scan 8.8% on a healthy ES). Fixed on the
way: es-sink dead-lettered docs hitting a 403 read-only/write block (ES 7 / OpenSearch flood stage); now retried.
Regression guard without docker: `tests/es_chaos.rs` (fake ES injecting 429/503/502, timeouts, resets, partial
item failures, garbage replies, read-only blocks; mapping errors → exit 4 + dead letters checked).
