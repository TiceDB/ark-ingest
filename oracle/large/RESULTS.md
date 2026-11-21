# Large-scale differential results (2026-11-21)

These runs compare upstream Arkime `capture` (`/home/ubuntu/arkime`, at da152a668) with ark-ingest
(master at a84889a, `cargo build --release -j1`).

- Config: `oracle/compare.ini`, `--tests -n test`.
- Comparison: `oracle/large/diff.py compare` (see README). Every session is matched by identity and
  compared field by field after the same normalisation as `oracle/compare.py`.

## Bottom line

ark-ingest is deterministic and produced the same sessions as upstream on every input below, with
one condition: upstream's own run-to-run nondeterminism (explained below) has to be switched off.
No ark-ingest bug was found.

| input | sessions (upstream / ours) | identical | notes |
|---|---|---|---|
| scan.pcap (500k pkts) | 500000 / 500000 | 500000 | |
| scan5.pcap (2.5M pkts) | 2500000 / 2500000 | 2500000 | upstream OOMs with the bench config (maxStreams=1.5M); compare.ini has maxStreams=1000 |
| bulk.pcap (456k pkts, 620 MB) | 48 / 48 | 48 | |
| mixed.pcap, `-o maxStreams=1500000` | 369164 / 369164 | 369164 | matches bench/ground-truth.json (369164) |
| mixed.pcap, compare.ini (maxStreams=1000) | 392898 / 392905 | 392891 | upstream is nondeterministic here, see A |
| mixed.pcap, `-o maxPackets=65535 -o maxPacketsInQueue=40000` | 392905 / 392905 | 392905 | eviction pressure, upstream throttle off |
| corpus mash (185 Ethernet files, 9813 pkts), compare.ini | 880 / 868 | 856 | upstream gives 877-883 across runs, see A |
| corpus mash, `-o maxPackets=65535` | 868 / 868 | 868 | upstream gives the same result in 3 of 3 repeat runs |
| corpus mash, all timeouts at maximum + `maxPackets=65535` | 939 / 939 | 939 | without maxPackets: upstream 976 / ours 939 |

### Split invariance (mixed.pcap split into 7 chunks)

- Cuts were at packets 101264, 151910, 316354, 679127, 828005 and 1123827, made with
  `split --seed 7`. The concatenated packet records are byte-identical to the original.
- `--ignore packetPos,fileId` removes those fields and drops `packetPos[0]` from the identity.

| comparison | result |
|---|---|
| ours unsplit vs ours 7 chunks (compare.ini) | 392905 / 392905, **identical** |
| upstream unsplit vs upstream 7 chunks, `-o maxStreams=1500000` | 369164 / 369164, identical |
| upstream unsplit vs ours 7 chunks, `-o maxPackets=65535 -o maxPacketsInQueue=40000` | 392905 / 392905, **identical** |
| upstream unsplit vs upstream 7 chunks (compare.ini) | 392897 / 392895: 2 different, 2 missing (upstream nondeterminism, A) |
| upstream 7 chunks vs ours 7 chunks (compare.ini) | 392896 / 392905: 9 different, 9 extra (A) |

In `--tests` mode, upstream with several `-r` files also behaves as one stream. `packetPos`
restarts at 24 in each file and `fileId` stays `[]`, and ours matches that byte for byte. This was
checked on a 3-way split of http-content-gzip.pcap.

## A. Explained difference: upstream skips `process_commands` when its packet queue is backed up

This is in upstream `capture/packet.c`, `arkime_packet_thread`:

```c
// Only process commands if the packetQ is less than 75% full or every 8 packets
if (likely(DLL_COUNT(packet_, &packetThreadData[thread].packetQ) < maxPackets75) || (++skipCount & 0x7) == 0)
    arkime_session_process_commands(thread);
```

- `maxPackets75 = config.maxPackets * 0.75`, which is 7500 by default. `maxPackets` is the
  per-session packet limit, reused here as a queue threshold.
- Reading offline, the reader runs ahead of the packet thread. Whether the queue is above 7500 at
  any given packet depends on thread timing. While it is, idle-timeouts, `maxStreams` evictions and
  mid-saves (at most 10, 10 and 50 per call) run only every 8th packet.
- ark-ingest runs `process_commands` before every packet (`engine.rs`). That is upstream's behaviour
  whenever the queue is not backed up.

The difference only shows when the per-call budgets matter:

- **`maxStreams` eviction** (compare.ini sets maxStreams=1000, so the TCP queue limit is 1250).
  - Upstream evicts the LRU head later. In the meantime that session may get another packet and
    escape eviction.
  - Example: mixed.pcap, tcp 10.1.56.50:63538 -> 93.184.216.136:80, firstPacket 1700000002402.
    - Upstream: one segment, 19 packets, lastPacket 1700000011487, 4 HTTP requests.
    - Ours: evicted after 15 packets (lastPacket 1700000007467, 3 requests), then a new session at
      1700000011466 with 4 packets.
    - All 7 mixed.pcap mismatches have this shape: ours has 7 extra sessions, and upstream's merged
      session differs in `length`, `lastPacket`, `*.packets`, `*.bytes`, `packetPos`, `tcpflags`,
      and for 1 session the `http.*` fields.
    - Affected flows (tcp to port 80): 10.1.30.101:56933, 10.1.56.50:63538, 10.1.28.77:56397,
      10.1.26.251:56059, 10.1.27.22:56086, 10.1.42.123:60027, 10.1.53.38:62758.
  - Upstream against itself, same input and config: 392898 vs 392895 sessions (5 different,
    4 missing, 1 extra).
- **Large time jumps** (the corpus mash).
  - Some corpus files span years: y2038-bgp.pcap, modbus.pcap, arkime_synthetic.pcap and others.
    At such a jump many sessions are due for close and for mid-save at once, and the order in which
    the 10/50 budgets are used decides how many (empty) segments a session gets.
  - Example with every timeout at its maximum: tcp 10.2.3.100:55003 -> 10.2.3.1:80, firstPacket
    1455334722012. Upstream writes segments 1, 2 and 3 (2 and 3 have 0 packets); ours writes
    segments 1 and 2. 37 sessions differ this way, all `<missing session>` with no field
    differences.
  - With compare.ini, upstream varies between 877 and 883 sessions across runs, while ours is
    always 868. The 6 `rootId` differences (upstream absent, ours SET) have the same cause: whether
    a mid-save happened before the close.

Setting `maxPackets=65535` puts the 75% threshold at 49151 packets, and `maxPacketsInQueue=40000`
stops the reader below that threshold. Upstream then calls `process_commands` on every packet,
just like ark-ingest. In that setting every comparison is identical, including 392905 / 392905 on
mixed.pcap under eviction pressure and on the split input.

Verdict: this is not an ark-ingest bug. Ours matches upstream's well-defined behaviour (the one
upstream itself shows when the queue is not backed up), and upstream's other outputs are timing
artefacts that do not repeat from run to run.

## Commands

```sh
D="python3 oracle/large/diff.py compare"
$D -r /home/ubuntu/bench-data/scan.pcap        # also scan5, bulk, mixed
$D -r mixed.pcap -o maxStreams=1500000
$D -r mixed.pcap --left upstream --right upstream
$D -r mixed.pcap -o maxPackets=65535 -o maxPacketsInQueue=40000
python3 oracle/large/diff.py mash mash.pcap /home/ubuntu/arkime/tests/pcap/*.pcap   # 185 files, 13 skipped
$D -r mash.pcap [-o maxPackets=65535]
python3 oracle/large/diff.py split /home/ubuntu/bench-data/mixed.pcap mixed-part --chunks 7 --seed 7
$D --left ours --right ours --left-r mixed.pcap --right-r mixed-part1.pcap ... --right-r mixed-part7.pcap --ignore packetPos,fileId
$D --left-r mixed.pcap --right-r mixed-part1.pcap ... --ignore packetPos,fileId -o maxPackets=65535 -o maxPacketsInQueue=40000
```

## Resources

On a 2-core machine shared with other jobs:

- Wall time: scan about 2.4 min, mixed about 3.8 min, scan5 about 7 min (both sides plus hashing).
- Peak RSS of diff.py: 165-193 MB for runs up to 2 x 500k sessions. Memory is O(sessions), holding
  a 12-byte key and a 16-byte hash per session.
- Raw `--tests` output: about 170 MB for scan, a few hundred MB for mixed.
