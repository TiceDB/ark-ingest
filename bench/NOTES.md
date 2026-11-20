# Benchmark notes

## 2026-11-20 Arkime ES loss observation (scan.pcap, 500k one-packet flows, packetThreads=1)
- `capture --tests` on the file emits exactly 500,000 sessions (parser is complete).
- ES run 1: 483,884 docs indexed (16,116 = 3.2% lost), exit code 0, nothing logged at default level
  besides `_bulk ... 0/0 0ms 10000ms` timeout lines.
- ES run 2 (same file, same config): 500,000 docs indexed.
- Cause: bulk requests time out (10 s) against a busy single-node ES; capture retries `esMaxRetries` (2)
  times on response code 0, then drops the bulk (capture/http.c:433, db.c:408-426).
- Loss is silent and non-deterministic.
