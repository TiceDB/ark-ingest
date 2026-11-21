#!/bin/bash
# Run ark-ingest --tests inside a memory-limited cgroup scope; the --tests output is written by a
# process OUTSIDE the cgroup (so its page cache is not charged to the run) and digested.
# Usage: scripts/cgroup-run.sh LIMIT OUTFILE [ark-ingest args...]   e.g. 85M /data/scan-25.raw -r scan.pcap
set -e
cd "$(dirname "$0")/.."
LIMIT=$1; OUT=$2; shift 2
BIN=${BIN:-target/release/ark-ingest}
TIMEF=$OUT.time
sudo systemd-run --scope -q -p MemoryMax=$LIMIT -p MemorySwapMax=0 --uid=$(id -u) --gid=$(id -g) -E HOME=$HOME \
  /usr/bin/time -o "$TIMEF" -f '%e s maxrss=%M KB rc=%x' "$BIN" --tests --mem-report "$@" 2> >(cat > "$OUT") | tee "$OUT.log" | cut -c1-2000
wait
cat "$TIMEF" 2>/dev/null || echo "no time output (killed?)"
scripts/rawcmp.py --digest "$OUT" --sorted
