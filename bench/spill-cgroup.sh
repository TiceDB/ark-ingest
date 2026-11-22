#!/bin/bash
# Spill throughput under a cgroup memory limit: before/after binaries on one pcap at several limits.
# Usage: bench/spill-cgroup.sh PCAP "LIMIT..." BIN...   e.g.
#   bench/spill-cgroup.sh ~/bench-data/mixed.pcap "4G 68M 34M" /path/old/ark-ingest target/release/ark-ingest
# Prints wall time, maxrss and the output digest per run (scripts/cgroup-run.sh; maxStreams raised so that
# memory, not the session cap, bounds the run).
set -e
cd "$(dirname "$0")/.."
PCAP=$1; LIMITS=$2; shift 2
OUT=${OUT:-/var/tmp/ark-spill-bench}
mkdir -p "$OUT"
for lim in $LIMITS; do
  for bin in "$@"; do
    echo "== $lim $bin"
    BIN=$bin scripts/cgroup-run.sh "$lim" "$OUT/run.raw" -c oracle/compare.ini -r "$PCAP" -o spillDir="$OUT" \
      -o maxStreams=1500000 | tail -2
    grep -o 'spill_writes=[0-9]*' "$OUT/run.raw.log" || true
  done
done
