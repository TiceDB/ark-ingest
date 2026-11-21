#!/bin/sh
# Run ark-ingest --tests on every corpus pcap into OUTDIR with extra options.
# Usage: scripts/corpus-run.sh OUTDIR [ark-ingest options...]   e.g. -o packetThreads=4 -o timeoutMode=exact
set -e
cd "$(dirname "$0")/.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-target/release/ark-ingest}
OUT=$1; shift
mkdir -p "$OUT"
for f in "$ARKIME"/tests/pcap/*.pcap; do
  b=$(basename "$f" .pcap)
  "$BIN" --tests -c oracle/compare.ini -n test "$@" -r "$f" 2>"$OUT/$b.raw" >"$OUT/$b.log" || echo "FAILED: $b (exit $?)"
done
