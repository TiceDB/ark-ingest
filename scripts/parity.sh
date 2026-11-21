#!/bin/sh
# Run ark-ingest on every corpus pcap and compare with the Arkime goldens.
# Usage: scripts/parity.sh [compare.py args...]   (e.g. --show 5 --only aerospike)
set -e
cd "$(dirname "$0")/.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-target/release/ark-ingest}
OUT=out/parity
mkdir -p "$OUT"
[ -x "$BIN" ] || cargo build --release -j2
for f in "$ARKIME"/tests/pcap/*.pcap; do
  b=$(basename "$f" .pcap)
  "$BIN" --tests -c oracle/compare.ini -n test -r "$f" 2>"$OUT/$b.raw" >"$OUT/$b.log" || echo "FAILED: $b (exit $?)"
done
python3 oracle/compare.py oracle/goldens "$OUT" --json out/parity-summary.json "$@"
