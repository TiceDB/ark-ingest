#!/bin/sh
# Arkime 7 parity: ark-ingest with the arkime7 profile (arkimeVersion=7) on every corpus pcap against
# the dev7 capture goldens (oracle/arkime7-goldens, made by oracle/arkime7/gen-goldens.sh).
#   run.sh [compare.py args...]   Skipped (exit 0, "SKIPPED") when the goldens are absent.
set -e
cd "$(dirname "$0")/../.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-target/release/ark-ingest}
GOLD=oracle/arkime7-goldens
if [ ! -d "$GOLD" ] || [ -z "$(ls "$GOLD"/*.raw 2>/dev/null)" ]; then
  echo "SKIPPED - no Arkime 7 goldens in $GOLD (run oracle/arkime7/gen-goldens.sh with a dev7 build)"
  exit 0
fi
OUT=out/arkime7
mkdir -p "$OUT"
for g in "$GOLD"/*.raw; do
  b=$(basename "$g" .raw)
  f="$ARKIME/tests/pcap/$b.pcap"
  [ -f "oracle/arkime7/pcap/$b.pcap" ] && f="oracle/arkime7/pcap/$b.pcap"
  "$BIN" --tests -c oracle/compare.ini -o arkimeVersion=7 -n test -r "$f" 2>"$OUT/$b.raw" >"$OUT/$b.log" || echo "FAILED: $b (exit $?)"
done
python3 oracle/compare.py "$GOLD" "$OUT" --json out/arkime7-summary.json "$@"
