#!/bin/sh
# Rules / field-ops parity. Usage: oracle/rules/gen.sh golden|ours [pcap-glob]
#   golden: run upstream Arkime capture -> oracle/rules-goldens/<name>.raw
#   ours:   run ark-ingest               -> out/rules/<name>.raw
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-$ROOT/target/release/ark-ingest}
GLOB=${2:-*}
TMP=${TMPDIR:-/tmp}/ark-rules-$$
mkdir -p "$TMP"
sed -e "s#RULESDIR#$HERE#g" "$HERE/rules.ini.in" > "$TMP/rules.ini"
EXTRA="-t extratag1 -t extratag2 --op rule.int=42 --op sample.md5=OpValue"
case "$1" in
golden) OUT=$ROOT/oracle/rules-goldens; CMD="$ARKIME/capture/capture" ;;
ours)   OUT=$ROOT/out/rules; CMD="$BIN" ;;
*) echo "usage: $0 golden|ours [glob]"; exit 2 ;;
esac
mkdir -p "$OUT"
cd "$ARKIME/tests"
for f in pcap/$GLOB.pcap; do
  b=$(basename "$f" .pcap)
  $CMD --tests -c "$TMP/rules.ini" -n test $EXTRA -r "$f" 2>"$OUT/$b.raw" >"$OUT/$b.log" || echo "FAILED: $b"
done
rm -rf "$TMP"
