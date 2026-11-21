#!/bin/sh
# WISE parity. Usage: oracle/wise/gen.sh golden|ours [pcap-glob]   (needs oracle/wise/run-wise.sh start)
#   golden-base: same without wise.so -> oracle/wise-goldens-base (for oracle/delta.py)
#   golden: upstream capture + wise.so -> oracle/wise-goldens/<name>.raw ; ours -> out/wise/<name>.raw
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-$ROOT/target/release/ark-ingest}
PORT=${WISEPORT:-18081}
GLOB=${2:-*}
TMP=${TMPDIR:-/tmp}/ark-wise-$$
mkdir -p "$TMP"
sed -e "s#WISEPORT#$PORT#g" "$HERE/wise-capture.ini.in" > "$TMP/wise.ini"
case "$1" in
golden|golden-base)
  # upstream: ES mode (capture --tests disables wise.so) into the arkwiseg_ prefix (db.pl init first)
  OUT=$ROOT/oracle/wise-goldens
  if [ "$1" = golden-base ]; then OUT=$ROOT/oracle/wise-goldens-base; sed -i '/^plugins=/d' "$TMP/wise.ini"; fi
  printf '\n[default]\nprefix=arkwiseg\npcapDir=%s\n' "$TMP" >> "$TMP/wise.ini"
  cd "$ARKIME/tests"
  python3 "$HERE/es-golden.py" "$TMP/wise.ini" "$OUT" pcap/$GLOB.pcap
  rm -rf "$TMP"; exit 0 ;;
ours)   OUT=$ROOT/out/wise; CMD="$BIN" ;;
*) echo "usage: $0 golden|ours [glob]"; exit 2 ;;
esac
mkdir -p "$OUT"
cd "$ARKIME/tests"
for f in pcap/$GLOB.pcap; do
  b=$(basename "$f" .pcap)
  $CMD --tests -c "$TMP/wise.ini" -n test -r "$f" 2>"$OUT/$b.raw" >"$TMP/$b.log" || echo "FAILED: $b"
done
rm -rf "$TMP"
