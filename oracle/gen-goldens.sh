#!/bin/sh
# Regenerate Arkime oracle goldens: one raw --tests JSON per corpus pcap.
set -e
ARKIME=${ARKIME:-/home/ubuntu/arkime}
OUT=$(cd "$(dirname "$0")" && pwd)/goldens
mkdir -p "$OUT"
cd "$ARKIME/tests"
for f in pcap/*.pcap; do
  b=$(basename "$f" .pcap)
  ../capture/capture --tests -c "$OUT/../compare.ini" -n test -r "$f" 2>"$OUT/$b.raw" >/dev/null
done
