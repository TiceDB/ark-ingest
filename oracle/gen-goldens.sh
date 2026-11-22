#!/bin/sh
# Regenerate Arkime oracle goldens: one raw --tests JSON per corpus pcap.
#   oracle/gen-goldens.sh [OUT_DIR]     default OUT_DIR: oracle/goldens
# Check reproducibility (CI oracle job): gen into a temp dir, then oracle/compare.py oracle/goldens TMP.
set -e
ARKIME=${ARKIME:-/home/ubuntu/arkime}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${1:-$HERE/goldens}"
OUT=$(cd "${1:-$HERE/goldens}" && pwd)
cd "$ARKIME/tests"
for f in pcap/*.pcap; do
  b=$(basename "$f" .pcap)
  ../capture/capture --tests -c "$HERE/compare.ini" -n test -r "$f" 2>"$OUT/$b.raw" >/dev/null
done
