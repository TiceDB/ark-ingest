#!/bin/bash
# Usage: make-rewrite-inputs.sh <outdir>
# Inputs for the rewrite e2e (README "Rewrite mode"): a pcapng with two linktypes (adb.pcap LINKTYPE 228
# + nflog.pcap 239 -> one EPB stream, two IDBs) and a zstd-compressed copy of http-no-length.pcap.
# The upstream baseline ingests the three originals in place.
set -euo pipefail
source "$(dirname "$0")/common.sh"
OUT=${1:?usage: make-rewrite-inputs.sh <outdir>}
P=$ARKIME_DIR/tests/pcap
mkdir -p "$OUT"
python3 "$E2E_DIR/mkpcapng.py" "$OUT/adb-nflog.pcapng" "$P/adb.pcap" "$P/nflog.pcap"
zstd -q -f "$P/http-no-length.pcap" -o "$OUT/http-no-length.pcap.zst"
echo "$OUT/adb-nflog.pcapng $OUT/http-no-length.pcap.zst"
