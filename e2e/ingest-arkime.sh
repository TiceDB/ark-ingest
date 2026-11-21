#!/bin/bash
# Usage: ingest-arkime.sh <prefix> <pcap...>
# Ingest pcaps with the UPSTREAM Arkime capture binary, in place (no --copy, files docs point at the
# original pcaps, locked=1), into <prefix>_* indices, so sessions/files/stats/dstats/sequence/fields
# are written exactly as in production.  Config: see make_capture_config in common.sh.
set -euo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:?usage: ingest-arkime.sh <prefix> <pcap...>}; shift
check_prefix "$PREFIX"
[ $# -gt 0 ] || { echo "no pcaps given" >&2; exit 1; }
CFG=$(make_capture_config "$PREFIX")

ARGS=()
for f in "$@"; do ARGS+=(-r "$(realpath "$f")"); done   # absolute names in the files index

LOG="$RUN_DIR/$PREFIX/capture.log"
echo "running upstream capture on $# pcap(s), config $CFG, log $LOG"
"$ARKIME_DIR/capture/capture" -c "$CFG" -n "$E2E_NODE" --flush "${ARGS[@]}" > "$LOG" 2>&1 || {
  echo "capture failed, see $LOG" >&2; tail -20 "$LOG" >&2; exit 1; }
show_counts "$PREFIX"
