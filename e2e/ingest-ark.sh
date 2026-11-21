#!/bin/bash
# Usage: ingest-ark.sh <prefix> <pcap...>
# Same contract as ingest-arkime.sh, but ingests with ark-ingest.  ark-ingest has no CLI yet, so the
# command is a template: set ARK_INGEST_CMD, in which {config} {node} {prefix} {es} {pcapdir} and
# {pcaps} (space separated absolute paths) are substituted, e.g.
#   ARK_INGEST_CMD='/home/ubuntu/ark-ingest/target/release/ark-ingest -c {config} -n {node} {pcaps}'
# The config passed is the same capture.ini the upstream run uses (make_capture_config).
# ark-ingest must write the same ES docs (sessions3-*, files, stats, dstats, sequence, fields) with
# node={node}, and files docs whose `name` is a pcap the stock viewer can read (the original file
# in place, or a rewritten file under {pcapdir}).
set -euo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:?usage: ingest-ark.sh <prefix> <pcap...>}; shift
check_prefix "$PREFIX"
[ $# -gt 0 ] || { echo "no pcaps given" >&2; exit 1; }
: "${ARK_INGEST_CMD:?set ARK_INGEST_CMD (see header of $0)}"
CFG=$(make_capture_config "$PREFIX")
PCAPS=""
for f in "$@"; do PCAPS="$PCAPS $(realpath "$f")"; done
CMD=${ARK_INGEST_CMD//\{config\}/$CFG}
CMD=${CMD//\{node\}/$E2E_NODE}
CMD=${CMD//\{prefix\}/$PREFIX}
CMD=${CMD//\{es\}/$ES_URL}
CMD=${CMD//\{pcapdir\}/$RUN_DIR/$PREFIX/pcap}
CMD=${CMD//\{pcaps\}/${PCAPS# }}
LOG="$RUN_DIR/$PREFIX/ark-ingest.log"
echo "running: $CMD  (log $LOG)"
bash -c "$CMD" > "$LOG" 2>&1 || { echo "ark-ingest failed, see $LOG" >&2; tail -20 "$LOG" >&2; exit 1; }
show_counts "$PREFIX"
