#!/bin/bash
# Usage: ingest-ark.sh <prefix> <pcap...>
# Same contract as ingest-arkime.sh, but ingests with ark-ingest (ES mode, in place).  The command is a
# template, ARK_INGEST_CMD, in which {config} {node} {prefix} {es} {pcapdir} {pcaps} (space separated
# absolute paths), {rpcaps} ("-r <abs> -r <abs> ...") and {statsjson} are substituted. Default:
#   ARK_INGEST_CMD='<repo>/target/release/ark-ingest -c {config} -n {node} --stats-json {statsjson} {rpcaps}'
# The config passed is the same capture.ini the upstream run uses (make_capture_config).
# ark-ingest must write the same ES docs (sessions3-*, files, stats, dstats, sequence, fields) with
# node={node}, and files docs whose `name` is a pcap the stock viewer can read (the original file
# in place, or a rewritten file under {pcapdir}).
set -euo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:?usage: ingest-ark.sh <prefix> <pcap...>}; shift
check_prefix "$PREFIX"
[ $# -gt 0 ] || { echo "no pcaps given" >&2; exit 1; }
ARK_INGEST_CMD=${ARK_INGEST_CMD:-"$E2E_DIR/../target/release/ark-ingest -c {config} -n {node} --stats-json {statsjson} {rpcaps}"}
CFG=$(make_capture_config "$PREFIX")
PCAPS=""; RPCAPS=""
for f in "$@"; do PCAPS="$PCAPS $(realpath "$f")"; RPCAPS="$RPCAPS -r $(realpath "$f")"; done
CMD=${ARK_INGEST_CMD//\{config\}/$CFG}
CMD=${CMD//\{node\}/$E2E_NODE}
CMD=${CMD//\{prefix\}/$PREFIX}
CMD=${CMD//\{es\}/$ES_URL}
CMD=${CMD//\{pcapdir\}/$RUN_DIR/$PREFIX/pcap}
CMD=${CMD//\{pcaps\}/${PCAPS# }}
CMD=${CMD//\{rpcaps\}/${RPCAPS# }}
CMD=${CMD//\{statsjson\}/$RUN_DIR/$PREFIX/ark-ingest-stats.json}
LOG="$RUN_DIR/$PREFIX/ark-ingest.log"
echo "running: $CMD  (log $LOG)"
bash -c "$CMD" > "$LOG" 2>&1 || { echo "ark-ingest failed, see $LOG" >&2; tail -20 "$LOG" >&2; exit 1; }
grep '^ark-ingest:' "$LOG" || true
show_counts "$PREFIX"
