#!/bin/bash
# Usage: run-e2e.sh <prefix> <port> <report.json> <ingest-script> <pcap...>
# Full cycle: setup-prefix -> <ingest-script> <prefix> <pcaps> -> start viewer -> check.py -> stop viewer.
# Indices are kept (run cleanup-prefix.sh <prefix> afterwards) unless E2E_CLEANUP=1.
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
source "$DIR/common.sh"
PREFIX=${1:?usage}; PORT=${2:?usage}; OUT=${3:?usage}; INGEST=${4:?usage}; shift 4
check_prefix "$PREFIX"
if curl -s "$ES_URL/_cat/indices/${PREFIX}_*?h=index" | grep -q .; then
  echo "indices ${PREFIX}_* already exist; run cleanup-prefix.sh $PREFIX first" >&2; exit 1
fi
"$DIR/setup-prefix.sh" "$PREFIX" > "$RUN_DIR/setup-$PREFIX.log" 2>&1 || { echo "setup failed: $RUN_DIR/setup-$PREFIX.log" >&2; exit 1; }
"$INGEST" "$PREFIX" "$@" || exit 1
"$DIR/start-viewer.sh" "$PREFIX" "$PORT" || exit 1
python3 "$DIR/check.py" --viewer "http://127.0.0.1:$PORT" --es "$ES_URL" --prefix "$PREFIX" \
        --node "$E2E_NODE" --user "$E2E_USER" --password "$E2E_PASS" --out "$OUT"
rc=$?
"$DIR/stop-viewer.sh" "$PREFIX"
[ "${E2E_CLEANUP:-0}" = 1 ] && "$DIR/cleanup-prefix.sh" "$PREFIX"
exit $rc
