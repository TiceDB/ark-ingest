#!/bin/bash
# Usage: start-viewer.sh <prefix> <port>
# Start the UNMODIFIED Arkime viewer for <prefix>_* indices on 127.0.0.1:<port> and wait until it answers.
set -euo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:?usage: start-viewer.sh <prefix> <port>}
PORT=${2:?usage: start-viewer.sh <prefix> <port>}
check_prefix "$PREFIX"
CFG=$(render_config "$PREFIX" "$PORT")
PIDF="$RUN_DIR/$PREFIX/viewer.pid"
LOG="$RUN_DIR/$PREFIX/viewer.log"

if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
  echo "viewer already running (pid $(cat "$PIDF")), stop it first" >&2; exit 1
fi
cd "$ARKIME_DIR/viewer"
nohup node viewer.js -c "$CFG" -n "$E2E_NODE" > "$LOG" 2>&1 &
echo $! > "$PIDF"
echo "viewer pid $(cat "$PIDF") port $PORT log $LOG"

for i in $(seq 1 180); do   # slow box: allow up to 3 minutes
  code=$(curl -s -o /dev/null -w '%{http_code}' --digest -u "$E2E_USER:$E2E_PASS" "http://127.0.0.1:$PORT/api/stats" || true)
  if [ "$code" = "200" ]; then echo "viewer ready after ${i}s"; exit 0; fi
  if ! kill -0 "$(cat "$PIDF")" 2>/dev/null; then echo "viewer died:" >&2; tail -30 "$LOG" >&2; exit 1; fi
  sleep 1
done
echo "viewer did not answer in time (last http code $code)" >&2; tail -30 "$LOG" >&2; exit 1
