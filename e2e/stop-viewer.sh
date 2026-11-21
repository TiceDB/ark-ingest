#!/bin/bash
# Usage: stop-viewer.sh <prefix>
set -uo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:?usage: stop-viewer.sh <prefix>}
PIDF="$RUN_DIR/$PREFIX/viewer.pid"
[ -f "$PIDF" ] || { echo "no pid file $PIDF"; exit 0; }
PID=$(cat "$PIDF")
if kill "$PID" 2>/dev/null; then
  for i in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 0.5; done
  kill -9 "$PID" 2>/dev/null || true
  echo "viewer $PID stopped"
fi
rm -f "$PIDF"
