#!/bin/sh
# Start / stop the stock Arkime WISE server (wiseService.js) with the parity-test sources.
# Usage: oracle/wise/run-wise.sh start|stop [port]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ARKIME=${ARKIME:-/home/ubuntu/arkime}
NODE=${NODE:-/home/ubuntu/node22/bin/node}
PORT=${2:-18081}
RUN=${WISE_RUN_DIR:-/tmp/ark-wise-$PORT}
case "$1" in
start)
  mkdir -p "$RUN"
  sed -e "s#DATA/#$HERE/data/#" -e "s#^port=.*#port=$PORT#" "$HERE/wise.ini" > "$RUN/wise.ini"
  (cd "$ARKIME/wiseService" && nohup "$NODE" wiseService.js -c "$RUN/wise.ini" > "$RUN/wise.log" 2>&1 & echo $! > "$RUN/pid")
  for i in $(seq 1 60); do
    if curl -sf "http://127.0.0.1:$PORT/fields?ver=1" -o /dev/null; then echo "WISE up on $PORT (pid $(cat "$RUN/pid"))"; exit 0; fi
    sleep 0.5
  done
  echo "WISE failed to start, see $RUN/wise.log"; cat "$RUN/wise.log"; exit 1
  ;;
stop)
  [ -f "$RUN/pid" ] && kill "$(cat "$RUN/pid")" 2>/dev/null || true
  rm -f "$RUN/pid"
  ;;
*) echo "usage: $0 start|stop [port]"; exit 2 ;;
esac
