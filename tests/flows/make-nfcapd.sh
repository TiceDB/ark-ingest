#!/bin/bash
# Usage: make-nfcapd.sh DATADIR [PORT]
# Replays DATADIR/netflow9.pcap (from flowgen.py) into a local nfcapd (nfdump >= 1.7)
# and writes DATADIR/nfcapd.{none,lz4,zstd,lzo} (same flows, different block compression).
set -euo pipefail
D=$(cd "${1:?usage: make-nfcapd.sh DATADIR [PORT]}" && pwd)
PORT=${2:-9995}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'kill $(cat "$W/pid" 2>/dev/null) 2>/dev/null || true; rm -rf "$W"' EXIT
nfcapd -w "$W" -p "$PORT" -t 3600 -P "$W/pid" > "$W/log" 2>&1 &
sleep 1
for f in netflow9; do
  python3 "$HERE/replay_udp.py" "$D/$f.pcap" 127.0.0.1 "$PORT"
done
sleep 1
kill -INT "$(cat "$W/pid")"
for i in $(seq 1 50); do [ -e "$W/pid" ] || break; sleep 0.2; done
F=$(ls "$W"/nfcapd.2* | head -1)
cp "$F" "$D/nfcapd.none"
for z in lz4 zstd lzo; do nfdump -r "$F" -z=$z -w "$D/nfcapd.$z" 2>/dev/null; done
ls -la "$D"/nfcapd.*
