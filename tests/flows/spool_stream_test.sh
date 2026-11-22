#!/bin/bash
# Usage: spool_stream_test.sh DATADIR   (DATADIR from flowgen.py; needs a kernel with SCTP)
# IPFIX and NetFlow v9 over TCP and SCTP through ark-spool (`flow-tcp`, `flow-sctp`, rotation every
# ~8 kB so a connection spans several files), then ark-ingest on the spooled files:
#  1. all files of a connection in one run: every flow verifies exactly (verify.py ipfix; v9: netflow9-tcp,
#     where the data packet sent before its template cannot be framed and is discarded by the spooler,
#     and netflow9-sctp, where it is buffered and decoded);
#  2. every file in its own run: thanks to the template replay each file decodes on its own
#     (same number of records as run 1, no record without template).
set -euo pipefail
D=$(cd "${1:?usage: spool_stream_test.sh DATADIR}" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BIN=${BIN:-$ROOT/target/release/ark-ingest}
SPOOL=${SPOOL:-$ROOT/crates/spooler/target/release/ark-spool}
# The spooler is its own crate (not a workspace member): always (incrementally) build it so the test
# never runs a missing or stale binary. Skipped when SPOOL points elsewhere.
if [ "$SPOOL" = "$ROOT/crates/spooler/target/release/ark-spool" ]; then
  (cd "$ROOT/crates/spooler" && cargo build --release --quiet)
fi
S=$(mktemp -d)
trap 'kill $SPID 2>/dev/null || true; rm -rf "$S"' EXIT
printf '[default]\nelasticsearch=http://127.0.0.1:1\n' > "$S/c.ini"
PT=$((20000 + RANDOM % 20000)); PS=$((PT + 1)); PT9=$((PT + 2)); PS9=$((PT + 3))
"$SPOOL" --dir "$S/out" --input "flow-tcp,iptcp,127.0.0.1:$PT" --input "flow-sctp,ipsctp,127.0.0.1:$PS" \
  --input "flow-tcp,nftcp,127.0.0.1:$PT9" --input "flow-sctp,nfsctp,127.0.0.1:$PS9" \
  --rotate-bytes 8000 --no-fsync > "$S/log" 2>&1 &
SPID=$!
sleep 1
python3 "$HERE/send_stream.py" "$D/ipfix.pcap" tcp 127.0.0.1 "$PT" --chunk 333
python3 "$HERE/send_stream.py" "$D/ipfix.pcap" sctp 127.0.0.1 "$PS"
python3 "$HERE/send_stream.py" "$D/netflow9.pcap" tcp 127.0.0.1 "$PT9" --chunk 333 --dport 2055
python3 "$HERE/send_stream.py" "$D/netflow9.pcap" sctp 127.0.0.1 "$PS9" --dport 2055
sleep 1
kill -INT $SPID
wait $SPID || true
fail=0
declare -A KIND=([iptcp]=ipfix [ipsctp]=ipfix [nftcp]=netflow9-tcp [nfsctp]=netflow9-sctp)
for i in iptcp ipsctp nftcp nfsctp; do
  files=$(ls "$S/out/$i"/*.pcap)
  args=(); for f in $files; do args+=(-r "$f"); done
  "$BIN" --flows auto --tests -c "$S/c.ini" -n t -o flowCollectorPorts=any "${args[@]}" 2> "$S/$i.json" > "$S/$i.out"
  VERIFY_EXPORTER=127.0.0.1 python3 "$HERE/verify.py" "$D/truth.json" "$S/$i.json" "${KIND[$i]}" | tail -1 | sed "s/^/$i one run: /" || fail=1
  want=$(grep -o ' records=[0-9]*' "$S/$i.out" | cut -d= -f2)
  got=0; orphans=0; n=0
  for f in $files; do
    "$BIN" --flows auto --tests -c "$S/c.ini" -n t -o flowCollectorPorts=any -r "$f" 2>/dev/null > "$S/one.out"
    got=$((got + $(grep -o ' records=[0-9]*' "$S/one.out" | cut -d= -f2)))
    orphans=$((orphans + $(grep -o ' no_template=[0-9]*' "$S/one.out" | cut -d= -f2)))
    n=$((n + 1))
  done
  echo "$i per file: files=$n records=$got (one run: $want) no_template=$orphans"
  [ "$got" = "$want" ] && [ "$orphans" = 0 ] && [ "$n" -gt 1 ] || fail=1
done
[ $fail = 0 ] && echo "spool_stream_test: PASS" || { echo "spool_stream_test: FAIL"; exit 1; }
