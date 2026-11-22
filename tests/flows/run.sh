#!/bin/bash
# All flow-input checks:  tests/flows/run.sh OUTDIR [NFDUMP16_BINDIR [S390X_ROOT]]
#  1. flowgen.py -> verify.py for NetFlow v1/v5/v7/v9 (UDP, TCP, SCTP), IPFIX (UDP, TCP, SCTP pcaps), sFlow (incl.
#     extended/enterprise records and the unknown-record/sample counters)
#  2. with nfcapd/nfdump in PATH: make-nfcapd.sh -> verify_nfdump.py for every nfdump version given and
#     every block compression (exact multiset equality with nfdump's own record dump)
#  3. with SCTP in the kernel: spool_stream_test.sh (IPFIX and NetFlow v9 over TCP/SCTP through ark-spool)
set -uo pipefail
D=${1:?usage: run.sh OUTDIR [NFDUMP16_BINDIR [S390X_ROOT]]}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BIN=${BIN:-$ROOT/target/release/ark-ingest}
mkdir -p "$D"
D=$(cd "$D" && pwd)
printf '[default]\nelasticsearch=http://127.0.0.1:1\n' > "$D/c.ini"
fail=0
python3 "$HERE/flowgen.py" "$D" > /dev/null || exit 2
for k in netflow1 netflow5 netflow7 netflow9 netflow9-tcp netflow9-sctp ipfix ipfix-tcp ipfix-sctp sflow; do
  "$BIN" --flows auto --tests -c "$D/c.ini" -n t -r "$D/$k.pcap" 2> "$D/$k.json" > "$D/$k.out"
  python3 "$HERE/verify.py" "$D/truth.json" "$D/$k.json" "$k" "$D/$k.out" | tail -1 || fail=1
done
if command -v nfcapd > /dev/null && command -v nfdump > /dev/null; then
  bash "$HERE/make-nfcapd.sh" "$D" "${2:-}" "${3:-}" > "$D/make-nfcapd.log" 2>&1 || fail=1
  for f in "$D"/nfcapd1?.* "$D"/nfcapdbe.*; do
    case $f in *.txt|*.json|*.out) continue;; esac
    [ -e "$f" ] || continue
    "$BIN" --flows auto --tests -c "$D/c.ini" -n t -o flowCombine=false -r "$f" 2> "$D/nf.json" > "$D/nf.out"
    python3 "$HERE/verify_nfdump.py" "$f.txt" "$D/nf.json" | tail -1 | sed "s|$D/||" || fail=1
  done
else
  echo "nfcapd/nfdump not installed: nfcapd checks skipped"
fi
if grep -qi sctp /proc/net/protocols 2>/dev/null || python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)' 2>/dev/null; then
  bash "$HERE/spool_stream_test.sh" "$D" 2>&1 | grep -v '^sent ' || fail=1
else
  echo "no kernel SCTP: spool_stream_test skipped"
fi
[ $fail = 0 ] && echo "flows: ALL PASS" || { echo "flows: FAILED"; exit 1; }
