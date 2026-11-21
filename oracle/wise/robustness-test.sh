#!/bin/sh
# WISE outage / slow-server tests for ark-ingest (lossless semantics).
#   outage: WISE port with nothing listening, wiseMaxHold=3 -> every doc saved, all tagged wise-failed
#   slow:   2 s delay + first 3 POSTs answered 503 -> same documents as a direct run (no wise-failed)
# Needs oracle/wise/run-wise.sh start (port 18081). Usage: oracle/wise/robustness-test.sh [pcap-glob]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-$ROOT/target/release/ark-ingest}
GLOB=${1:-http-*}
T=${TMPDIR:-/tmp}/ark-wise-robust-$$
mkdir -p "$T/direct" "$T/outage" "$T/slow" "$T/base"
cd "$ARKIME/tests"
PCAPS=$(ls pcap/$GLOB.pcap)
run() { # config outdir
  for f in $PCAPS; do b=$(basename "$f" .pcap); "$BIN" --tests -c "$1" -n test -r "$f" 2>"$2/$b.raw" >"$2/$b.log"; done
}
sed -e "s#WISEPORT#18081#" "$HERE/wise-capture.ini.in" > "$T/direct.ini"
sed -e "s#WISEPORT#18099#" "$HERE/wise-capture.ini.in" > "$T/outage.ini"; printf '\n[default]\nwiseMaxHold=3\n' >> "$T/outage.ini"
sed -e "s#WISEPORT#18098#" "$HERE/wise-capture.ini.in" > "$T/slow.ini"
grep -v '^plugins=' "$T/direct.ini" > "$T/base.ini"
python3 "$HERE/slow-proxy.py" 18098 18081 2 3 & PROXY=$!
trap 'kill $PROXY 2>/dev/null; rm -rf "$T"' EXIT
run "$T/base.ini" "$T/base"
run "$T/direct.ini" "$T/direct"
start=$(date +%s); run "$T/outage.ini" "$T/outage"; echo "outage run: $(( $(date +%s) - start ))s"
start=$(date +%s); run "$T/slow.ini" "$T/slow"; echo "slow run: $(( $(date +%s) - start ))s"
python3 - "$T" <<'PY'
import json, os, sys
T = sys.argv[1]
def docs(d):
    out = {}
    for f in sorted(os.listdir(d)):
        if f.endswith('.raw'):
            out[f] = json.load(open(os.path.join(d, f)))['sessions3']
    return out
base, direct, outage, slow = (docs(os.path.join(T, x)) for x in ('base', 'direct', 'outage', 'slow'))
nb = sum(len(v) for v in base.values())
no = sum(len(v) for v in outage.values())
failed = sum(1 for v in outage.values() for s in v if 'wise-failed' in s['body'].get('tags', []))
print(f'outage: {no}/{nb} docs saved, {failed} tagged wise-failed')
def strip(s):
    b = dict(s['body']); b.pop('@timestamp', None); return json.dumps(b, sort_keys=True)
same = sum(1 for f in direct for a, b in zip(sorted(map(strip, direct[f])), sorted(map(strip, slow.get(f, [])))) if a == b)
nd = sum(len(v) for v in direct.values()); ns = sum(len(v) for v in slow.values())
anyfail = sum(1 for v in slow.values() for s in v if 'wise-failed' in s['body'].get('tags', []))
print(f'slow: {ns}/{nd} docs, {same} identical to direct, {anyfail} wise-failed')
ok = no == nb and failed == nb and ns == nd and same == nd and anyfail == 0
print('PASS' if ok else 'FAIL'); sys.exit(0 if ok else 1)
PY
