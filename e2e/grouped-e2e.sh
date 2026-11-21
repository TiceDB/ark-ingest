#!/bin/bash
# Usage: grouped-e2e.sh [prefix] [viewer-port] [coordinator-port]
# Stock-viewer e2e for ark-ingest indexMode=grouped + per-interface deletion through the coordinator:
#   1. db.pl init <prefix>, clone the sessions3 templates for <prefix>_g*_sessions3-* (grouped-indices.py)
#   2. coordinator (indexMode: grouped) with 2 interfaces that bin-pack into 2 groups; register pcaps
#   3. lease-worker.py leases each stream and runs ark-ingest -n <node> --index-group <group>
#   4. stock viewer with queryExtraIndices=<prefix>_g*_sessions3-*; check.py over both nodes (x@ ids)
#   5. POST /v1/interfaces/ifa/delete; wait for the job; check.py: ifb intact, ifa gone everywhere
# Reports: run/<prefix>/grouped-before.json, grouped-after.json. Cleans up at the end (KEEP=1 keeps).
set -euo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:-e2eg}; VPORT=${2:-8941}; CPORT=${3:-8391}
check_prefix "$PREFIX"
REPO=$(cd "$E2E_DIR/.." && pwd)
ARK=${ARK_INGEST:-$REPO/target/release/ark-ingest}
COORD=${ARK_COORDINATOR:-$REPO/crates/coordinator/target/release/ark-coordinator}
P=${PCAP_DIR:-$ARKIME_DIR/tests/pcap}
IFA_PCAPS="$P/http-301-get.pcap $P/dns-mx.pcap $P/smtp-zip.pcap $P/openssl-tls1_1.pcap"
IFB_PCAPS="$P/https2-301-get.pcap $P/dns-udp.pcap $P/v6-http.pcap $P/sctp-www.pcap"
RD="$RUN_DIR/$PREFIX"; mkdir -p "$RD"
COORD_PID=""

finish() {
  [ -n "$COORD_PID" ] && kill "$COORD_PID" 2>/dev/null || true
  if [ "${KEEP:-0}" != 1 ]; then
    "$E2E_DIR/cleanup-prefix.sh" "$PREFIX" || true
    psql "postgres://arkingest:arkingest@localhost/arkingest" -qc "DROP SCHEMA IF EXISTS e2e_$PREFIX CASCADE" || true
  fi
}
trap finish EXIT

"$E2E_DIR/cleanup-prefix.sh" "$PREFIX" >/dev/null 2>&1 || true
"$E2E_DIR/setup-prefix.sh" "$PREFIX"
python3 "$REPO/scripts/grouped-indices.py" --es "$ES_URL" --prefix "$PREFIX" templates
EXTRA=$(python3 "$REPO/scripts/grouped-indices.py" --prefix "$PREFIX" viewer-config | grep -v '^#')
echo "viewer: $EXTRA"

# --- coordinator --------------------------------------------------------------------------------
psql "postgres://arkingest:arkingest@localhost/arkingest" -qc "DROP SCHEMA IF EXISTS e2e_$PREFIX CASCADE"
cat > "$RD/coordinator.yaml" <<EOF
listen: 127.0.0.1:$CPORT
database: {schema: e2e_$PREFIX}
indexMode: grouped
groups: {targetBytesPerDay: 25}
elasticsearch: {url: "$ES_URL", prefix: "${PREFIX}_"}
scanner: {enabled: false}
jobs: {pollSeconds: 1}
interfaces:
  ifa: {bytesPerDay: 20}
  ifb: {bytesPerDay: 20}
EOF
"$COORD" --config "$RD/coordinator.yaml" serve > "$RD/coordinator.log" 2>&1 &
COORD_PID=$!
for i in $(seq 1 30); do curl -sf "http://127.0.0.1:$CPORT/healthz" >/dev/null && break; sleep 1; done
for f in $IFA_PCAPS; do curl -sf -XPOST "http://127.0.0.1:$CPORT/v1/files" -H 'content-type: application/json' \
  -d "{\"interface\":\"ifa\",\"path\":\"$(realpath "$f")\"}" >/dev/null; done
for f in $IFB_PCAPS; do curl -sf -XPOST "http://127.0.0.1:$CPORT/v1/files" -H 'content-type: application/json' \
  -d "{\"interface\":\"ifb\",\"path\":\"$(realpath "$f")\"}" >/dev/null; done
curl -s "http://127.0.0.1:$CPORT/v1/interfaces" | python3 -c 'import json,sys; [print("interface", i["id"], i.get("node"), "group", i.get("group_no")) for i in json.load(sys.stdin)["interfaces"]]'

# --- ingest through leases ----------------------------------------------------------------------
CFG=$(make_capture_config "$PREFIX")
python3 "$E2E_DIR/lease-worker.py" --coordinator "http://127.0.0.1:$CPORT" \
  --cmd "$ARK -c $CFG {node} {group} {rfiles} >> $RD/ark-ingest.log 2>&1"
curl -s -XPOST "$ES_URL/${PREFIX}_*/_refresh" >/dev/null
python3 "$REPO/scripts/grouped-indices.py" --es "$ES_URL" --prefix "$PREFIX" list
python3 "$REPO/scripts/grouped-indices.py" --es "$ES_URL" --prefix "$PREFIX" retention --days 30 --dry-run | head -3

# --- stock viewer + checks ----------------------------------------------------------------------
export E2E_VIEWER_DEFAULTS="$EXTRA"
"$E2E_DIR/start-viewer.sh" "$PREFIX" "$VPORT"
python3 "$E2E_DIR/check.py" --viewer "http://127.0.0.1:$VPORT" --es "$ES_URL" --prefix "$PREFIX" \
  --node if-ifa,if-ifb --tag-wait 90 --sessions-index "${PREFIX}_g*_sessions3-*" --out "$RD/grouped-before.json"

# --- delete interface ifa -----------------------------------------------------------------------
JOB=$(curl -s -XPOST "http://127.0.0.1:$CPORT/v1/interfaces/ifa/delete" -H 'content-type: application/json' -d '{}')
ID=$(echo "$JOB" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
for i in $(seq 1 120); do
  J=$(curl -s "http://127.0.0.1:$CPORT/v1/jobs/$ID")
  case "$J" in *'"state":"done"'*|*'"state":"failed"'*) break;; esac
  sleep 1
done
echo "delete job: $J"
case "$J" in *'"state":"done"'*) ;; *) echo "delete job did not finish" >&2; exit 1;; esac
python3 "$REPO/scripts/grouped-indices.py" --es "$ES_URL" --prefix "$PREFIX" list
python3 "$E2E_DIR/check.py" --viewer "http://127.0.0.1:$VPORT" --es "$ES_URL" --prefix "$PREFIX" \
  --node if-ifb --absent-nodes if-ifa --tag-wait 90 --sessions-index "${PREFIX}_g*_sessions3-*" --out "$RD/grouped-after.json"
"$E2E_DIR/stop-viewer.sh" "$PREFIX" || true
echo "grouped e2e PASS"
