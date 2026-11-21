#!/usr/bin/env bash
# Verify an ark-ingest install on kind: coordinator ready, /v1/status, workers running, a manifest
# POST registers a pcap from /data. Uses the same environment variables as up.sh.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CLUSTER="${CLUSTER:-ark}"; NAMESPACE="${NAMESPACE:-ark}"; RELEASE="${RELEASE:-ark}"
ARK_KIND_DATA="${ARK_KIND_DATA:-/var/lib/ark-kind/data}"
SUDO="${SUDO:-sudo}"
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/kind-$CLUSTER.yaml}"
KCTX="kind-$CLUSTER"
k() { kubectl --context "$KCTX" -n "$NAMESPACE" "$@"; }
FULL="${FULLNAME:-ark-ingest}"
fail() { echo "FAIL: $*"; exit 1; }
pass() { echo "PASS: $*"; }

k rollout status "deploy/$FULL-coordinator" --timeout=120s
ready=$(k get deploy "$FULL-coordinator" -o jsonpath='{.status.readyReplicas}')
[[ "$ready" == 2 ]] && pass "coordinator 2/2 ready" || fail "coordinator ready=$ready"

KEDA=0; k get scaledobject >/dev/null 2>&1 && [[ -n "$(k get scaledobject -o name)" ]] && KEDA=1
check_workers() {
  for d in $(k get deploy -l app.kubernetes.io/component=worker -o name); do
    want=$(k get "$d" -o jsonpath='{.spec.replicas}')
    [[ "$want" == 0 ]] && { echo "    $d scaled to 0"; continue; }
    k rollout status "$d" --timeout=180s >/dev/null
    pass "$d running ($(k get "$d" -o jsonpath='{.status.readyReplicas}')/$want ready)"
    cls=$(k get "$d" -o jsonpath='{.metadata.labels.ark-ingest/class}')
    pod=$(k get pod -l "ark-ingest/class=$cls" --field-selector=status.phase=Running -o name | head -1)
    k logs "$pod" | sed 's/^/    /' | head -3
  done
}
check_workers

PORT="${PORT:-18090}"
k port-forward "svc/$FULL-coordinator" "$PORT:8090" >/dev/null 2>&1 &
pf=$!; trap 'kill $pf 2>/dev/null' EXIT
for _ in $(seq 30); do curl -fsS "localhost:$PORT/healthz" >/dev/null 2>&1 && break; sleep 1; done
status=$(curl -fsS "localhost:$PORT/v1/status") || fail "/v1/status"
pass "/v1/status: $status"

# Exactly one replica should hold the Postgres advisory lock (arkcoord_is_leader 1).
leaders=0; i=0
for p in $(k get pod -l app.kubernetes.io/component=coordinator -o name); do
  i=$((i + 1)); lp=$((PORT + i))
  k port-forward "$p" "$lp:8090" >/dev/null 2>&1 & ppf=$!
  for _ in $(seq 20); do curl -fsS "localhost:$lp/healthz" >/dev/null 2>&1 && break; sleep 0.5; done
  v=$(curl -fsS "localhost:$lp/metrics" | awk '/^arkcoord_is_leader /{print $2}')
  kill $ppf 2>/dev/null || true
  echo "    $p is_leader=$v"; leaders=$((leaders + ${v:-0}))
done
[[ "$leaders" == 1 ]] && pass "exactly one leader" || fail "leaders=$leaders"

# Register a pcap through the manifest API.
# The pcap content is unique per run (timestamp payload) so it is never a ledger duplicate.
dir="$ARK_KIND_DATA/incoming/kindtest"
$SUDO install -d -o 10001 -g 10001 "$dir"
name="manifest-$(date +%s).pcap"
tmp=$(mktemp)
if [[ -n "${TEST_PCAP:-}" ]]; then cp "$TEST_PCAP" "$tmp"; else
python3 -I - "$tmp" <<'PY'
import struct, sys, time
t = time.time(); payload = f"ark-ingest kind test {t}".encode()
udp = struct.pack("!HHHH", 40000, 9999, 8 + len(payload), 0) + payload
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
frame = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + udp
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i in range(3):
        f.write(struct.pack("<IIII", int(t) + i, 0, len(frame), len(frame)) + frame)
PY
fi
$SUDO install -o 10001 -g 10001 -m 644 "$tmp" "$dir/$name"; rm -f "$tmp"
resp=$(curl -sS -w ' HTTP %{http_code}' -XPOST "localhost:$PORT/v1/files" -H 'content-type: application/json' \
  -d "{\"interface\":\"kindtest\",\"path\":\"/data/incoming/kindtest/$name\"}")
echo "    POST /v1/files -> $resp"
[[ "$resp" == *"HTTP 20"* ]] || fail "manifest POST"
curl -fsS "localhost:$PORT/v1/files?interface=kindtest" | grep -q "$name" && pass "file registered: /data/incoming/kindtest/$name" \
  || fail "file not listed"
curl -fsS "localhost:$PORT/metrics" | grep -E '^arkcoord_(files|backlog_files|is_leader)' | sed 's/^/    /'

if [[ "$KEDA" == 1 ]]; then
  # The registered file is backlog for class "standard" (defaultClass): KEDA must scale it from 0.
  echo "    waiting for KEDA to scale worker-standard on the Postgres backlog..."
  for _ in $(seq 60); do
    [[ "$(k get deploy "$FULL-worker-standard" -o jsonpath='{.status.readyReplicas}')" -ge 1 ]] 2>/dev/null && break
    sleep 3
  done
  k get scaledobject
  [[ "$(k get deploy "$FULL-worker-standard" -o jsonpath='{.status.readyReplicas}')" -ge 1 ]] 2>/dev/null \
    && pass "KEDA scaled worker-standard from backlog" || fail "KEDA did not scale worker-standard"
  check_workers
fi
echo "ALL CHECKS PASSED"
