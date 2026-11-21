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

for d in $(k get deploy -l app.kubernetes.io/component=worker -o name); do
  k rollout status "$d" --timeout=120s >/dev/null
  pass "$d running ($(k get "$d" -o jsonpath='{.status.readyReplicas}') ready)"
  pod=$(k get pod -l "ark-ingest/class=$(k get "$d" -o jsonpath='{.metadata.labels.ark-ingest/class}')" -o name | head -1)
  k logs "$pod" | sed 's/^/    /' | head -3
done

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
pcap="${TEST_PCAP:-$(ls "$ROOT"/../arkime/tests/pcap/http-301-get.pcap /home/ubuntu/arkime/tests/pcap/http-301-get.pcap 2>/dev/null | head -1)}"
[[ -f "$pcap" ]] || fail "no TEST_PCAP found"
dir="$ARK_KIND_DATA/incoming/kindtest"
$SUDO install -d -o 10001 -g 10001 "$dir"
name="manifest-$(date +%s).pcap"
$SUDO install -o 10001 -g 10001 -m 644 "$pcap" "$dir/$name"
resp=$(curl -sS -w ' HTTP %{http_code}' -XPOST "localhost:$PORT/v1/files" -H 'content-type: application/json' \
  -d "{\"interface\":\"kindtest\",\"path\":\"/data/incoming/kindtest/$name\"}")
echo "    POST /v1/files -> $resp"
[[ "$resp" == *"HTTP 20"* ]] || fail "manifest POST"
curl -fsS "localhost:$PORT/v1/files?interface=kindtest" | grep -q "$name" && pass "file registered: /data/incoming/kindtest/$name" \
  || fail "file not listed"
curl -fsS "localhost:$PORT/metrics" | grep -E '^arkcoord_(files|backlog_files|is_leader)' | sed 's/^/    /'
