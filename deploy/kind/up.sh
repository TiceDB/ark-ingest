#!/usr/bin/env bash
# Create a single-node kind cluster and deploy ark-ingest into it, then verify it.
#
#   deploy/kind/up.sh                 # build images if missing, create cluster, install, verify
# Environment:
#   CLUSTER=ark            kind cluster name
#   NAMESPACE=ark          namespace for everything
#   ARK_KIND_DATA=/var/lib/ark-kind/data   host dir mounted as /data (shared FS) in the node
#   ES_URL=                Elasticsearch URL as seen from pods (default http://<kind gateway>:9200,
#                          i.e. an ES published on the docker host's port 9200)
#   BUILD=auto|always|never  build the docker images (auto = only when missing)
#   CARGO_BUILD_JOBS=1     parallel rustc jobs for image builds
#   WITH_VIEWER=0          also deploy the stock viewer (image VIEWER_IMAGE, loaded into kind)
#   VIEWER_IMAGE=arkime-viewer:latest
#   TEST_PCAP=             pcap copied to /data/incoming/kindtest/ and registered via the manifest API
#   DOCKER="sudo docker"   docker command (kind uses $KIND_EXPERIMENTAL_PROVIDER/docker from PATH)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CLUSTER="${CLUSTER:-ark}"
NAMESPACE="${NAMESPACE:-ark}"
RELEASE="${RELEASE:-ark}"
ARK_KIND_DATA="${ARK_KIND_DATA:-/var/lib/ark-kind/data}"
BUILD="${BUILD:-auto}"
WITH_VIEWER="${WITH_VIEWER:-0}"
VIEWER_IMAGE="${VIEWER_IMAGE:-arkime-viewer:latest}"
DOCKER="${DOCKER:-sudo docker}"
SUDO="${SUDO:-sudo}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
KCTX="kind-$CLUSTER"
k() { kubectl --context "$KCTX" -n "$NAMESPACE" "$@"; }
log() { printf '\n==> %s\n' "$*"; }

# kind/kubectl talk to docker; when docker needs sudo, run kind under sudo and copy the kubeconfig.
kind_() { $SUDO env "PATH=$PATH" kind "$@"; }

build_image() { # name dockerfile
  if [[ "$BUILD" == always ]] || { [[ "$BUILD" == auto ]] && ! $DOCKER image inspect "$1:dev" >/dev/null 2>&1; }; then
    log "building $1:dev (CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS)"
    DOCKER_BUILDKIT=1 $DOCKER build --build-arg CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS" \
      -f "$ROOT/docker/$2" -t "$1:dev" "$ROOT"
  fi
}
build_image ark-coordinator ark-coordinator.Dockerfile
build_image ark-ingest ark-ingest.Dockerfile

log "cluster $CLUSTER"
$SUDO mkdir -p "$ARK_KIND_DATA"/{incoming,arkime/pcap,arkime/checkpoints,arkime/deadletter}
$SUDO chown -R 10001:10001 "$ARK_KIND_DATA"
if ! kind_ get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  sed "s#\${ARK_KIND_DATA}#$ARK_KIND_DATA#" "$HERE/kind-config.yaml" > "$HERE/.kind-config.rendered.yaml"
  kind_ create cluster --name "$CLUSTER" --config "$HERE/.kind-config.rendered.yaml" --wait 120s
  rm -f "$HERE/.kind-config.rendered.yaml"
fi
mkdir -p "$HOME/.kube"
kind_ get kubeconfig --name "$CLUSTER" > "$HOME/.kube/kind-$CLUSTER.yaml"
export KUBECONFIG="$HOME/.kube/kind-$CLUSTER.yaml${KUBECONFIG:+:$KUBECONFIG}"

log "loading images"
imgs=(ark-coordinator:dev ark-ingest:dev)
[[ "$WITH_VIEWER" == 1 ]] && imgs+=("$VIEWER_IMAGE")
for img in "${imgs[@]}"; do kind_ load docker-image --name "$CLUSTER" "$img"; done

if [[ -z "${ES_URL:-}" ]]; then
  gw="$($DOCKER network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | tr ' ' '\n' | grep -E '^[0-9]+\.' | head -1)"
  ES_URL="http://$gw:9200"
fi
log "Elasticsearch for pods: $ES_URL"
$DOCKER exec "$CLUSTER-control-plane" curl -fsS -m 5 "$ES_URL" >/dev/null \
  || echo "WARNING: $ES_URL not reachable from the kind node"

log "namespace, shared PV, postgres"
kubectl --context "$KCTX" create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl --context "$KCTX" apply -f -
kubectl --context "$KCTX" apply -f "$HERE/shared-pv.yaml"
# A PV left "Released" by a previous uninstall keeps its claimRef; clear it so the new PVC binds.
if [[ "$(kubectl --context "$KCTX" get pv ark-shared-pv -o jsonpath='{.status.phase}')" == Released ]]; then
  kubectl --context "$KCTX" patch pv ark-shared-pv --type json -p '[{"op":"remove","path":"/spec/claimRef"}]'
fi
k apply -f "$HERE/postgres.yaml"
k rollout status deploy/ark-pg --timeout=180s

log "helm install"
helm_args=(-f "$HERE/values-kind.yaml" --set "elasticsearch.url=$ES_URL")
if [[ "$WITH_VIEWER" == 1 ]]; then
  repo="${VIEWER_IMAGE%%:*}"; tag="${VIEWER_IMAGE##*:}"
  helm_args+=(--set viewer.enabled=true --set viewer.image.registry= --set "viewer.image.repository=$repo"
              --set "viewer.image.tag=$tag" --set viewer.image.pullPolicy=Never --set viewer.addAdmin=true
              --set viewer.resources.requests.memory=128Mi)
fi
helm --kube-context "$KCTX" upgrade --install "$RELEASE" "$ROOT/deploy/helm/ark-ingest" -n "$NAMESPACE" \
  "${helm_args[@]}" --wait --timeout 5m

"$HERE/verify.sh"
