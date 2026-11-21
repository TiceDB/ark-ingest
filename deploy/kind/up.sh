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
#   IMAGE_TAG=dev          tag of the ark-ingest / ark-coordinator images (built, loaded and deployed)
#   CARGO_BUILD_JOBS=1     parallel rustc jobs for image builds
#   WITH_VIEWER=0          also deploy the stock viewer (image VIEWER_IMAGE, loaded into kind)
#   VIEWER_IMAGE=arkime-viewer:latest
#   WITH_KEDA=0            install KEDA (chart kedacore/keda $KEDA_VERSION) and enable the ScaledObjects;
#                          workers then start at 0 replicas and scale on the Postgres backlog
#   KEDA_VERSION=2.21.1
#   KEDA_COOLDOWN=60       seconds without backlog before a class scales to its minimum
#   TEST_PCAP=             pcap copied to /data/incoming/kindtest/ and registered via the manifest API
#   EXTRA_HELM_ARGS=       extra `helm upgrade` arguments (e.g. --set elasticsearch.prefix=test_)
#   DOCKER="sudo docker"   docker command (kind uses $KIND_EXPERIMENTAL_PROVIDER/docker from PATH)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CLUSTER="${CLUSTER:-ark}"
NAMESPACE="${NAMESPACE:-ark}"
RELEASE="${RELEASE:-ark}"
ARK_KIND_DATA="${ARK_KIND_DATA:-/var/lib/ark-kind/data}"
BUILD="${BUILD:-auto}"
IMAGE_TAG="${IMAGE_TAG:-dev}"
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
  if [[ "$BUILD" == always ]] || { [[ "$BUILD" == auto ]] && ! $DOCKER image inspect "$1:$IMAGE_TAG" >/dev/null 2>&1; }; then
    log "building $1:$IMAGE_TAG (CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS)"
    DOCKER_BUILDKIT=1 $DOCKER build --build-arg CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS" \
      -f "$ROOT/docker/$2" -t "$1:$IMAGE_TAG" "$ROOT"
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
imgs=(ark-coordinator:$IMAGE_TAG ark-ingest:$IMAGE_TAG)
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
# FQDN host: the KEDA operator (namespace keda) runs the backlog query with this DSN too.
k create secret generic ark-pg --dry-run=client -o yaml \
  --from-literal=pgUrl="postgres://arkingest:arkingest@ark-pg.$NAMESPACE.svc.cluster.local:5432/arkingest" | k apply -f -
k rollout status deploy/ark-pg --timeout=180s

if [[ "${WITH_KEDA:-0}" == 1 ]]; then
  log "KEDA ${KEDA_VERSION:-2.21.1}"
  # 1 s probe timeouts restart-loop the operator on a CPU-starved single-node cluster (scaling stalls)
  helm repo add kedacore https://kedacore.github.io/charts >/dev/null 2>&1 || true
  helm repo update kedacore >/dev/null
  helm --kube-context "$KCTX" upgrade --install keda kedacore/keda --version "${KEDA_VERSION:-2.21.1}" \
    -n keda --create-namespace --wait --timeout 6m \
    --set resources.operator.requests.cpu=20m --set resources.operator.requests.memory=64Mi \
    --set resources.metricServer.requests.cpu=20m --set resources.metricServer.requests.memory=64Mi \
    --set resources.webhooks.requests.cpu=10m --set resources.webhooks.requests.memory=32Mi \
    --set operator.livenessProbe.timeoutSeconds=10 --set operator.livenessProbe.failureThreshold=12 \
    --set metricsServer.livenessProbe.timeoutSeconds=10 --set metricsServer.livenessProbe.failureThreshold=12 \
    --set webhooks.livenessProbe.timeoutSeconds=10 --set webhooks.livenessProbe.failureThreshold=12
fi

log "helm install"
helm_args=(-f "$HERE/values-kind.yaml" --set "elasticsearch.url=$ES_URL"
           --set "images.ingest.tag=$IMAGE_TAG" --set "images.coordinator.tag=$IMAGE_TAG")
[[ "${WITH_KEDA:-0}" == 1 ]] && helm_args+=(--set keda.enabled=true --set keda.pollingInterval=10
                                          --set "keda.cooldownPeriod=${KEDA_COOLDOWN:-60}")
if [[ "$WITH_VIEWER" == 1 ]]; then
  repo="${VIEWER_IMAGE%%:*}"; tag="${VIEWER_IMAGE##*:}"
  helm_args+=(--set viewer.enabled=true --set viewer.image.registry= --set "viewer.image.repository=$repo"
              --set "viewer.image.tag=$tag" --set viewer.image.pullPolicy=Never --set viewer.addAdmin=true
              --set viewer.resources.requests.memory=128Mi)
fi
# shellcheck disable=SC2206
[[ -n "${EXTRA_HELM_ARGS:-}" ]] && helm_args+=($EXTRA_HELM_ARGS)
helm --kube-context "$KCTX" upgrade --install "$RELEASE" "$ROOT/deploy/helm/ark-ingest" -n "$NAMESPACE" \
  "${helm_args[@]}" --wait --timeout 5m

[[ "${SKIP_VERIFY:-0}" == 1 ]] || "$HERE/verify.sh"
