#!/usr/bin/env bash
# Tear down the kind cluster created by up.sh. KEEP_DATA=1 keeps the host shared-FS directory.
set -euo pipefail
CLUSTER="${CLUSTER:-ark}"
ARK_KIND_DATA="${ARK_KIND_DATA:-/var/lib/ark-kind/data}"
SUDO="${SUDO:-sudo}"
$SUDO env "PATH=$PATH" kind delete cluster --name "$CLUSTER"
rm -f "$HOME/.kube/kind-$CLUSTER.yaml"
if [[ "${KEEP_DATA:-0}" != 1 ]]; then
  $SUDO rm -rf "$ARK_KIND_DATA"
fi
echo "cluster $CLUSTER deleted${KEEP_DATA:+ (data kept in $ARK_KIND_DATA)}"
