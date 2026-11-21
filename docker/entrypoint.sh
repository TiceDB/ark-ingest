#!/bin/sh
# Shared entrypoint for the ark-ingest and ark-coordinator images (runs under tini).
#
# Config templating: Kubernetes mounts config files from ConfigMaps, but secrets (Postgres DSN,
# Elasticsearch password) come from Secrets as environment variables. If ARK_CONFIG_TEMPLATE is set,
# ${VAR} references in that file are expanded with envsubst into ARK_CONFIG (default
# /tmp/ark-config/<basename of template>) before the command runs. Only variables listed in
# ARK_CONFIG_VARS (space separated, e.g. "ARK_PG_URL ES_PASSWORD") are substituted when set, so other
# literal '$' characters in the config survive.
set -eu
if [ -n "${ARK_CONFIG_TEMPLATE:-}" ]; then
  out="${ARK_CONFIG:-/tmp/ark-config/$(basename "$ARK_CONFIG_TEMPLATE")}"
  mkdir -p "$(dirname "$out")"
  if [ -n "${ARK_CONFIG_VARS:-}" ]; then
    vars=""
    for v in $ARK_CONFIG_VARS; do vars="$vars \${$v}"; done
    envsubst "$vars" < "$ARK_CONFIG_TEMPLATE" > "$out"
  else
    envsubst < "$ARK_CONFIG_TEMPLATE" > "$out"
  fi
  chmod 600 "$out"
  export ARK_CONFIG="$out"
fi
exec "$@"
