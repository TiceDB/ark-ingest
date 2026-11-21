#!/bin/bash
# Usage: cleanup-prefix.sh <prefix>
# Stop the viewer for <prefix> and delete every <prefix>_* index and template BY EXACT NAME
# (wildcard deletes are disabled on the shared cluster).
set -uo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:?usage: cleanup-prefix.sh <prefix>}
check_prefix "$PREFIX"
"$E2E_DIR/stop-viewer.sh" "$PREFIX" >/dev/null 2>&1 || true
for idx in $(curl -s "$ES_URL/_cat/indices/${PREFIX}_*?h=index&expand_wildcards=all"); do
  case "$idx" in ${PREFIX}_*) ;; *) continue;; esac
  echo "delete index $idx: $(curl -s -XDELETE "$ES_URL/$idx")"
done
for t in $(curl -s "$ES_URL/_cat/templates/${PREFIX}_*?h=name"); do
  case "$t" in ${PREFIX}_*) ;; *) continue;; esac
  out=$(curl -s -XDELETE "$ES_URL/_index_template/$t")
  case "$out" in *'"acknowledged":true'*) ;; *) out=$(curl -s -XDELETE "$ES_URL/_template/$t");; esac
  echo "delete template $t: $out"
done
left=$(curl -s "$ES_URL/_cat/indices/${PREFIX}_*?h=index")
[ -z "$left" ] && echo "prefix ${PREFIX}_ clean" || { echo "left over: $left" >&2; exit 1; }
