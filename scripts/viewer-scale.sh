#!/bin/sh
# ES settings/aliases that let the STOCK Arkime viewer (no code change) work with thousands of
# ark-ingest nodes (node = interface). docs/DEPLOY.md §4 explains why each one is needed.
#
#   viewer-scale.sh [--es URL] [--prefix arkime_] dstats
#       index.max_result_window=100000 on <prefix>dstats (the viewer's Total/Average graph asks for
#       size=100000, ES rejects it above the default 10000) plus a legacy template <prefix>dstats_scale
#       so `db.pl recreate-dstats`/upgrade keep it.
#   viewer-scale.sh [--es URL] [--prefix arkime_] parliament PPREFIX [NODE,...|--filter JSON]
#       A second prefix for a Parliament-only stock viewer (`prefix=PPREFIX`, `usersPrefix=<prefix>`,
#       `usersElasticsearch=<same ES>`: the viewer ignores usersPrefix without it, no cronQueries):
#       PPREFIXstats is a filtered alias of <prefix>stats (default: the dstatsNode pseudo-node(s)
#       NODE,..., e.g. `fleet`), dstats/sequence/fields are plain aliases, PPREFIXfiles_v30 is an empty
#       index with the files mapping, PPREFIXqueries an empty index, PPREFIXsessions3_template carries molochDbVersion. The viewer's
#       /api/parliament reads at most 1000 stats docs, so it is pointed at <= 1000 docs.
#   viewer-scale.sh [--es URL] [--prefix arkime_] unlock-files NODE_REGEXP
#       locked=0 on existing files docs of matching nodes (what noLockPcap=true writes): the Capture
#       Stats retention column aggregates unlocked files only.
#   viewer-scale.sh [--es URL] [--prefix arkime_] [--pprefix P] check
set -eu
ES=${ES:-http://localhost:9200}
PREFIX=arkime_
PPREFIX=
while [ $# -gt 0 ]; do
  case $1 in
    --es) ES=$2; shift 2 ;;
    --prefix) PREFIX=$2; shift 2 ;;
    --pprefix) PPREFIX=$2; shift 2 ;;
    *) break ;;
  esac
done
[ $# -ge 1 ] || { sed -n '2,22p' "$0"; exit 2; }
CMD=$1; shift
ES=${ES%/}

req() { # method path [body]
  if [ $# -ge 3 ]; then
    out=$(curl -sS -X "$1" "$ES$2" -H 'Content-Type: application/json' -d "$3" -w '\n%{http_code}')
  else
    out=$(curl -sS -X "$1" "$ES$2" -w '\n%{http_code}')
  fi
  code=$(printf '%s' "$out" | tail -n1)
  body=$(printf '%s' "$out" | sed '$d')
  case $code in
    2??) printf '%s\n' "$body" ;;
    *) echo "ERROR $1 $2: HTTP $code $body" >&2; return 1 ;;
  esac
}

# the concrete index behind an alias (db.pl: <prefix>X -> <prefix>X_vNN)
concrete() { req GET "/_alias/$1" | jq -r 'keys[0]'; }

case $CMD in
  dstats)
    req PUT "/${PREFIX}dstats/_settings" '{"index":{"max_result_window":100000}}' >/dev/null
    req PUT "/_template/${PREFIX}dstats_scale" "{\"index_patterns\":[\"${PREFIX}dstats_v*\"],\"order\":10,
      \"settings\":{\"index.max_result_window\":100000}}" >/dev/null
    echo "OK ${PREFIX}dstats max_result_window=100000 (+ template ${PREFIX}dstats_scale)"
    ;;
  parliament)
    [ $# -ge 1 ] || { echo "usage: parliament PPREFIX [NODE,...|--filter JSON]" >&2; exit 2; }
    PP=$1; shift
    [ "$PP" != "$PREFIX" ] || { echo "PPREFIX must differ from --prefix" >&2; exit 2; }
    if [ "${1:-}" = "--filter" ]; then
      FILTER=$2
    else
      FILTER=$(printf '%s' "${1:-fleet}" | jq -Rc 'split(",") | {terms: {nodeName: .}}')
    fi
    acts=""
    for x in dstats sequence fields; do
      acts="$acts{\"add\":{\"index\":\"$(concrete "${PREFIX}$x")\",\"alias\":\"${PP}$x\"}},"
    done
    acts="$acts{\"add\":{\"index\":\"$(concrete "${PREFIX}stats")\",\"alias\":\"${PP}stats\",\"filter\":$FILTER}}"
    req POST /_aliases "{\"actions\":[$acts]}" >/dev/null
    if ! curl -sf "$ES/${PP}files_v30" >/dev/null; then
      FMAP=$(req GET "/${PREFIX}files/_mapping" | jq -c 'to_entries[0].value.mappings')
      req PUT "/${PP}files_v30" "{\"settings\":{\"number_of_shards\":1,\"number_of_replicas\":0},\"mappings\":$FMAP,
        \"aliases\":{\"${PP}files\":{}}}" >/dev/null
    fi
    # empty on purpose: a Parliament viewer must never see (or run) the cluster's cron queries
    curl -sf "$ES/${PP}queries_v30" >/dev/null ||
      req PUT "/${PP}queries_v30" "{\"settings\":{\"number_of_shards\":1,\"number_of_replicas\":0},\"aliases\":{\"${PP}queries\":{}}}" >/dev/null
    META=$(req GET "/_template/${PREFIX}sessions3_template?filter_path=**._meta" | jq -c 'to_entries[0].value.mappings._meta')
    req PUT "/_template/${PP}sessions3_template" "{\"index_patterns\":[\"${PP}sessions3_unused-*\"],
      \"mappings\":{\"_meta\":$META}}" >/dev/null
    n=$(req GET "/${PP}stats/_count" | jq .count)
    echo "OK Parliament prefix ${PP}: ${PP}stats = ${PREFIX}stats filtered by $FILTER ($n docs)"
    [ "$n" -le 1000 ] || echo "WARNING ${PP}stats has $n docs, /api/parliament returns only 1000" >&2
    ;;
  unlock-files)
    [ $# -ge 1 ] || { echo "usage: unlock-files NODE_REGEXP" >&2; exit 2; }
    R=$(printf '%s' "$1" | jq -Rc .)
    req POST "/${PREFIX}files/_update_by_query?conflicts=proceed&refresh=true" "{\"query\":{\"bool\":{
      \"filter\":[{\"regexp\":{\"node\":$R}},{\"term\":{\"locked\":1}}]}},
      \"script\":{\"source\":\"ctx._source.locked = 0\",\"lang\":\"painless\"}}" | jq -c '{updated, failures}'
    ;;
  check)
    w=$(req GET "/${PREFIX}dstats/_settings?include_defaults=true" | jq -r '[.[] | (.settings.index.max_result_window // .defaults.index.max_result_window)][0]')
    st=$(req GET "/${PREFIX}stats/_count" | jq .count)
    fl=$(req POST "/${PREFIX}files/_search" '{"size":0,"aggs":{"n":{"cardinality":{"field":"node"}},"u":{"filter":{"term":{"locked":0}},"aggs":{"n":{"cardinality":{"field":"node"}}}}}}' \
      | jq -r '"\(.aggregations.n.value) nodes with files, \(.aggregations.u.n.value) with unlocked files"')
    echo "${PREFIX}dstats max_result_window=$w (Total/Average needs >= 100000)"
    echo "${PREFIX}stats: $st docs (Parliament shows <= 1000; Capture Stats retention <= 1000 nodes)"
    echo "${PREFIX}files: $fl"
    if [ -n "$PPREFIX" ]; then
      echo "${PPREFIX}stats: $(req GET "/${PPREFIX}stats/_count" | jq .count) docs (Parliament viewer)"
    fi
    ;;
  *) echo "unknown command $CMD" >&2; exit 2 ;;
esac
