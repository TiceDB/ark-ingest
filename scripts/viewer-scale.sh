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
#   viewer-scale.sh [--es URL] [--prefix arkime_] groups N|auto [--size 1000] [--url TEMPLATE]
#           [--users-es URL] [--parliament NAME|--no-parliament] [--title T] [--out DIR]
#       All nodes in Parliament / the retention column (the viewer reads <= 1000 of each): every node
#       (stats + files) goes to group crc(nodeName) % N (31-polynomial hash, deterministic, auto = the
#       smallest N whose largest group has <= --size nodes). Group i gets the prefix <prefix>vg<i>_:
#       stats/files are aliases filtered by its node list (files also on an empty <pp>files_v30, which
#       the viewer checks at start), dstats/sequence/fields plain aliases, an empty queries index and
#       sessions3_template (as `parliament`). One stock viewer per group with
#       prefix=<prefix>vg<i>_ usersPrefix=<prefix> usersElasticsearch=<users-es> cronQueries=false
#       (--out DIR writes DIR/viewer-vg<i>.env with those ARKIME__ variables). The Parliament doc
#       <prefix>parliament/NAME (default parliament) gets one group --title with a cluster per
#       viewer, url = TEMPLATE with {N} = i (default http://arkime-viewer-vg{N}:8005); its other
#       groups are kept. Idempotent: re-run after adding nodes (stale groups >= N are removed).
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
[ $# -ge 1 ] || { sed -n '2,32p' "$0"; exit 2; }
CMD=$1; shift
ES=${ES%/}

req() { # method path [body | @- = stdin]
  if [ $# -ge 3 ] && [ "$3" = @- ]; then
    out=$(curl -sS -X "$1" "$ES$2" -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}')
  elif [ $# -ge 3 ]; then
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

# empty <pp>queries (a secondary viewer must never see, or run, the cluster's cron queries) and
# <pp>sessions3_template carrying _meta.molochDbVersion (what the viewer checks at start)
viewer_prefix_extras() {
  curl -sf "$ES/$1queries_v30" >/dev/null ||
    req PUT "/$1queries_v30" "{\"settings\":{\"number_of_shards\":1,\"number_of_replicas\":0},\"aliases\":{\"$1queries\":{}}}" >/dev/null
  META=$(req GET "/_template/${PREFIX}sessions3_template?filter_path=**._meta" | jq -c 'to_entries[0].value.mappings._meta')
  req PUT "/_template/$1sessions3_template" "{\"index_patterns\":[\"$1sessions3_unused-*\"],
    \"mappings\":{\"_meta\":$META}}" >/dev/null
}

# every value of a keyword field (composite agg, paged), one per line
all_terms() { # index field
  after=""
  while :; do
    r=$(req POST "/$1/_search" "{\"size\":0,\"aggs\":{\"t\":{\"composite\":{\"size\":5000,
      \"sources\":[{\"k\":{\"terms\":{\"field\":\"$2\"}}}]$after}}}}")
    printf '%s' "$r" | jq -r '.aggregations.t.buckets[].key.k'
    k=$(printf '%s' "$r" | jq -c '.aggregations.t.after_key // empty')
    [ -n "$k" ] || break
    after=",\"after\":$k"
  done
}

# node -> group: 31-polynomial string hash mod 2^31-1 (exact in jq's doubles), then mod N
JQ_HASH='def h: reduce explode[] as $c (0; (. * 31 + $c) % 2147483647);'

case $CMD in
  groups)
    [ $# -ge 1 ] || { echo "usage: groups N|auto [options]" >&2; exit 2; }
    N=$1; shift
    SIZE=1000; URLT='http://arkime-viewer-vg{N}:8005'; UES=$ES; PNAME=parliament; TITLE='ark-ingest nodes'; OUT=
    while [ $# -gt 0 ]; do
      case $1 in
        --size) SIZE=$2; shift 2 ;;
        --url) URLT=$2; shift 2 ;;
        --users-es) UES=$2; shift 2 ;;
        --parliament) PNAME=$2; shift 2 ;;
        --no-parliament) PNAME=; shift ;;
        --title) TITLE=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
      esac
    done
    NODES=$( (all_terms "${PREFIX}stats" nodeName; all_terms "${PREFIX}files" node) | sort -u | jq -Rcs 'split("\n") | map(select(. != ""))')
    TOTAL=$(printf '%s' "$NODES" | jq length)
    maxg() { printf '%s' "$NODES" | jq --argjson n "$1" "$JQ_HASH"' [group_by(h % $n)[] | length] | max // 0'; }
    if [ "$N" = auto ]; then
      N=$(( (TOTAL + SIZE - 1) / SIZE )); [ "$N" -ge 1 ] || N=1
      while [ "$(maxg "$N")" -gt "$SIZE" ]; do N=$((N + 1)); done
    fi
    case $N in ''|*[!0-9]*|0) echo "N must be a positive integer or auto" >&2; exit 2 ;; esac
    M=$(maxg "$N")
    [ "$M" -le "$SIZE" ] || { echo "ERROR largest of $N groups has $M > $SIZE nodes: use a larger N (or auto)" >&2; exit 1; }
    # {"0": [nodes], "1": [...], ...}, every group present (maybe empty)
    GROUPS_J=$(printf '%s' "$NODES" | jq -c --argjson n "$N" "$JQ_HASH"' . as $a | reduce range($n) as $i ({}; .["\($i)"] = []) |
      reduce $a[] as $x (.; .["\($x | h % $n)"] += [$x])')
    STATS=$(concrete "${PREFIX}stats"); FILES=$(concrete "${PREFIX}files")
    # the viewer checks at start that `<pp>files` maps to an index named <pp>files_v30 with the files
    # mapping: an empty one (also the write index) next to the filtered alias of the shared files index
    FMAP=$(req GET "/${PREFIX}files/_mapping" | jq -c 'to_entries[0].value.mappings')
    i=0
    while [ $i -lt "$N" ]; do
      curl -sf "$ES/${PREFIX}vg${i}_files_v30" >/dev/null ||
        req PUT "/${PREFIX}vg${i}_files_v30" "{\"settings\":{\"number_of_shards\":1,\"number_of_replicas\":0},
          \"mappings\":$FMAP,\"aliases\":{\"${PREFIX}vg${i}_files\":{\"is_write_index\":true}}}" >/dev/null
      i=$((i + 1))
    done
    PLAIN=""
    for x in dstats sequence fields; do PLAIN="$PLAIN $x=$(concrete "${PREFIX}$x")"; done
    # stale groups (>= N) from an earlier run: drop their aliases, queries index and template
    STALE=$(req GET "/_alias/${PREFIX}vg*" | jq -r --arg p "$PREFIX" --argjson n "$N" '
      [to_entries[] | .key as $i | .value.aliases | keys[] | select(startswith($p + "vg")) |
       {i: $i, a: ., g: (ltrimstr($p + "vg") | split("_")[0] | tonumber? // -1)} | select(.g >= $n)]')
    # one _aliases call (atomic); the body goes through stdin (it can exceed one argv string)
    printf '%s' "$GROUPS_J" | jq -c --argjson stale "$STALE" --arg p "$PREFIX" --arg st "$STATS" --arg fi "$FILES" --arg plain "$PLAIN" '
      {actions: ([$stale[] | select(.i | startswith($p + "vg") | not) | {remove: {index: .i, alias: .a}}] +
        [to_entries[] | (.key | tonumber) as $i | ($p + "vg\($i)_") as $pp | .value as $ns |
         {add: {index: $st, alias: ($pp + "stats"), filter: {terms: {nodeName: $ns}}}},
         {add: {index: $fi, alias: ($pp + "files"), filter: {terms: {node: $ns}}}},
         ($plain | split(" ")[] | select(. != "") | split("=") | {add: {index: .[1], alias: ($pp + .[0])}})])}' |
      req POST /_aliases @- >/dev/null
    for g in $(printf '%s' "$STALE" | jq -r '[.[].g] | unique[]'); do
      curl -sf -X DELETE "$ES/${PREFIX}vg${g}_queries_v30,${PREFIX}vg${g}_files_v30" >/dev/null || true
      curl -sf -X DELETE "$ES/_template/${PREFIX}vg${g}_sessions3_template" >/dev/null || true
      rm -f "${OUT:-/nonexistent}/viewer-vg$g.env"
    done
    i=0
    while [ $i -lt "$N" ]; do
      viewer_prefix_extras "${PREFIX}vg${i}_"
      if [ -n "$OUT" ]; then
        mkdir -p "$OUT"
        printf 'ARKIME__prefix=%s\nARKIME__usersPrefix=%s\nARKIME__usersElasticsearch=%s\nARKIME__cronQueries=false\n' \
          "${PREFIX}vg${i}_" "$PREFIX" "$UES" > "$OUT/viewer-vg$i.env"
      fi
      i=$((i + 1))
    done
    if [ -n "$PNAME" ]; then
      PDOC=$(curl -sS "$ES/${PREFIX}parliament/_doc/$PNAME" | jq -c '._source // null')
      PDOC=$(printf '%s' "$PDOC" | jq -c --arg name "$PNAME" --arg p "$PREFIX" --arg t "$TITLE" --arg u "$URLT" --argjson n "$N" '
        (. // {name: $name, groups: [], settings: {general: {}}}) |
        .groups = ([.groups[]? | select(.id != ($p + "vg"))] + [{id: ($p + "vg"), title: $t,
          description: "one stock viewer per node group (scripts/viewer-scale.sh groups)",
          clusters: [range($n) as $i | {id: ($p + "vg\($i)"), title: "\($t) \($i)", url: ($u | gsub("\\{N\\}"; "\($i)")),
            hideDeltaBPS: false, hideDeltaTDPS: false, hideMonitoring: false, hideArkimeNodes: false,
            hideDataNodes: false, hideTotalNodes: false}]}])')
      req PUT "/${PREFIX}parliament/_doc/$PNAME?refresh=true" "$PDOC" >/dev/null
    fi
    printf '%s' "$GROUPS_J" | jq -r --arg p "$PREFIX" 'to_entries | sort_by(.key | tonumber)[] | "  \($p)vg\(.key)_: \(.value | length) nodes"'
    echo "OK $TOTAL nodes in $N groups of <= $SIZE${PNAME:+, Parliament $PNAME group \"$TITLE\" (${URLT})}${OUT:+, env files in $OUT}"
    ;;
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
    viewer_prefix_extras "$PP"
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
    for a in $(req GET "/_alias/${PREFIX}vg*_stats" | jq -r '[.[].aliases | keys[]] | sort_by(ltrimstr("'"$PREFIX"'vg") | split("_")[0] | tonumber? // 0)[]'); do
      echo "$a: $(req GET "/$a/_count" | jq .count) docs (node group viewer, <= 1000)"
    done
    if [ -n "$PPREFIX" ]; then
      echo "${PPREFIX}stats: $(req GET "/${PPREFIX}stats/_count" | jq .count) docs (Parliament viewer)"
    fi
    ;;
  *) echo "unknown command $CMD" >&2; exit 2 ;;
esac
