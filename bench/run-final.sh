#!/bin/bash
# Definitive benchmark driver (see bench/RESULTS.md). Appends one JSON line per run to bench/results-final.jsonl.
#   bench/run-final.sh PHASE [repeats]      PHASE = dryrun | python | mem | es | es-mp
# Env: ARKIME, DATA, ES (default http://localhost:9201), ES_CONTAINER (default bench-es),
#      SAFECAP (MemoryMax for "unconstrained" runs, protects the rest of the box), WORKLOADS, THREADS.
set -u
PHASE=$1; REPEATS=${2:-3}
HERE=$(cd "$(dirname "$0")" && pwd)
ARKIME=${ARKIME:-/home/ubuntu/arkime}
DATA=${DATA:-/home/ubuntu/bench-data}
export ES=${ES:-http://localhost:9201} ES_CONTAINER=${ES_CONTAINER:-bench-es}
export BENCH_LOGDIR=${BENCH_LOGDIR:-/home/ubuntu/bench-logs}
SAFECAP=${SAFECAP:-6G}
OURS=$HERE/../target/release/ark-ingest
UP=$ARKIME/capture/capture
OUT=${OUT:-$HERE/results-final.jsonl}
WORKLOADS=${WORKLOADS:-"scan mixed bulk scan5"}
THREADS=${THREADS:-"1 2"}
CONF=$BENCH_LOGDIR/conf; mkdir -p "$CONF" "$BENCH_LOGDIR"
MP="-o maxPackets=65535 -o maxPacketsInQueue=40000"
PY="-o disablePython=false -o pluginsDir=$HERE/py -o plugins=benchget.py"
declare -A PKTS=([scan]=500000 [scan5]=2500000 [mixed]=1160884 [bulk]=456252)

for t in 1 2; do
  for tool in arkime ours; do
    sed -e "s/^packetThreads=.*/packetThreads=$t/" -e "s#^elasticsearch=.*#elasticsearch=${ES/localhost/127.0.0.1}#" \
      "$HERE/conf/$tool-es.ini" > "$CONF/$tool-t$t.ini"
  done
done

drop_sessions() { # delete session/files/stats docs for a prefix (index names must be explicit in ES 8)
  for idx in $(curl -s "$ES/_cat/indices/$1_sessions3-*?h=index"); do curl -s -XDELETE "$ES/$idx" >/dev/null; done
  local tb; for tb in files stats dstats sequence; do
    curl -s -XPOST "$ES/$1_${tb}/_delete_by_query?refresh=true&conflicts=proceed" -H 'Content-Type: application/json' -d '{"query":{"match_all":{}}}' >/dev/null
  done
  curl -s -XPOST "$ES/_flush" >/dev/null; sleep 3
}

# run TOOL MODE WORKLOAD THREADS REP VARIANT [memmax] [extra opts...]
run() {
  local tool=$1 mode=$2 w=$3 t=$4 rep=$5 variant=$6 cap=$7; shift 7
  local f=$DATA/$w.pcap label="$tool-$mode-$w-t$t-$variant" sj="$BENCH_LOGDIR/stats-$$.json"
  local args=() m=(--label "$label" --input "$f" --packets "${PKTS[$w]}" --out "$OUT" --memmax "$cap"
    --meta tool=$tool --meta mode=$mode --meta workload=$w --meta threads=$t --meta rep=$rep --meta variant=$variant)
  [ "$mode" = es ] && m+=(--index-pattern "bench${tool:0:1}_sessions3-*")
  [ "$mode" = es ] || args+=(--dryrun)
  [ "$tool" = ours ] && { args+=(--stats-json "$sj"); m+=(--stats-json "$sj"); }
  case $variant in mp) args+=($MP) ;; py) args+=($PY) ;; esac
  local bin=$UP; [ "$tool" = ours ] && bin=$OURS
  [ "$mode" = es ] && drop_sessions "bench${tool:0:1}"
  python3 "$HERE/measure.py" "${m[@]}" -- "$bin" "${args[@]}" "$@" -c "$CONF/$tool-t$t.ini" -n bench -r "$f"
}

cd "$ARKIME/tests"  # Arkime resolves some relative paths from here
for rep in $(seq 1 "$REPEATS"); do
  case $PHASE in
  dryrun)
    for w in $WORKLOADS; do for t in $THREADS; do for v in default mp; do for tool in arkime ours; do
      run $tool dryrun $w $t $rep $v "$SAFECAP"
    done; done; done; done ;;
  python)
    for v in default py; do for tool in arkime ours; do run $tool dryrun mixed 1 $rep $v "$SAFECAP"; done; done ;;
  mem)
    for w in scan5 mixed; do for cap in 2G 1G 512M; do for tool in arkime ours; do
      run $tool dryrun $w 1 $rep mem$cap "$cap"
    done; done; done ;;
  es)
    for w in $WORKLOADS; do for t in $THREADS; do for tool in arkime ours; do
      run $tool es $w $t $rep default "$SAFECAP"
    done; done; done ;;
  es-mp)
    for w in $WORKLOADS; do for t in $THREADS; do for tool in arkime ours; do
      run $tool es $w $t $rep mp "$SAFECAP"
    done; done; done ;;
  esac
done
