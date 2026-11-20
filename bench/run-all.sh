#!/bin/bash
# Full benchmark: Arkime capture vs ark-ingest, parse-only (dryrun) and Elasticsearch modes.
# Run on an otherwise idle machine. Results are appended to bench/results.jsonl.
#
#   bench/run-all.sh [repeats]
#
# Env: ARKIME (default /home/ubuntu/arkime), DATA (default /home/ubuntu/bench-data), ES.
set -u
REPEATS=${1:-3}
HERE=$(cd "$(dirname "$0")" && pwd)
ARKIME=${ARKIME:-/home/ubuntu/arkime}
DATA=${DATA:-/home/ubuntu/bench-data}
ES=${ES:-http://localhost:9200}
OURS=$HERE/../target/release/ark-ingest
OUT=$HERE/results.jsonl
WORKLOADS=${WORKLOADS:-"scan mixed bulk scan5"}
THREADS=${THREADS:-"1 2"}

drop_sessions() { # delete session/files/stats docs for a prefix (index names must be explicit in ES 8)
  for idx in $(curl -s "$ES/_cat/indices/$1_sessions3-*?h=index"); do curl -s -XDELETE "$ES/$idx" >/dev/null; done
  for t in files stats dstats sequence; do
    curl -s -XPOST "$ES/$1_${t}/_delete_by_query?refresh=true" -H 'Content-Type: application/json' -d '{"query":{"match_all":{}}}' >/dev/null
  done
}

cd "$ARKIME/tests"  # Arkime resolves some relative paths from here
for rep in $(seq 1 "$REPEATS"); do
  for w in $WORKLOADS; do
    f=$DATA/$w.pcap
    [ -f "$f" ] || continue
    for t in $THREADS; do
      sed "s/^packetThreads=.*/packetThreads=$t/" "$HERE/conf/arkime-es.ini" > /tmp/bench-arkime.ini
      sed "s/^packetThreads=.*/packetThreads=$t/" "$HERE/conf/ours-es.ini" > /tmp/bench-ours.ini
      # parse only
      python3 "$HERE/measure.py" --label "arkime-dryrun-$w-t$t" --input "$f" --out "$OUT" -- \
        "$ARKIME/capture/capture" --dryrun -c /tmp/bench-arkime.ini -n bench -r "$f"
      python3 "$HERE/measure.py" --label "ours-dryrun-$w-t$t" --input "$f" --out "$OUT" -- \
        "$OURS" --dryrun -c /tmp/bench-ours.ini -n bench -r "$f"
      # Elasticsearch
      drop_sessions bencha
      python3 "$HERE/measure.py" --label "arkime-es-$w-t$t" --index-pattern 'bencha_sessions3-*' --input "$f" --out "$OUT" -- \
        "$ARKIME/capture/capture" -c /tmp/bench-arkime.ini -n bench -r "$f"
      drop_sessions bencho
      python3 "$HERE/measure.py" --label "ours-es-$w-t$t" --index-pattern 'bencho_sessions3-*' --input "$f" --out "$OUT" -- \
        "$OURS" -c /tmp/bench-ours.ini -n bench -r "$f"
    done
  done
done
