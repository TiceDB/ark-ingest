#!/bin/bash
# Ingest scan.pcap (500k) and mixed.pcap (280k ES docs) with upstream capture and ark-ingest into a deliberately
# hostile, temporary Elasticsearch 8.15 container (127.0.0.1:9311; toxiproxy on :9312/:18474) and count the docs
# exactly. Results: bench/es-stress-results.jsonl, table: bench/ES-STRESS.md. Never touches the ES on :9200.
#   bench/es-stress.sh [scenario...]   scenarios: baseline starved starved16 restart toxi watermark writeblock mapping (default: all)
# Env: ARKIME (upstream checkout, capture/capture built), DATA (pcaps), OURS (ark-ingest binary),
#      TOOLS (arkime,ours), WORKLOADS (scan,mixed), OUT (results jsonl).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OURS=${OURS:-$HERE/../target/release/ark-ingest}
[ -x "$OURS" ] || (cd "$HERE/.." && cargo build --release -j2) || exit 2
export OURS
OUT=${OUT:-$HERE/es-stress-results.jsonl}
SCEN=${*:-baseline starved starved16 restart toxi watermark writeblock mapping}
trap 'python3 "$HERE/es_stress.py" down' EXIT
for s in $SCEN; do
  python3 "$HERE/es_stress.py" scenario "$s" --tools "${TOOLS:-arkime,ours}" --workloads "${WORKLOADS:-scan,mixed}" --out "$OUT" || exit 1
done
python3 "$HERE/es_stress.py" table "$OUT"
