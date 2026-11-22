#!/bin/sh
# Python parity: run Arkime capture (goldens) or ark-ingest on oracle/python/cases.txt.
#   run.sh golden   -> oracle/python-goldens/<case>-<pcap>.raw   (upstream capture, disablePython=false)
#   run.sh ours     -> out/python/<case>-<pcap>.raw              (ark-ingest)
#   run.sh compare  -> both + compare.py
# PYOPTS: extra ark-ingest options, e.g. PYOPTS="-o pythonMode=per-shard -o packetThreads=2"
set -e
cd "$(dirname "$0")/../.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-target/release/ark-ingest}
# python.ini's pluginsDir names oracle/python/plugins of one checkout; point it at this one
INI=${TMPDIR:-/tmp}/ark-python-$$.ini
sed "s#^pluginsDir=\(.*\);[^;]*/oracle/python/plugins#pluginsDir=\1;$PWD/oracle/python/plugins#" oracle/python/python.ini >"$INI"
trap 'rm -f "$INI"' EXIT
mode=${1:-compare}
# drop Python tracebacks that Arkime's PyErr_Print writes into the --tests stream (stderr)
clean() { grep -vE '^(Traceback |  File "|    |[A-Za-z_.]*(Error|Exception)(:|$))' || true; }
run() { # $1=out dir $2=binary
  mkdir -p "$1"
  grep -v '^#' oracle/python/cases.txt | while IFS='|' read -r name plugins pcaps extra; do
    name=$(echo $name); plugins=$(echo $plugins); extra=$(echo $extra)
    opt=""; [ -n "$extra" ] && opt="-o $extra"
    for p in $(echo $pcaps | tr ',' ' '); do
      b=$(basename "$p" .pcap)
      if [ "$2" = arkime ]; then
        (cd "$ARKIME/tests" && ../capture/capture --tests -c "$INI" -n test -o disablePython=false -o "plugins=$plugins" $opt -r "pcap/$p" 2>&1 >/dev/null) | clean > "$1/$name-$b.raw"
      else
        "$BIN" --tests -c "$INI" -n test -o disablePython=false -o "plugins=$plugins" $opt $PYOPTS -r "$ARKIME/tests/pcap/$p" 2>"$1/$name-$b.raw" >"$1/$name-$b.log" || echo "FAILED: $name $b"
      fi
    done
  done
}
case $mode in
  golden) run oracle/python-goldens arkime ;;
  golden-case) # regenerate only the cases named in $2 (comma separated)
    run "$INI.out" arkime; for c in $(echo "$2" | tr ',' ' '); do cp "$INI.out/$c"-*.raw oracle/python-goldens/; done
    rm -rf "$INI.out" ;;
  ours) run out/python ours ;;
  compare) shift; run out/python ours; python3 oracle/compare.py oracle/python-goldens out/python "$@" ;;
esac
