#!/bin/sh
# magicMode parity (parsers.c arkime_parsers_magic): every corpus pcap with an http/email/http2 body,
# upstream capture vs ark-ingest, for magicMode=libmagic, libmagicnotext and both (system libmagic).
#   oracle/magic/run.sh golden|compare
set -e
cd "$(dirname "$0")/../.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-$PWD/target/release/ark-ingest}
TMP=${TMPDIR:-/tmp}/ark-magic-$$
mkdir -p "$TMP"
MODES="libmagic libmagicnotext both"
PCAPS=$(cat oracle/magic/pcaps.txt)
run() { # $1 out dir, $2 binary
  for m in $MODES; do
    sed "s/^magicMode=.*/magicMode=$m/" oracle/compare.ini >"$TMP/$m.ini"
    mkdir -p "$1/$m"
    for b in $PCAPS; do
      (cd "$ARKIME/tests" && "$2" --tests -c "$TMP/$m.ini" -n test -r "pcap/$b.pcap" 2>"$1/$m/$b.raw" >/dev/null) || echo "FAILED: $m $b"
    done
  done
}
case ${1:-compare} in
  golden) rm -rf oracle/magic/goldens; run "$PWD/oracle/magic/goldens" "$ARKIME/capture/capture" ;;
  compare)
    rm -rf out/magic
    run "$PWD/out/magic" "$BIN"
    rc=0
    for m in $MODES; do
      python3 oracle/compare.py "oracle/magic/goldens/$m" "out/magic/$m" >"$TMP/$m.cmp" 2>&1 || rc=1
      echo "== magicMode=$m"; sed 's/^/  /' "$TMP/$m.cmp"
    done
    # totals over all modes (the summary lines scripts/all-oracles.sh reads)
    cat "$TMP"/*.cmp | awk '
      /^golden_sessions/ {g+=$2} /^sessions_identical/ {si+=$2}
      /^files_identical/ {split($2,a,"/"); fi+=a[1]; ft+=a[2]}
      /^field_values/ {split($2,a,"/"); vi+=a[1]; vt+=a[2]}
      END {printf "golden_sessions      %d\nsessions_identical   %d\nfiles_identical      %d/%d\nfield_values         %d/%d = %.2f%%\n", g, si, fi, ft, vi, vt, vt ? 100*vi/vt : 0}'
    rm -rf "$TMP"
    exit $rc ;;
esac
rm -rf "$TMP"
