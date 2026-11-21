#!/bin/sh
# filenameOps parity (readers.c): tests/config.test.ini's filenameOps on the gre-* and dns-error pcaps
# (plus two non-matching pcaps), upstream capture vs ark-ingest, both reading the real path of the file.
#   oracle/filenameops/run.sh golden|compare
set -e
cd "$(dirname "$0")/../.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-$PWD/target/release/ark-ingest}
TMP=${TMPDIR:-/tmp}/ark-fnops-$$
mkdir -p "$TMP"
cp oracle/compare.ini "$TMP/fnops.ini"
grep '^filenameOps=' "$ARKIME/tests/config.test.ini" >> "$TMP/fnops.ini"
PCAPS="gre-sample gre-erspan gre-erspan-vxlan dns-error http-301-get dns-udp"
run() { # $1 out dir, $2 binary
  mkdir -p "$1"
  for b in $PCAPS; do
    (cd "$ARKIME/tests" && "$2" --tests -c "$TMP/fnops.ini" -n test -r "pcap/$b.pcap" 2>"$1/$b.raw" >"$1/$b.log") || echo "FAILED: $b"
  done
}
case ${1:-compare} in
  golden) run "$PWD/oracle/filenameops/goldens" "$ARKIME/capture/capture" ;;
  compare) run "$PWD/out/filenameops" "$BIN"; python3 oracle/compare.py oracle/filenameops/goldens out/filenameops ;;
esac
rm -rf "$TMP"
