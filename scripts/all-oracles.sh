#!/bin/sh
# Run every offline parity suite against the upstream capture goldens and print one summary.
#   corpus      scripts/parity.sh             (oracle/goldens, compare.ini)
#   rules       oracle/rules/gen.sh ours      (oracle/rules-goldens: rules, field ops, overrides, custom fields)
#   python      oracle/python/run.sh compare  (oracle/python-goldens)
#   filenameops oracle/filenameops/run.sh     (oracle/filenameops/goldens)
#   magic       oracle/magic/run.sh           (oracle/magic/goldens: magicMode=libmagic|libmagicnotext|both)
#   arkime7     oracle/arkime7/run.sh         (oracle/arkime7-goldens: dev7 capture, arkimeVersion=7; skipped without goldens)
# WISE parity (oracle/wise) needs ES + the stock WISE server and is not run here.
# Usage: scripts/all-oracles.sh [suite...]   Exit status 0 only when every suite run is 100% identical.
cd "$(dirname "$0")/.."
BIN=${BIN:-$PWD/target/release/ark-ingest}
export BIN
[ -x "$BIN" ] || cargo build --release -j1 || exit 2
LOGS=out/all-oracles
mkdir -p "$LOGS"
SUITES=${*:-corpus rules python filenameops magic arkime7}
fail=0
summary=""

run_suite() {
  name=$1
  log=$LOGS/$name.log
  case $name in
    corpus) scripts/parity.sh >"$log" 2>&1 ;;
    rules) oracle/rules/gen.sh ours >"$log" 2>&1 && python3 oracle/compare.py oracle/rules-goldens out/rules >>"$log" 2>&1 ;;
    python) oracle/python/run.sh compare >"$log" 2>&1 ;;
    filenameops) oracle/filenameops/run.sh compare >"$log" 2>&1 ;;
    magic) oracle/magic/run.sh compare >"$log" 2>&1 ;;
    arkime7) oracle/arkime7/run.sh >"$log" 2>&1 ;;
    *) echo "unknown suite: $name" >"$log"; return 2 ;;
  esac
}

for s in $SUITES; do
  if run_suite "$s"; then st=PASS; else st=FAIL; fail=1; fi
  files=$(grep -E '^files_identical' "$LOGS/$s.log" | awk '{print $2}')
  sess=$(grep -E '^sessions_identical' "$LOGS/$s.log" | awk '{print $2}')
  gold=$(grep -E '^golden_sessions' "$LOGS/$s.log" | awk '{print $2}')
  vals=$(grep -E '^field_values' "$LOGS/$s.log" | sed 's/^field_values *//')
  grep -q '^FAILED' "$LOGS/$s.log" && { st=FAIL; fail=1; }
  grep -q '^SKIPPED' "$LOGS/$s.log" && st=SKIP
  line=$(printf '%-12s %-4s files %-9s sessions %s/%s  values %s' "$s" "$st" "${files:-?}" "${sess:-?}" "${gold:-?}" "${vals:-?}")
  echo "$line"
  summary="$summary$line
"
done

echo "==== all-oracles summary (logs in $LOGS/) ===="
printf '%s' "$summary"
[ $fail = 0 ] && echo "ALL PASS" || echo "SOME SUITES FAILED"
exit $fail
