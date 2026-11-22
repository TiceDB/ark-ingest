#!/bin/sh
# Run every fuzz target for SECS seconds each (default 60), JOBS targets at a time (default 1).
# Needs a nightly toolchain and cargo-fuzz. Seeds: fuzz/seeds.py (run automatically when corpus/ is missing).
#   fuzz/run-all.sh [SECS] [target...]        exit status non-zero when any target found a crash
cd "$(dirname "$0")"
SECS=${1:-60}
[ $# -gt 0 ] && shift
TARGETS=${*:-$(cargo +nightly fuzz list)}
JOBS=${JOBS:-1}
PCAPS=${ARKIME_PCAPS:-/home/ubuntu/arkime/tests/pcap}
[ -d corpus ] || python3 seeds.py "$PCAPS" corpus || exit 2
cargo +nightly fuzz build -O || exit 2
mkdir -p logs
fail=0
run() {
  t=$1
  # WISE field definitions publish a new field registry snapshot and leak the old one by design
  # (src/field.rs define_runtime; capped at 1024 fields), which LeakSanitizer would report.
  extra=""
  [ "$t" = wise_reply ] && extra="-detect_leaks=0"
  ASAN_OPTIONS=${extra:+detect_leaks=0} cargo +nightly fuzz run -O "$t" -- -max_total_time="$SECS" -timeout=20 -rss_limit_mb=3072 -max_len=65536 $extra \
    >"logs/$t.log" 2>&1
  rc=$?
  echo "$t: rc=$rc $(grep -a -E '^Done' "logs/$t.log" | tail -1)"
  return $rc
}
n=0
pids=""
for t in $TARGETS; do
  run "$t" &
  pids="$pids $!"
  n=$((n + 1))
  if [ $n -ge "$JOBS" ]; then
    for p in $pids; do wait "$p" || fail=1; done
    pids=""
    n=0
  fi
done
for p in $pids; do wait "$p" || fail=1; done
ls artifacts/*/crash-* artifacts/*/timeout-* artifacts/*/oom-* 2>/dev/null && fail=1
exit $fail
