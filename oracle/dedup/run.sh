#!/bin/sh
# Packet dedup parity (capture/dedup.c vs src/dedup.rs), see PROGRESS.md.
#   oracle/dedup/run.sh        upstream capture and ark-ingest --tests on generated pcaps, compare
# dups-*: every packet duplicated with the same timestamp (half of the IPv4 copies with TTL-1):
#   upstream (wall clock) and ark-ingest (packet time) must agree exactly.
# replay-*: the file again 1 h later in packet time: upstream drops the replay (read within the same
#   wall-clock seconds), ark-ingest keeps it (= the session set of a run without dedup).
set -e
cd "$(dirname "$0")/../.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
BIN=${BIN:-$PWD/target/release/ark-ingest}
CAP=${CAP:-$ARKIME/capture/capture}
OUT=$PWD/out/dedup
rm -rf "$OUT"; mkdir -p "$OUT/in" "$OUT/up" "$OUT/ours" "$OUT/up-replay" "$OUT/ours-replay" "$OUT/nodedup-replay"
sed 's/^enablePacketDedup=.*/enablePacketDedup=true/' oracle/compare.ini > "$OUT/dedup.ini"
# v6-http and v6 are not used: they repeat a packet 2 s / 27 s later in packet time, which upstream (wall clock)
# drops as a duplicate and ark-ingest (packet time, dedupSeconds=2) keeps: the intended difference.
PCAPS="http-301-get dns-udp ipv6-in-ipv4 wireshark-dhcpv6 smtp-zip gre-erspan-vxlan https2-301-get sctp-www"
for b in $PCAPS; do
  python3 oracle/dedup/mkdups.py dups "$ARKIME/tests/pcap/$b.pcap" "$OUT/in/dups-$b.pcap"
  python3 oracle/dedup/mkdups.py replay "$ARKIME/tests/pcap/$b.pcap" "$OUT/in/replay-$b.pcap"
done
run() { # $1 binary, $2 config, $3 out dir, $4 file prefix
  for f in "$OUT"/in/$4-*.pcap; do
    n=$(basename "$f" .pcap)
    (cd "$ARKIME/tests" && "$1" --tests -c "$2" -n test -r "$f" 2>"$3/$n.raw" >"$3/$n.log") || echo "FAILED: $n"
  done
}
set +e
run "$CAP" "$OUT/dedup.ini" "$OUT/up" dups
run "$BIN" "$OUT/dedup.ini" "$OUT/ours" dups
echo "== dups: upstream vs ark-ingest (both dedup on)"
python3 oracle/compare.py "$OUT/up" "$OUT/ours"
run "$CAP" "$OUT/dedup.ini" "$OUT/up-replay" replay
run "$BIN" "$OUT/dedup.ini" "$OUT/ours-replay" replay
run "$BIN" "$PWD/oracle/compare.ini" "$OUT/nodedup-replay" replay
echo "== replay: ark-ingest dedup on vs dedup off (must be identical: the replay is kept)"
python3 oracle/compare.py "$OUT/nodedup-replay" "$OUT/ours-replay"
echo "== replay: upstream dedup on vs ark-ingest (expected to differ: upstream drops the replay)"
python3 oracle/compare.py "$OUT/up-replay" "$OUT/ours-replay" | grep -E "sessions|field_values"
