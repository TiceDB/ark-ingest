#!/bin/bash
# Usage: make-nfcapd.sh DATADIR [NFDUMP16_BINDIR [S390X_ROOT]]
# Replays DATADIR/{netflow1,netflow5,netflow7,netflow9,ipfix}.pcap (from flowgen.py) into real nfcapd
# collectors and writes, per nfdump version, the same flows in every block compression it supports:
#   nfdump >= 1.7 (nfcapd/nfdump in PATH, file layout 2):  DATADIR/nfcapd17.{none,lzo,bz2,lz4,zstd}
#   nfdump 1.6.x (NFDUMP16_BINDIR, file layout 1):         DATADIR/nfcapd16.{none,lzo,bz2,lz4}
#   nfdump 1.7 on a big-endian host (S390X_ROOT: Ubuntu's s390x nfdump package + libs extracted there,
#   run with qemu-s390x):                                  DATADIR/nfcapdbe.{none,lzo,bz2,lz4,zstd}
# plus nfdump's own view of each file: DATADIR/<file>.txt (`nfdump -r FILE -q -N -o fmt:...` with times,
# endpoints, in/out counters, exporter, flags, VLAN and the values behind the flow.* fields; run with the
# nfdump that wrote it).
# tests/flows/verify_nfdump.py compares ark-ingest's documents to these.
# Build nfdump 1.6:  git clone -b v1.6.25 https://github.com/phaag/nfdump && cd nfdump &&
#                    ./autogen.sh && ./configure --prefix=$HOME/nfdump16 && make CFLAGS="-O1 -fcommon" install
set -euo pipefail
D=$(cd "${1:?usage: make-nfcapd.sh DATADIR [NFDUMP16_BINDIR]}" && pwd)
N16=${2:-}
BE=${3:-}
HERE=$(cd "$(dirname "$0")" && pwd)
PORT=$((20000 + RANDOM % 20000))
FMT='fmt:%ts|%te|%pr|%sa|%sp|%da|%dp|%ipkt|%ibyt|%opkt|%obyt|%ra|%flg|%svln|%eng|%nh|%nhb|%sas|%das|%nas|%pas|%in|%out|%smk|%dmk|%stos|%end|%dvln|%mpls1|%mpls2|%xsa|%xda|%xsp|%xdp|%evt'
# nfdump 1.6 built without NSEL has no NAT tokens (and stores no NAT extensions)
FMT16=${FMT%|%xsa*}
export TZ=UTC

collect() {  # collect BIN_NFCAPD WORKDIR VERSION
  local nfcapd=$1 w=$2 ver=$3
  if [ "$ver" = be ]; then
    "$nfcapd" -w "$w" -p "$PORT" -t 3600 -P "$w/pid" > "$w/log" 2>&1 &
  elif [ "$ver" = 16 ]; then
    "$nfcapd" -l "$w" -p "$PORT" -t 3600 -T all -P "$w/pid" > "$w/log" 2>&1 &
  else
    "$nfcapd" -w "$w" -p "$PORT" -t 3600 -P "$w/pid" > "$w/log" 2>&1 &
  fi
  sleep 1
  for f in netflow1 netflow5 netflow7 netflow9 ipfix; do
    python3 "$HERE/replay_udp.py" "$D/$f.pcap" 127.0.0.1 "$PORT" > /dev/null
  done
  sleep 1
  kill -INT "$(cat "$w/pid")"
  for _ in $(seq 1 50); do [ -e "$w/pid" ] || break; sleep 0.2; done
  ls "$w"/nfcapd.2* | head -1
}

W=$(mktemp -d)
trap 'for p in "$W"/*/pid; do [ -e "$p" ] && kill "$(cat "$p")" 2>/dev/null; done; rm -rf "$W"' EXIT

mkdir -p "$W/17"
F=$(collect nfcapd "$W/17" 17)
for z in none lzo bz2 lz4 zstd; do
  if [ $z = none ]; then nfdump -r "$F" -z=0 -w "$D/nfcapd17.$z"; else nfdump -r "$F" -z=$z -w "$D/nfcapd17.$z"; fi
  nfdump -r "$D/nfcapd17.$z" -q -N -o "$FMT" > "$D/nfcapd17.$z.txt"
done

if [ -n "$N16" ]; then
  mkdir -p "$W/16"
  F=$(collect "$N16/nfcapd" "$W/16" 16)
  for z in none lzo bz2 lz4; do
    case $z in none) o="";; lzo) o=-z;; bz2) o=-j;; lz4) o=-y;; esac
    "$N16/nfdump" -r "$F" $o -w "$D/nfcapd16.$z"
    "$N16/nfdump" -r "$D/nfcapd16.$z" -q -N -o "$FMT16" > "$D/nfcapd16.$z.txt"
  done
fi
if [ -n "$BE" ]; then
  # Ubuntu s390x packages: nfdump libc6 libgcc-s1 libbz2-1.0 liblz4-1 libzstd1 libxxhash0 (dpkg-deb -x into S390X_ROOT,
  # plus a lib -> usr/lib symlink there)
  export QEMU_LD_PREFIX=$BE
  be_nfcapd() { qemu-s390x "$BE/usr/bin/nfcapd" "$@"; }
  be_nfdump() { qemu-s390x "$BE/usr/bin/nfdump" "$@"; }
  mkdir -p "$W/be"
  printf '#!/bin/sh\nexec qemu-s390x "%s/usr/bin/nfcapd" "$@"\n' "$BE" > "$W/be-nfcapd" && chmod +x "$W/be-nfcapd"
  F=$(collect "$W/be-nfcapd" "$W/be" be)
  for z in none lzo bz2 lz4 zstd; do
    if [ $z = none ]; then be_nfdump -r "$F" -z=0 -w "$D/nfcapdbe.$z"; else be_nfdump -r "$F" -z=$z -w "$D/nfcapdbe.$z"; fi
    be_nfdump -r "$D/nfcapdbe.$z" -q -N -o "$FMT" > "$D/nfcapdbe.$z.txt"
  done
fi
ls -la "$D"/nfcapd*[a-z0-9]
