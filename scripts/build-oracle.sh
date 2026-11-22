#!/bin/sh
# Build the upstream Arkime capture binary (the parity oracle) at the pinned commit, capture only.
#   scripts/build-oracle.sh [--deps]       --deps: apt-get the OS build dependencies first (needs sudo)
# Env: ARKIME   checkout directory (default: oracle/arkime; cloned when missing)
#      ARKIME_REPO  clone source (default: https://github.com/arkime/arkime.git)
#      PIN      commit (default: the pinned oracle commit below)
# Uses OS packages instead of easybutton's thirdparty builds (same as `easybutton-build.sh --nothirdparty`)
# with lua and kafka disabled; python support is auto-detected (needed for oracle/python goldens).
# Result: $ARKIME/capture/capture. Regenerate goldens with: ARKIME=$ARKIME oracle/gen-goldens.sh
set -e
cd "$(dirname "$0")/.."
PIN=${PIN:-da152a668}
ARKIME=${ARKIME:-$PWD/oracle/arkime}
ARKIME_REPO=${ARKIME_REPO:-https://github.com/arkime/arkime.git}

if [ "$1" = "--deps" ]; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq git pkg-config g++ make flex bison dh-autoreconf libtool uuid-dev libmagic-dev \
    zlib1g-dev libffi-dev libssl-dev libyaml-dev libmaxminddb-dev libcurl4-openssl-dev libyara-dev \
    libglib2.0-dev libpcap-dev libnl-genl-3-dev libnghttp2-dev libzstd-dev python3-dev
fi

if [ ! -d "$ARKIME/.git" ]; then
  git clone --filter=blob:none "$ARKIME_REPO" "$ARKIME"
fi
git -C "$ARKIME" -c advice.detachedHead=false checkout -q "$PIN"
echo "oracle: arkime $(git -C "$ARKIME" rev-parse --short=9 HEAD)"

cd "$ARKIME"
[ -x configure ] || ./bootstrap.sh
[ -f Makefile ] || ./configure --prefix=/opt/arkime --with-lua=no --with-kafka=no
make -C capture -j"$(nproc)"
./capture/capture --version | head -1
