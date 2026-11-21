#!/bin/sh
# Proves files written by arkime-pcap are readable by the unmodified Arkime
# viewer (viewer/pcap.js + db.js fixPacketPos). Env: ARKIME_DIR, NODE.
set -e
cd "$(dirname "$0")/.."
exec cargo test -j1 --test roundtrip -- --ignored viewer --nocapture
