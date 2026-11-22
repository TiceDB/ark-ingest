#!/bin/sh
# Arkime 7 goldens: upstream dev7 capture --tests on every corpus pcap and oracle/arkime7/pcap
# (oracle/arkime7/compare.ini).
#   oracle/arkime7/gen-goldens.sh [OUT_DIR]     default OUT_DIR: oracle/arkime7-goldens
# ARKIME7: a built dev7 checkout (default /home/ubuntu/arkime-dev7), ARKIME: the corpus checkout.
set -e
ARKIME=${ARKIME:-/home/ubuntu/arkime}
ARKIME7=${ARKIME7:-/home/ubuntu/arkime-dev7}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${1:-$HERE/../arkime7-goldens}"
OUT=$(cd "${1:-$HERE/../arkime7-goldens}" && pwd)
CONF=$(mktemp)
sed "s|/home/ubuntu/arkime-dev7/|$ARKIME7/|g" "$HERE/compare.ini" >"$CONF"
# the corpus plus the Arkime 7 only cases (oracle/arkime7/pcap: ip6/overlapping fragments, mkfrags.py;
# raw UTF-8 DNS/mDNS/LLMNR names, mkdnsutf8.py)
for f in "$ARKIME"/tests/pcap/*.pcap "$HERE"/pcap/*.pcap; do
  b=$(basename "$f" .pcap)
  (cd "$ARKIME/tests" && "$ARKIME7/capture/capture" --tests -c "$CONF" -n test -r "$f" 2>"$OUT/$b.raw" >/dev/null)
done
rm -f "$CONF"
git -C "$ARKIME7" rev-parse --short HEAD >"$OUT/DEV7_COMMIT"
