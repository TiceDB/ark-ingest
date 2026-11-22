#!/bin/sh
# Download the upstream test data files that are not in the arkime git repo (gitignored; upstream
# tests/tests.pl fetches them the same way): GeoLite2 City/ASN, the RIR ipv4 address space and OUI files.
# The unit tests, oracle/compare.ini and the golden generators read them from $ARKIME/tests.
#   scripts/fetch-test-data.sh [DIR]      default DIR: $ARKIME/tests (ARKIME default /home/ubuntu/arkime)
set -e
DIR=${1:-${ARKIME:-/home/ubuntu/arkime}/tests}
BASE=https://raw.githubusercontent.com/arkime/arkime-test-data/main
LFS=https://media.githubusercontent.com/media/arkime/arkime-test-data/main
cd "$DIR"
for f in ipv4-address-space.csv oui.txt GeoLite2-ASN.mmdb; do
  [ -s "$f" ] || curl -sSfL --retry 3 -o "$f" "$BASE/$f"
done
# git-lfs object: raw.githubusercontent.com serves only the pointer
[ -s GeoLite2-City.mmdb ] || curl -sSfL --retry 3 -o GeoLite2-City.mmdb "$LFS/GeoLite2-City.mmdb"
