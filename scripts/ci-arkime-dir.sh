#!/bin/sh
# CI only: create $ARKIME (default /home/ubuntu/arkime) as an empty directory owned by the runner user, for the
# upstream checkout. The oracle configs and tests refer to that path, and it must be the real path (not a
# symlink): oracle/filenameops matches filenameOps regexes against the pcap's real path, so the goldens
# depend on it. Some hosted runner machines already have an `ubuntu` user whose home is mode 0750; grant
# search (x) permission on the parent so the runner user can reach the checkout.
#   scripts/ci-arkime-dir.sh
set -eu
ARKIME=${ARKIME:-/home/ubuntu/arkime}
PARENT=$(dirname "$ARKIME")
sudo mkdir -p "$ARKIME"
sudo chmod a+x "$PARENT"
sudo chown "$(id -u):$(id -g)" "$ARKIME"
