#!/bin/sh
# CI only: create $ARKIME (default /home/ubuntu/arkime) as an empty directory owned by the runner user, for the
# upstream checkout. The oracle configs and tests refer to that path, and it must be the real path (not a
# symlink): oracle/filenameops matches filenameOps regexes against the pcap's real path, so the goldens
# depend on it. On some hosted runners the runner user could not traverse /home/ubuntu (most likely an
# existing `ubuntu` user with a mode 0750 home), so grant search (x) permission on the parent.
#   scripts/ci-arkime-dir.sh
set -eu
ARKIME=${ARKIME:-/home/ubuntu/arkime}
PARENT=$(dirname "$ARKIME")
sudo mkdir -p "$ARKIME"
sudo chmod a+x "$PARENT"
sudo chown "$(id -u):$(id -g)" "$ARKIME"
