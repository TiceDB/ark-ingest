#!/bin/sh
# CI only: make the upstream checkout DIR reachable at $ARKIME (default /home/ubuntu/arkime), the path the
# oracle configs and tests refer to. Some hosted runner machines already have an `ubuntu` user whose home
# directory is mode 0750, so the runner user could not traverse the symlink; grant search (x) permission.
#   scripts/ci-link-arkime.sh DIR
set -eu
DIR=$1
ARKIME=${ARKIME:-/home/ubuntu/arkime}
PARENT=$(dirname "$ARKIME")
sudo mkdir -p "$PARENT"
sudo chmod a+x "$PARENT"
sudo ln -sfn "$DIR" "$ARKIME"
test -d "$ARKIME/tests" || { echo "ci-link-arkime: $ARKIME/tests is not reachable" >&2; exit 1; }
