#!/bin/bash
# Usage: setup-prefix.sh <prefix>
# Initialise a fresh set of Arkime indices with <prefix>_ and create an admin user.
set -euo pipefail
source "$(dirname "$0")/common.sh"
PREFIX=${1:?usage: setup-prefix.sh <prefix>}
check_prefix "$PREFIX"
CFG=$(render_config "$PREFIX")

(cd "$ARKIME_DIR/db" && echo INIT | perl db.pl --prefix "$PREFIX" "$ES_URL" init)

cd "$ARKIME_DIR/viewer"
node addUser.js -c "$CFG" -n "$E2E_NODE" "$E2E_USER" "E2E Admin" "$E2E_PASS" --admin --remove
echo "setup done: prefix=${PREFIX}_ user=$E2E_USER config=$CFG"
