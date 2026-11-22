#!/bin/sh
# Stop the dev stack. Data (ES + Postgres volumes) is kept unless -v is given.
#   dev/down.sh [-v]
cd "$(dirname "$0")"
mkdir -p run
if [ -z "$DOCKER" ]; then
  if docker info >/dev/null 2>&1; then DOCKER=docker; else DOCKER="sudo docker"; fi
fi
[ -f run/compose.env ] || printf 'ARKIME_SRC=/nonexistent\n' > run/compose.env
$DOCKER compose --env-file run/compose.env -f docker-compose.yml down "$@"
