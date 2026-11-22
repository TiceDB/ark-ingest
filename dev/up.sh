#!/bin/sh
# Start the dev stack (dev/docker-compose.yml), initialise the Arkime indices for the dev prefix and
# create the viewer admin user. Idempotent: an existing prefix is kept (DEV_REINIT=1 wipes and re-inits).
#   dev/up.sh            then open http://127.0.0.1:28005 (user admin / admin)
# Env: ARKIME_SRC   upstream Arkime checkout at the pinned commit with node_modules + viewer/vueapp/dist
#                   (default /home/ubuntu/arkime, else oracle/arkime from scripts/build-oracle.sh)
#      DEV_PREFIX   index prefix (default dev)       DOCKER   docker command (default: docker, or sudo docker)
set -e
cd "$(dirname "$0")"
PIN=da152a668
PREFIX=${DEV_PREFIX:-dev}
ES=http://127.0.0.1:29200
if [ -z "$DOCKER" ]; then
  if docker info >/dev/null 2>&1; then DOCKER=docker; else DOCKER="sudo docker"; fi
fi

if [ -z "$ARKIME_SRC" ]; then
  for d in /home/ubuntu/arkime ../oracle/arkime; do
    [ -d "$d/viewer" ] && { ARKIME_SRC=$(cd "$d" && pwd); break; }
  done
fi
[ -d "$ARKIME_SRC/viewer" ] || { echo "ARKIME_SRC not found (run scripts/build-oracle.sh, then npm ci there)" >&2; exit 1; }
head=$(git -C "$ARKIME_SRC" rev-parse --short=9 HEAD 2>/dev/null || echo unknown)
[ "$head" = "$PIN" ] || echo "WARNING: $ARKIME_SRC is at $head, the oracle pin is $PIN" >&2
for f in node_modules viewer/vueapp/dist; do
  [ -e "$ARKIME_SRC/$f" ] || { echo "$ARKIME_SRC/$f missing: run 'npm ci && npm run viewer:bundle' there" >&2; exit 1; }
done
mkdir -p run
# compose variables go through an env file (sudo drops the caller's environment)
printf 'ARKIME_SRC=%s\nDEV_UID=%s\nDEV_GID=%s\n' "$ARKIME_SRC" "$(id -u)" "$(id -g)" > run/compose.env
DC="$DOCKER compose --env-file run/compose.env -f docker-compose.yml"
cat > run/viewer.ini <<INI
[default]
elasticsearch=http://elasticsearch:9200
prefix=$PREFIX
rotateIndex=monthly
pcapDir=/run-dev/pcap
viewPort=8005
viewHost=0.0.0.0
isLocalViewRegExp=.*
authMode=digest
httpRealm=Moloch
passwordSecret=devpassword
serverSecret=devserversecret
wiseHost=wise
wisePort=8081
spiDataMaxIndices=-1
parseSMTPHeaderAll=true
parseHTTPHeaderRequestAll=true
parseHTTPHeaderResponseAll=true

[user-setting-defaults]
timezone=gmt

[dev]
INI
cat > run/wise.ini <<INI
[wiseService]
port=8081
wiseHost=0.0.0.0
authMode=anonymous
usersElasticsearch=http://elasticsearch:9200
usersPrefix=$PREFIX

[file:ip]
file=/run-dev/ip.wise
tags=devwise
type=ip
format=tagger
INI
[ -f run/ip.wise ] || printf '#field:tags;shortcut:t\n10.0.0.1;t=dev-wise-ip\n' > run/ip.wise
cat > run/coordinator.yaml <<YAML
listen: 0.0.0.0:8090
database:
  url: postgres://arkingest:arkingest@postgres/arkingest
elasticsearch:
  url: http://elasticsearch:9200
  prefix: ${PREFIX}_
YAML
mkdir -p run/pcap

$DC up -d --wait elasticsearch postgres

if [ "${DEV_REINIT:-0}" = 1 ] || ! curl -sf "$ES/${PREFIX}_sequence" >/dev/null; then
  if perl -MJSON -MLWP::UserAgent -e1 2>/dev/null; then
    (cd "$ARKIME_SRC/db" && echo INIT | perl db.pl --prefix "$PREFIX" "$ES" init)
  else
    $DOCKER run --rm --network ark-dev_default -v "$ARKIME_SRC/db:/db:ro" perl:5-slim sh -c \
      "apt-get update -qq >/dev/null && apt-get install -y -qq libjson-perl libwww-perl >/dev/null && cd /db && echo INIT | perl db.pl --prefix $PREFIX http://elasticsearch:9200 init"
  fi
  $DC run --rm --no-deps viewer node addUser.js -c /run-dev/viewer.ini -n dev admin "Dev Admin" admin --admin --remove
fi

$DC up -d wise viewer coordinator
echo "waiting for viewer / WISE / coordinator ..."
ok=0
for i in $(seq 1 120); do
  v=$(curl -s -o /dev/null -w '%{http_code}' --digest -u admin:admin http://127.0.0.1:28005/api/stats || true)
  w=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:28081/sources || true)
  c=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:28090/healthz || true)
  if [ "$v" = 200 ] && [ "$w" = 200 ] && [ "$c" = 200 ]; then ok=1; break; fi
  sleep 2
done
$DC ps --format 'table {{.Service}}\t{{.State}}\t{{.Ports}}'
if [ $ok = 1 ]; then
  echo "dev stack ready: viewer http://127.0.0.1:28005 (admin/admin)  WISE :28081  coordinator :28090  ES :29200  PG :25432"
else
  echo "not ready: viewer=$v wise=$w coordinator=$c (see: $DC logs)" >&2
  exit 1
fi
