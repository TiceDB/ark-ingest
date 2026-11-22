#!/bin/sh
# Run one .github/workflows/ci.yml job locally with nektos/act (see docs/CI.md "Running CI locally with act").
#   dev/act.sh <job> [extra act flags]      e.g. dev/act.sh lint ; dev/act.sh deny --matrix manifest:Cargo.toml
# Env: ACT_DOCKER_HOST  docker daemon act drives (default tcp://127.0.0.1:23750, the isolated dind from
#                       `dev/act.sh --dind-up`; the job's services publish host ports 5432/9200, which an
#                       isolated daemon keeps clear of anything already listening on this machine)
#      ARKIME_SRC       local upstream Arkime checkout (must contain the pinned commit; default /home/ubuntu/arkime),
#                       bind-mounted read-only and substituted for github.com/arkime/arkime.git via git insteadOf
#                       (.actrc), so test/oracle/fuzz-smoke clone it without network
#      ACT              act binary (default: act on PATH, else ~/go/bin/act)
# dev/act.sh --dind-up / --dind-down   start / remove the dind daemon (its images live in volume act-dind-data)
set -e
cd "$(dirname "$0")/.."
ARKIME_SRC=${ARKIME_SRC:-/home/ubuntu/arkime}
ACT_DOCKER_HOST=${ACT_DOCKER_HOST:-tcp://127.0.0.1:23750}
ACT=${ACT:-$(command -v act || echo "$HOME/go/bin/act")}
DOCKER=${DOCKER:-sudo docker}

case "$1" in
  --dind-up)
    # the dind daemon resolves bind-mount sources in its own filesystem, so ARKIME_SRC is mounted into it too
    $DOCKER run -d --name act-dind --privileged -v act-dind-data:/var/lib/docker \
      -v "$ARKIME_SRC:$ARKIME_SRC:ro" -p 127.0.0.1:23750:2375 -e DOCKER_TLS_CERTDIR= \
      docker:28.5.1-dind --host=tcp://0.0.0.0:2375 --tls=false
    exit 0 ;;
  --dind-down)
    $DOCKER rm -f act-dind && $DOCKER volume rm act-dind-data
    exit 0 ;;
esac

job=${1:?usage: dev/act.sh <job> [act flags]}
shift
DOCKER_HOST=$ACT_DOCKER_HOST exec "$ACT" -W .github/workflows/ci.yml -j "$job" \
  --container-daemon-socket=- --no-cache-server --artifact-server-path "${TMPDIR:-/tmp}/act-artifacts" \
  --container-options "--volume=$ARKIME_SRC:/home/ubuntu/arkime-src:ro" "$@"
