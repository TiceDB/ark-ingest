# Shared settings for the e2e harness (sourced by the other scripts).
E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARKIME_DIR="${ARKIME_DIR:-/home/ubuntu/arkime}"
ES_URL="${ES_URL:-http://localhost:9200}"
E2E_NODE="${E2E_NODE:-e2e}"            # node name used by both capture and ark-ingest
E2E_USER="${E2E_USER:-admin}"
E2E_PASS="${E2E_PASS:-admin}"
RUN_DIR="${E2E_RUN_DIR:-$E2E_DIR/run}"  # generated configs, logs, pid files

if ! command -v node >/dev/null 2>&1; then
  if [ ! -x /home/ubuntu/node22/bin/node ]; then
    mkdir -p /home/ubuntu/node22
    tar -xJf "$ARKIME_DIR/node-v22.23.5-linux-arm64.tar.xz" -C /home/ubuntu/node22 --strip-components=1
  fi
  export PATH="/home/ubuntu/node22/bin:$PATH"
fi

check_prefix() {
  case "$1" in
    ""|*_|*[!a-z0-9]*) echo "prefix must be lowercase alnum without trailing _ (got '$1')" >&2; exit 1;;
  esac
}

# Render viewer.ini template for a prefix/port into $RUN_DIR/<prefix>/viewer.ini
render_config() {
  local prefix=$1 port=${2:-8999}
  mkdir -p "$RUN_DIR/$prefix"
  sed -e "s|@PREFIX@|$prefix|g" -e "s|@PORT@|$port|g" -e "s|@ES@|$ES_URL|g" \
      -e "s|@NODE@|$E2E_NODE|g" -e "s|@PCAPDIR@|$RUN_DIR/$prefix/pcap|g" \
      "$E2E_DIR/viewer.ini" > "$RUN_DIR/$prefix/viewer.ini"
  # E2E_VIEWER_DEFAULTS: extra [default] lines, e.g. queryExtraIndices for ark-ingest indexMode=grouped
  if [ -n "${E2E_VIEWER_DEFAULTS:-}" ]; then
    awk -v extra="$E2E_VIEWER_DEFAULTS" '/^\[user-setting-defaults\]/{print extra; print ""} {print}' \
      "$RUN_DIR/$prefix/viewer.ini" > "$RUN_DIR/$prefix/viewer.ini.tmp" && mv "$RUN_DIR/$prefix/viewer.ini.tmp" "$RUN_DIR/$prefix/viewer.ini"
  fi
  # E2E_VIEWER_EXTRA: file appended to the viewer config (e.g. a [keks] section for encrypted pcaps)
  if [ -n "${E2E_VIEWER_EXTRA:-}" ]; then cat "$E2E_VIEWER_EXTRA" >> "$RUN_DIR/$prefix/viewer.ini"; fi
  mkdir -p "$RUN_DIR/$prefix/pcap"
  echo "$RUN_DIR/$prefix/viewer.ini"
}

# Write the ingest config for <prefix> to $RUN_DIR/<prefix>/capture.ini and echo its path:
# oracle/compare.ini with prefix/elasticsearch/pcapDir overridden, autoGenerateId=false, enablePacketLen=false.
make_capture_config() {
  local prefix=$1
  local src=${COMPARE_INI:-$E2E_DIR/../oracle/compare.ini}
  local cfg="$RUN_DIR/$prefix/capture.ini"
  mkdir -p "$RUN_DIR/$prefix/pcap"
  sed -e "s|^prefix=.*|prefix=$prefix|" \
      -e "s|^elasticsearch=.*|elasticsearch=$ES_URL|" \
      -e "s|^autoGenerateId=.*|autoGenerateId=false|" \
      -e "s|^enablePacketLen=.*|enablePacketLen=false|" \
      -e "s|^pcapDir=.*|pcapDir=$RUN_DIR/$prefix/pcap|" \
      "$src" > "$cfg"
  local k
  for k in prefix autoGenerateId enablePacketLen; do
    grep -q "^$k=" "$cfg" || { echo "$k not set in $cfg" >&2; return 1; }
  done
  echo "$cfg"
}

# Refresh and print session/file counts for <prefix>
show_counts() {
  local prefix=$1
  curl -s -XPOST "$ES_URL/${prefix}_files,${prefix}_stats,${prefix}_dstats,${prefix}_sequence,${prefix}_fields/_refresh" >/dev/null || true
  curl -s -XPOST "$ES_URL/${prefix}_sessions3-*/_refresh" >/dev/null || true
  echo "sessions: $(curl -s "$ES_URL/${prefix}_sessions3-*/_count" | sed 's/.*"count":\([0-9]*\).*/\1/')" \
       " files: $(curl -s "$ES_URL/${prefix}_files/_count" | sed 's/.*"count":\([0-9]*\).*/\1/')"
}
