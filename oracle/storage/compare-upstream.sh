#!/bin/bash
# Byte comparison of writer-simple options with upstream capture --copy (needs ES, db.pl init per
# prefix; uses throw-away prefixes stu<n>_ and the given ES only).
#   ES_URL=http://localhost:29250 oracle/storage/compare-upstream.sh
# For each option set: upstream capture -r arkime_synthetic.pcap --copy (packetThreads=1), then
# crates/arkime-pcap/examples/compare_arkime re-writes the records of that file with our writer
# (same DEK for encrypted files) and compares bytes, and checks every session's packetPos (gap0 or
# localIndex triples via the upstream index file).
set -uo pipefail
cd "$(dirname "$0")/../.."
ARKIME=${ARKIME:-/home/ubuntu/arkime}
ES=${ES_URL:?set ES_URL to a scratch Elasticsearch}
CMP=$PWD/target/release/examples/compare_arkime
OUT=$PWD/out/storage-upstream
KEK="storage oracle kek one"
rm -rf "$OUT"; mkdir -p "$OUT"
[ -x "$CMP" ] || cargo build --release -j1 -p arkime-pcap --example compare_arkime
i=0
run() { # $1 name, $2 compression, $3.. extra config lines
  local name=$1 comp=$2; shift 2
  i=$((i + 1)); local p=stu$i d=$OUT/$name
  mkdir -p "$d/pcap"
  (cd "$ARKIME/db" && echo INIT | perl db.pl --prefix $p "$ES" init >/dev/null 2>&1)
  { sed -e "s|^prefix=.*|prefix=$p|" -e "s|^elasticsearch=.*|elasticsearch=$ES|" -e "s|^pcapDir=.*|pcapDir=$d/pcap|" oracle/compare.ini
    printf 'pcapWriteMethod=simple-nodirect\npacketThreads=1\nsimpleCompression=%s\n' "$comp"
    for l in "$@"; do echo "$l"; done
    printf '\n[keks]\nstkek=%s\n' "$KEK"; } > "$d/capture.ini"
  (cd "$ARKIME/tests" && ../capture/capture -c "$d/capture.ini" -n stnode -r pcap/arkime_synthetic.pcap --copy > "$d/capture.log" 2>&1)
  curl -s -XPOST "$ES/${p}_files/_refresh" >/dev/null; curl -s -XPOST "$ES/${p}_sessions3-*/_refresh" >/dev/null
  curl -s "$ES/${p}_files/_search?size=10" | python3 -c 'import json,sys; h=json.load(sys.stdin)["hits"]["hits"]; assert len(h)==1, len(h); print(json.dumps(h[0]["_source"]))' > "$d/filedoc.json"
  curl -s "$ES/${p}_sessions3-*/_search?size=10000&_source=packetPos" > "$d/sessions.json"
  local f num; f=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["name"])' "$d/filedoc.json")
  num=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["num"])' "$d/filedoc.json")
  echo "== $name ($comp $*): $(basename "$f")"
  "$CMP" "$f" "$comp" "$d/sessions.json" "$num" --files-doc "$d/filedoc.json" --kek "$KEK" | grep -E "encrypted|byte-identical|sessions|short header"
}
run xor-none none simpleEncoding=xor-2048 simpleKEKId=stkek
run xor-zstd zstd simpleEncoding=xor-2048 simpleKEKId=stkek simpleDEKEncoding=aes-256-gcm
run xor-gzip gzip simpleEncoding=xor-2048 simpleKEKId=stkek
run short-none none simpleShortHeader=true
run short-zstd zstd simpleShortHeader=true
run short-aes-gzip gzip simpleShortHeader=true simpleEncoding=aes-256-ctr simpleKEKId=stkek
run localindex-none none localPcapIndex=true
run localindex-zstd zstd localPcapIndex=true
run localindex-short-xor-zstd zstd localPcapIndex=true simpleShortHeader=true simpleEncoding=xor-2048 simpleKEKId=stkek
