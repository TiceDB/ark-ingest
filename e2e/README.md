# Viewer end-to-end harness

Runs the **unmodified** Arkime viewer (`/home/ubuntu/arkime/viewer`, da152a668) against Elasticsearch and
checks, through the viewer's REST API, what an ingest tool wrote. The same checks run on data ingested by
upstream `capture` and by ark-ingest; `compare-reports.py` then proves they behave identically.

Everything uses its own index prefix (`e2ea`, `e2eb`, ...). Indices are only ever deleted by exact name.
Node is `e2e` (`E2E_NODE`), viewer user `admin`/`admin` (digest auth), node 22 is auto-extracted to
`/home/ubuntu/node22` if `node` is not on PATH. Generated configs/logs go to `e2e/run/<prefix>/`.

## Files
| file | purpose |
|---|---|
| `setup-prefix.sh <prefix>` | `db.pl --prefix <prefix> init` + `addUser.js admin admin --admin --remove` |
| `viewer.ini` | viewer config template (`isLocalViewRegExp=.*`, `authMode=digest`, prefix/port substituted) |
| `start-viewer.sh <prefix> <port>` / `stop-viewer.sh <prefix>` | run stock `node viewer.js -c run/<prefix>/viewer.ini -n e2e`, wait for `/api/stats` 200 |
| `ingest-arkime.sh <prefix> <pcap...>` | upstream `capture -c run/<prefix>/capture.ini -n e2e --flush -r <abs pcap>...` (in place, no `--copy`); config = `oracle/compare.ini` + `prefix`, `autoGenerateId=false`, `enablePacketLen=false` |
| `ingest-ark.sh <prefix> <pcap...>` | same contract for ark-ingest (ES mode, in place); defaults to `../target/release/ark-ingest`, override with `ARK_INGEST_CMD` (see below) |
| `check.py` | the checks; writes a JSON report, exit 0 only if everything passed |
| `compare-reports.py a.json b.json [--strict]` | parity between two reports |
| `run-e2e.sh <prefix> <port> <report> <ingest-script> <pcap...>` | setup -> ingest -> start viewer -> check -> stop viewer |
| `cleanup-prefix.sh <prefix>` | stop viewer, delete `<prefix>_*` indices + templates by exact name |
| `baselines/upstream-sample10.json` | report of the upstream run below |
| `make-rewrite-inputs.sh`, `mkpcapng.py`, `baselines/upstream-rewrite12.json` | rewrite-mode e2e (below) |

## What check.py checks
Ground truth = all `<prefix>_sessions3-*` docs read directly from ES. Global (once):
- `GET /api/stats` node present, `GET /api/dstats` 200
- `GET /api/files` lists every files doc of the node, and every session `fileId`
- `GET /api/fields?array=true` (field list recorded)
- `GET /api/sessions` with `date=-1` and with `startTime/stopTime` covering the data: exactly the ES session set
- `GET /api/spiview` (facets incl. ipProtocol/node/protocol) counts match ES
- `GET /api/connections` (source.ip -> destination.ip) node set == ES ip set
- `GET /api/unique` (ipProtocol, destination.port, protocols) counts match ES
- `GET /api/sessions/pcap/sessions.pcap?ids=...` parses; packets == sum(network.packets)
- `POST /api/sessions/addtags` by id and by expression (with the `x-arkime-cookie` token like the UI),
  read back via `tags == X` search and the detail page, then `removetags`

Optional: `--field-search exp1,exp2,...` — per expression the viewer knows the field, ES maps its db field with
the type its kind needs (ip → `ip`, integer → `long`), and `exp == <most common ES value>` returns exactly the
sessions ES holds that value for; `--global-only` skips the per-session/pcap checks (packet-less flow docs).

Per session (all, or an even sample of `--sample 200`):
- `GET /api/session/<id>` JSON, `GET /api/session/<node>/<id>/detail` (HTML renders, no error)
- `GET .../packets` natural, hex and `showFrames=true` (no "Problem loading packets", no error alert;
  frames shown == min(pcap packets, 200))
- `GET /api/session/<node>/<id>.pcap`: valid pcap, packets == `network.packets`;
  sha256 of packet bytes (`payload_sha256`) and of timestamps+orig_len (`ts_sha256`)
- `GET /api/session/raw/<node>/<id>?type=src` (reassembled bytes hash)

`compare-reports.py` matches sessions by (ipProtocol, firstPacket, {src, dst}); HARD = endpoint ok/fail
parity, src/dst orientation, network.packets, lastPacket, pcap count + payload/ts hashes, both reports
PASS, same session count. SOFT (fail only with `--strict`) = packets-pane HTML hashes, raw hash,
spiview/unique/connections/files/stats/fields summaries.

## Commands (upstream proof run, ~40 s per run)
```bash
cd /home/ubuntu/ark-ingest/e2e
P=/home/ubuntu/arkime/tests/pcap
PCAPS="$P/http-301-get.pcap $P/dns-mx.pcap $P/dns-udp.pcap $P/https2-301-get.pcap $P/openssl-tls1_1.pcap \
       $P/smtp-zip.pcap $P/gre-erspan-vxlan.pcap $P/v6-http.pcap $P/icmp-frame-relay.pcap $P/sctp-www.pcap"

# step by step
./setup-prefix.sh e2ea
./ingest-arkime.sh e2ea $PCAPS
./start-viewer.sh e2ea 8931
python3 check.py --viewer http://127.0.0.1:8931 --es http://localhost:9200 --prefix e2ea --out run/upstream.json
./stop-viewer.sh e2ea

# or in one go
./run-e2e.sh e2ea 8931 run/upstream.json ./ingest-arkime.sh $PCAPS

# ark-ingest (once it has a CLI); same pcaps, other prefix/port
ARK_INGEST_CMD='/home/ubuntu/ark-ingest/target/release/ark-ingest -c {config} -n {node} {pcaps}' \
  ./run-e2e.sh e2eo 8932 run/ark.json ./ingest-ark.sh $PCAPS
python3 compare-reports.py run/upstream.json run/ark.json     # add --strict for full parity

./cleanup-prefix.sh e2ea; ./cleanup-prefix.sh e2eo
```
`ARK_INGEST_CMD` placeholders: `{config}` (the same capture.ini as upstream), `{node}`, `{prefix}`, `{es}`,
`{pcapdir}`, `{pcaps}`, `{rpcaps}` (`-r <abs>` each), `{statsjson}`. `COMPARE_INI` overrides the base config. ark-ingest must write the same ES docs (sessions3-*, files with `name` of a pcap
the viewer can open — original in place or a rewritten file under `{pcapdir}` — stats, dstats, sequence,
fields) using that node name.

## Rewrite mode (2026-11-21)
`make-rewrite-inputs.sh <dir>` builds `adb-nflog.pcapng` (adb.pcap LINKTYPE 228 + nflog.pcap 239, two IDBs, via
`mkpcapng.py`) and `http-no-length.pcap.zst`. Baseline `baselines/upstream-rewrite12.json` = upstream capture in place
on the 10 pcaps + adb.pcap, nflog.pcap, http-no-length.pcap (22 sessions). `E2E_VIEWER_EXTRA=<file>` appends e.g. a
`[keks]` section to the viewer config; `COMPARE_INI` gives ark-ingest the same section.
```bash
IN=$(./make-rewrite-inputs.sh run/rwinputs | tail -1); B=$PWD/../target/release/ark-ingest
ARK_INGEST_CMD="$B -c {config} -n {node} -o pcapWriteMethod=rewrite --stats-json {statsjson} {rpcaps}" \
  ./run-e2e.sh rwa 8942 run/rw-ark12.json ./ingest-ark.sh $PCAPS $IN
python3 compare-reports.py baselines/upstream-rewrite12.json run/rw-ark12.json
# encrypted: viewer and ingest both get [keks] rwkek1=...
printf '\n[keks]\nrwkek1=e2e kek passphrase one\n' > run/rw-keks.ini; cat ../oracle/compare.ini run/rw-keks.ini > run/rw-enc.ini
COMPARE_INI=run/rw-enc.ini E2E_VIEWER_EXTRA=run/rw-keks.ini ARK_INGEST_CMD="$B -c {config} -n {node} \
  -o pcapWriteMethod=rewrite -o simpleEncoding=aes-256-ctr -o simpleKEKId=rwkek1 --stats-json {statsjson} {rpcaps}" \
  ./run-e2e.sh rwc 8944 run/rw-enc.json ./ingest-ark.sh $PCAPS $IN
```
Results: 0 hard differences for forced rewrite on the 10 pcaps (vs `upstream-sample10.json`, 19 sessions) and, on
the 12 inputs (22 sessions, 13 rewritten files), for rewrite/zstd, aes-256-ctr + aes-192-cbc DEK (Arkime default),
aes-256-ctr + aes-256-gcm DEK with gzip, and default `auto` (3 rewritten files, rest in place). Soft differences:
only the files list and spiview `fileand` (file names).

Storage options (2026-11-22, same 12 inputs and baseline, two pcapDirs):
```bash
COMPARE_INI=run/rw-enc.ini E2E_VIEWER_EXTRA=run/rw-keks.ini ARK_INGEST_CMD="$B -c {config} -n {node} \
  -o pcapWriteMethod=rewrite -o simpleEncoding=xor-2048 -o simpleKEKId=rwkek1 -o simpleShortHeader=true \
  -o localPcapIndex=true -o 'pcapDir={pcapdir}/a;{pcapdir}/b' --stats-json {statsjson} {rpcaps}" \
  ./run-e2e.sh sta 8951 run/st-a.json ./ingest-ark.sh $PCAPS $IN
```
also `simpleCompression=none simpleEncoding=xor-2048 localPcapIndex=true simpleMaxQ=50 pcapWriteSize=65536
pcapDirAlgorithm=max-free-percent` and `simpleCompression=gzip simpleEncoding=aes-256-ctr
simpleDEKEncoding=aes-256-gcm simpleShortHeader=true pcapDirAlgorithm=max-free-bytes`: 22/22 sessions, 0 hard
differences each (soft: file names only). The viewer resolves localIndex triples because it runs with `-n e2e`.

## Result on upstream capture (2026-11-21)
10 pcaps -> 19 sessions (tcp, udp, icmp, icmpv6, sctp; http, dns, tls, http2, smtp, gre/erspan/vxlan, ipv6).
All 9 global checks and 7 x 19 per-session checks PASS; two independent upstream runs (`e2ea`, `e2eb`)
compare with 0 hard and 0 soft differences (`--strict`). Negative test: dropping one packetPos entry and
deleting one session doc in `e2eb` made `check.py` fail (pcap 9 vs network.packets 10, sessions.pcap
233 vs 234) and `compare-reports.py` report 8 hard differences.

## Grouped index mode + interface deletion (`grouped-e2e.sh`)
`./grouped-e2e.sh [prefix=e2eg] [viewer-port=8941] [coordinator-port=8391]` — db.pl init, clone the
sessions3 templates for `<prefix>_g*_sessions3-*` (`scripts/grouped-indices.py templates`), start the
coordinator (`indexMode: grouped`, Postgres schema `e2e_<prefix>`), register 4 pcaps each for interfaces
`ifa`/`ifb` (bin-packed into groups 1/2), `lease-worker.py` runs `ark-ingest -n <node> --index-group <g>`
per lease, stock viewer with `queryExtraIndices`, `check.py --node if-ifa,if-ifb --sessions-index
'<prefix>_g*_sessions3-*' --tag-wait 90`; then `POST /v1/interfaces/ifa/delete` and `check.py --node if-ifb
--absent-nodes if-ifa` (viewer: no sessions/stats/files of if-ifa; ES: sessions, files, stats, dstats,
sequence gone). Everything is cleaned up at the end (`KEEP=1` keeps it). ~6 min (tag visibility waits for
the 60 s refresh interval: the viewer refreshes only `<prefix>_sessions3*` after tagging).
