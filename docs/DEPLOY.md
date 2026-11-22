# Deploying ark-ingest

This covers the container images (`docker/`), the Helm chart (`deploy/helm/ark-ingest`), the kind
test environment (`deploy/kind`) and the Grafana dashboard (`deploy/grafana`). Design background is in
PLAN.md §4.1 (components), §4.10 (Kubernetes and scaling), §4.13 (pcap storage) and §7.9 (viewer).

> Status: coordinator and lease-driven worker (`ark-ingest worker`) are complete; worker pods run the
> real worker (`worker.placeholder: false`, set true for idle placeholder pods).

## 1. Architecture

```
  pcap producers ──▶ shared RWX FS (/data/incoming/<interface>/...)
                          │   ▲                                 ▲
         scanner (leader) │   │ read pcaps / write checkpoints  │ read pcaps (same path)
                          ▼   │                                 │
  manifest POST ─▶ ark-coordinator ×2 ◀── leases (HTTP) ── workers small|standard|large ──▶ Elasticsearch
                          │          (Deployment per class, KEDA)                         ▲
                          ▼                                                               │
                      Postgres (ledger, streams, leases, jobs)        stock Arkime viewer ┘
```

| Component | Kind | Notes |
|---|---|---|
| `ark-coordinator` | Deployment, 2 replicas, PDB `minAvailable: 1` | Stateless. All replicas serve the HTTP API (`:8090`): manifest, leases, status, `/metrics`. One replica holds the Postgres advisory lock (`leader.lockKey`) and runs the scanner, max-wait timer and job runner. Migrations are applied at startup under their own advisory lock. |
| workers | One Deployment per class (`small`, `standard`, `large`) | Each pod is one memory budget. `ARK_MEMORY_BUDGET` = `worker.memoryBudgetPercent` (80 %) of the class memory limit. emptyDir (or hostPath) spill volume at `/spill`, shared FS at `/data`. `maxSurge: 0` rollouts; PDB `maxUnavailable: 1`. |
| KEDA `ScaledObject` | one per class (optional) | `postgresql` scaler running the backlog query against the control DB; connection string read from the worker's own `ARK_PG_URL` env. Scale to zero allowed. |
| Postgres | external DSN (default) or CloudNativePG `Cluster` | `postgres.url` / `postgres.existingSecret` / `postgres.cnpg.enabled`. |
| Arkime viewer | optional Deployment | Stock image, config only (§4 below). |

Configuration flow: ConfigMaps hold `coordinator.yaml` and the worker `config.ini`; secrets (Postgres
DSN, ES credentials) are injected as env vars and expanded into the config at container start by
`docker/entrypoint.sh` (`ARK_CONFIG_TEMPLATE` → `ARK_CONFIG`, only the variables in `ARK_CONFIG_VARS`).
Coordinator options: `ark-coordinator print-default-config`; anything under `coordinator.config` in
values is merged over the chart defaults (unknown keys are rejected by the coordinator).

### Worker (`ark-ingest worker`)

```
ark-ingest worker -c <config.ini> --coordinator <url> [--class standard] [--worker-id <pod>]
    [--memory-budget <bytes|NN%>] [--spill-dir /spill] [--streams N] [--checkpoint-dir /data/arkime/checkpoints]
    [--metrics-listen 0.0.0.0:9300 | --no-metrics] [--max-files N] [--exit-when-idle S] [-o key=value ...]
```

Every flag has an environment fallback, which is what the chart sets: `ARK_CONFIG`, `ARK_COORDINATOR_URL`,
`ARK_WORKER_CLASS`, `ARK_WORKER_ID` (pod name), `ARK_MEMORY_BUDGET` (bytes), `ARK_STREAMS_PER_WORKER`,
`ARK_SPILL_DIR`, `ARK_CHECKPOINT_DIR`, `ARK_METRICS_LISTEN`. The worker pulls leases (capacity =
`--streams` minus running leases), heartbeats every min(10 s, ttl/6) with the lease generation (a 409
means the lease moved: the worker stops writing at once), processes each lease on its own thread and
commits it with `complete` only after every document is acknowledged by ES. Checkpoints (held sessions)
live in `ARK_CHECKPOINT_DIR` on the shared FS. On SIGTERM it stops reading, writes a checkpoint, waits for
the ES acks and releases its leases (`terminationGracePeriodSeconds` must cover that; 300 s default).

Worker settings in the ini (`[default]`, or per interface in the coordinator's `policies` JSON, which wins):

| key | default | meaning |
|---|---|---|
| `checkpointDir` | `/data/arkime/checkpoints` | shared-FS checkpoint root (`--checkpoint-dir` wins) |
| `checkpointEvery` / `checkpointEveryBytes` | 300 s / 10e9 | progress checkpoints inside long files (resume point after a crash) |
| `fileBoundaryPolicy` | `hold` | `hold` = keep sessions open across files/batches; `midsave` = mid-save all open sessions at the end of each batch |
| `drafts`, `draftAfter` | false, 900 | draft documents (tag `ingest-draft`) for sessions held open, replaced by the final doc |
| `lateFilePolicy` | `separate` | late files: own mini-stream tagged `late-data`, or `reparse-window` (coordinator re-parse job) |
| `lateSlackSeconds` | 60 | watermark reported to the coordinator = newest packet − slack (files starting earlier are late) |
| `dedupOverlap` | true | drop exact duplicate packets (same time + bytes) across overlapping inputs (`duplicate_overlap`) |
| `partitions` (policy only) | — | hash-partition every batch of this interface into K partition leases (1 = never; see below) |
| `memoryRssMargin` | 0.15 | RSS may exceed the counted bytes by this fraction of the budget before RSS drives the memory pressure |

**One huge stream on several workers.** If one interface delivers more than a worker can parse, set the
interface policy `partitions: K` (`PATCH /v1/interfaces/<id>` `{"policies": {"partitions": 4}}` or the
coordinator config `interfaces.<id>.policies`), or let the coordinator decide: `leases.partitionBytesPerHour`
(bytes of pcap per hour of packet time; 0 = off) and `leases.maxPartitions` (16). Each batch is then processed
by K partition leases, taken by any K workers; each reads all files of the batch (K× read I/O) and keeps a
hash partition of the sessions. Output equals a single worker (`timeoutMode=exact` is forced for them). While
sessions are held across batches K stays fixed; it can change after the stream is finalized (and a stream
held unpartitioned can always be split).

Metrics: `GET :9300/metrics` (`arkworker_*`: packets/bytes read, sessions, docs by result
emitted/acked/dup_409/dead_lettered/draft, memory by subsystem vs budget, pressure, blocked seconds, spill,
ES pending/bulks/retries, lease state per stream, lease events, files by status, checkpoint duration
histogram); pods carry `prometheus.io/scrape` annotations.

## 2. Images

```bash
docker build -f docker/ark-coordinator.Dockerfile -t ark-coordinator:dev .
docker build -f docker/ark-ingest.Dockerfile      -t ark-ingest:dev .
# build args: CARGO_BUILD_JOBS (default 1), FEATURES, NO_DEFAULT_FEATURES=1, RUST_VERSION, DEBIAN, PYTHON=ft (below)
```

Both are multi-stage (`rust:<ver>-slim-bookworm` → `debian:bookworm-slim`), run as uid/gid 10001 under
`tini`, with a read-only root filesystem in the chart. `ark-ingest` ships `libpython3.11` + the Python
stdlib for the embedded CPython (cargo feature `python`, PLAN §4.12); builder and runtime use the same
Debian release so the libpython soname matches. Cargo registry and target dirs are BuildKit cache
mounts, so rebuilds are incremental.

### Free-threaded Python (`pythonMode=free-threaded`)

`pythonMode=free-threaded` runs Python callbacks on every shard thread in ONE interpreter without a GIL. It
needs ark-ingest built against a free-threaded CPython (`Py_GIL_DISABLED`, 3.13t+; tested with 3.14.4t); a
normal build refuses the mode at startup. Debian/Ubuntu ship no `python3.14t`, so build it from source:

```bash
# image: CPython 3.14t built in its own stage, installed in /opt/python3.14t (binary has an rpath to it)
docker build -f docker/ark-ingest.Dockerfile --build-arg PYTHON=ft -t ark-ingest:ft .
#   --build-arg PYTHON_FT_SRC=Python-3.14.4.tar.xz   use a tarball (or source dir) from the build context

# host: any CPython >= 3.13 source tree (python.org tarball, or `apt-get source python3.14`)
sudo apt-get install -y build-essential libssl-dev zlib1g-dev libffi-dev libbz2-dev liblzma-dev \
  libsqlite3-dev libreadline-dev libgdbm-dev uuid-dev
mkdir build && cd build
../Python-3.14.4/configure --disable-gil --enable-shared --prefix=/opt/python3.14t --with-ensurepip=no
make -j2 && sudo make install
LD_LIBRARY_PATH=/opt/python3.14t/lib /opt/python3.14t/bin/python3.14t -c 'import sys; print(sys._is_gil_enabled())'  # False
cd /path/to/ark-ingest
PYO3_PYTHON=/opt/python3.14t/bin/python3.14t CARGO_TARGET_DIR=target-ft \
  RUSTFLAGS="-C link-arg=-Wl,-rpath,/opt/python3.14t/lib" cargo build --release --bin ark-ingest
target-ft/release/ark-ingest -o disablePython=false -o pythonMode=free-threaded -o packetThreads=4 ...
```

(Ubuntu's patched source drops a `LDFLAGS` rpath from the CPython link, hence `LD_LIBRARY_PATH` for the
interpreter itself; ark-ingest gets its own rpath.) Rules for scripts: callbacks of different sessions run
concurrently, so module globals they mutate need a `threading.Lock` (dict/list operations themselves are
thread-safe in CPython; compound read-modify-write is not); handles work only on the thread whose callback
received them; a C extension module not declaring free-threading support re-enables the GIL for the process
(CPython prints a warning). Throughput and heap accounting: bench/RESULTS.md §4, DEVIATIONS.md.

## 3. Installing the chart

```bash
helm install ark deploy/helm/ark-ingest -n ark --create-namespace \
  --set postgres.url='postgres://arkingest:…@pg:5432/arkingest' \
  --set elasticsearch.url=http://es:9200 \
  --set sharedFs.existingClaim=pcap-rwx \
  --set keda.enabled=true
```

Key values (all documented in `values.yaml`):

- `sharedFs.*` — the RWX volume. **`mountPath` must be identical in workers, coordinator and viewer**
  because Arkime files documents store absolute paths. Layout: `incoming/`, `arkime/pcap/`,
  `arkime/checkpoints/`, `arkime/deadletter/` (PLAN §4.13).
- `coordinator.config.scanner.templates` — path-convention discovery, e.g.
  `/data/incoming/{interface}/**/*.{pcap,pcapng,pcap.gz,pcap.zst}`. Without templates only the
  manifest API (`POST /v1/files {"interface","path"}`) registers files.
- `worker.classes.<name>` — `resources` (memory limit drives the budget), `streamsPerWorker`,
  `spillSizeLimit`, `keda.{min,max}ReplicaCount`, `keda.targetBytesPerReplica`, `pdb`. Class names must
  match `coordinator.config.classes` (order = promotion order after `budget_exhausted`).
- `keda.query` — templated SQL; desired replicas =
  `max(ceil(backlog streams / streamsPerWorker), ceil(backlog bytes / targetBytesPerReplica))`.
- `postgres.url` — with KEDA enabled the operator runs the backlog query with this DSN from **its own
  namespace**, so use a fully qualified host (`pg.db.svc.cluster.local`), not a short service name.
  TLS (coordinator and workers) follows libpq `sslmode` (disable/allow/prefer/require/verify-ca/
  verify-full, default `prefer`: TLS whenever the server offers it) and `sslrootcert` (a PEM file, or
  `system`) in the DSN. CloudNativePG serves TLS by default with its own CA (Secret `<cluster>-ca`, key
  `ca.crt`; the server certificate names `<cluster>-rw`, `<cluster>-rw.<ns>`, `<cluster>-rw.<ns>.svc`):
  `postgres.caSecret=<fullname>-pg-ca` mounts it at `/etc/pg-ca` in the coordinator, workers and
  re-enrich jobs, and `?sslmode=verify-full&sslrootcert=/etc/pg-ca/ca.crt` verifies it. The KEDA
  `postgresql` scaler runs in the KEDA operator pod with the same DSN (the worker's `ARK_PG_URL`), so a
  `sslrootcert` path there must exist in that pod too; without mounting the CA into KEDA use
  `sslmode=require` (encrypted, not verified), which every party accepts.
- `postgres.cnpg.enabled` — CloudNativePG cluster (operator must be installed); DSN from the
  generated `<fullname>-pg-app` Secret.
- `serviceMonitor.enabled` — prometheus-operator scraping of the coordinator `/metrics`.
- `clusterDb.url` / `clusterDb.existingSecret` (+`existingSecretKey`) — Arkime 7 cluster db in Postgres
  (dev7 db.pg.c, docs/OUTPUTS.md): the workers get `dbUrl=<DSN>` (files, stats, dstats, fields, the
  `fn-<node>` sequence in tables `<elasticsearch.prefix><name>`, created at startup) and
  `sessionsDbUrl=clusterDb.sessionsDbUrl` (default `elasticsearch.url`; `clickhouse://...` for ClickHouse
  sessions, then without drafts, re-parse and re-enrich), the coordinator `elasticsearch.clusterDbUrl` for
  its delete jobs and the merged session counters of partitioned batches. The DSN reaches the pods as `ARK_CLUSTER_DB_URL` from a Secret. Worker TLS follows
  libpq (`?sslmode=verify-full&sslrootcert=system`, or a CA file the worker image has); a remote host without `sslmode` is verified against the system store like dev7.
  The coordinator uses the same TLS rules for it (including the remote `verify-full` default), so a
  `sslrootcert` file must exist in the coordinator pod too. Without a coordinator `clusterDbUrl` the
  merged counters are written by workers (recorded durably by the coordinator, handed out until a worker
  acknowledges them). The viewer must be an Arkime 7
  viewer configured with the same `dbUrl`; ES sessions need db.pl schema >= 88 for multi-section pcapng in
  place. Example:

  ```yaml
  elasticsearch:
    url: http://elasticsearch:9200   # sessions (db.pl init with the Arkime 7 db.pl)
    prefix: arkime_                  # sessions indices and the Postgres table prefix
  clusterDb:
    existingSecret: arkime-clusterdb   # key clusterDbUrl:
    # postgres://arkime:pw@pg.db.svc.cluster.local:5432/arkime?sslmode=verify-full&sslrootcert=system
    sessionsDbUrl: ""                  # = elasticsearch.url
  ```

Optional operators are only needed for the features that use them: KEDA (`keda.enabled`), CNPG
(`postgres.cnpg.enabled`), prometheus-operator (`serviceMonitor.enabled`).

## 4. Viewer configuration (PLAN §7.9)

Any stock Arkime viewer works; the chart's `viewer.enabled=true` deploys one with:

```ini
[default]
elasticsearch=<same ES>
prefix=arkime_
pcapDir=/data/arkime/pcap
isLocalViewRegExp=.*     # every node is "local": pcaps are on the shared FS, never proxy
freeSpaceG=0             # retention is owned by the coordinator (pcap + SPI deleted together)
queryExtraIndices=arkime_g*_sessions3-*   # only with coordinator indexMode=grouped
```

Mount the shared FS read-only at the same `mountPath`. `passwordSecret`/`serverSecret` come from
`viewer.existingSecret` or a generated Secret. Custom Python fields need `[custom-views]` entries
(`viewer.extraConfig`); encrypted rewrites need `[keks]`.

### Thousands of nodes (node = interface)

Measured with `tests/viewer_ux/nodes_ux.py --nodes 3000` (stock viewer image against a scratch ES 8.15,
768 MB heap, 2-core box): 3000 `stats` docs, 1.08 M `dstats` (per node 120 slots of the 60 s
interval = one day of ~5-minute hourly batches, 240 of the 600 s interval = 10 days), 72 k `files`,
30 k sessions.

| Page / API | Result at 3000 nodes |
|---|---|
| Capture Stats `/api/stats` (200 rows/page) | 245 ms, all 3000 rows returned to the server and paged there (3.7 MB unpaged); `hide=old` 46 ms → only the 68 nodes updated in the last 5 min |
| Capture Graphs (200 nodes/page → 200 `/api/dstats` calls, 6 in parallel) | 5.7 s per page; one node 50 ms. Cost grows with the page size, not with the fleet |
| `/api/dstats` **Total / Average** (per-node dstats, before the fixes below) | **fails** in the stock viewer at any node count: it asks for `size=100000` and `dstats` keeps ES's default `max_result_window` 10000 (viewer log `search_phase_execution_exception`, empty graph). With the window raised to 100000 it answers in 6.6 s but sums only 100 000 of the 348 k docs of the day (29 % of the true total) — wrong numbers |
| ES Nodes `/api/esstats` | 24 ms (independent of capture nodes) |
| Parliament `/api/parliament` | lists only 1000 nodes (`size: 1000`); fixed below with one viewer per node group (all nodes) or a Parliament viewer on the `fleet` pseudo-node (fleet total only) |
| Capture Stats "retention" column | 0 for every node with the default `noLockPcap=false` (in-place files are locked, the viewer aggregates `locked: 0` only); 1000 nodes with `noLockPcap=true`; all nodes with node-group viewers (below) |
| Sessions `/api/sessions` (24 h, 50 rows / one node / `node == if-ux00*`) | 50 / 47 / 63 ms — node count does not matter; spiview `node` 48 ms |

Why each one fails (stock viewer source, `viewer/apiStats.js`) and what fixes it without a viewer code
change — `tests/viewer_ux/nodes_ux.py --nodes 3000 --scale` applies the setup below and checks it against
ES (`bench/viewer-3000-nodes-scale.log`: every check PASS):

| Problem | Cause in the viewer code | Fix (config / ES / how ark-ingest writes) | Verified at 3000 nodes |
|---|---|---|---|
| Total/Average graph empty | `getDetailedStats`: `nodeName` Total/Average → no node filter, `size = 100000`, no sort; ES rejects `from+size` above `index.max_result_window` (default 10000) | `scripts/viewer-scale.sh dstats`: `max_result_window=100000` on `<prefix>dstats` + legacy template `<prefix>dstats_scale` (`<prefix>dstats_v*`) so `db.pl recreate-dstats`/upgrade keep it | request answers (30–60 ms) |
| Total/Average sums 29 % | the 100000 hits are an arbitrary subset of the `interval` docs in the window: 3000 nodes × 120 slots/day = 348 k docs at 60 s (10 days at 600 s: 717 k); the viewer then sums `data[node][pos]` over the hits it got | ark-ingest `dstatsNode=fleet`: dstats go to one pseudo-node; every writer adds its deltas by a scripted upsert (`src/esout.rs` `AGG_SCRIPT`, painless, longs) into `fleet-<slot>-<iv>` with `currentTime` aligned to the interval (writes at aligned boundaries, flushed at exit). At most 1440 docs per interval whatever the node count, so the 100000 cap never truncates | Total = Average = `fleet` = ES sum of the per-interface data, exactly (deltaPackets and deltaBytes, 60 s/24 h over 345 k interface points, 600 s/10 d over 717 k); 12 concurrent real ark-ingest processes: fleet sum = packets read |
| Parliament lists 1000 nodes | `getParliament`: `size: 1000` on `<prefix>stats`, no paging; ES never returns more hits than `size`, so >1000 stats docs **cannot** all be listed by one stock viewer | **all nodes**: one stock viewer per group of ≤ 1000 nodes, one Parliament cluster each (node-group viewers, below). **Fleet total only**: a second stock viewer for Parliament only, `prefix=<pp>` + `usersPrefix=<prefix>` + `usersElasticsearch=<same ES>` (usersPrefix is ignored without it, `viewer/db.js`), no `cronQueries`; `scripts/viewer-scale.sh parliament <pp> fleet` makes `<pp>stats` a filtered alias of `<prefix>stats` (the `fleet` doc ark-ingest also upserts; or `--filter JSON`, at most 1000 docs), aliases `dstats/sequence/fields`, an empty `<pp>files_v30` with the files mapping and `<pp>queries`, and `<pp>sessions3_template` with `molochDbVersion` (what the viewer checks at start). Point Parliament's cluster `url` at it | Parliament viewer: `fleet` with the fleet rate + ES nodes; main viewer: 1000 of 3001 |
| Retention column 0 | `getStats`: terms agg on `files.node` over `locked: 0` files with `size: 1000`, matched to the stats `_id` | ark-ingest `noLockPcap=true` (files written `locked: 0`, as Arkime's live capture writes them); `viewer-scale.sh unlock-files <node regexp>` converts existing files docs. Keep `freeSpaceG=0` on every viewer (the viewer's own expire only deletes unlocked files of nodes on its host). Above 1000 nodes one viewer can show only 1000 retention values (the agg `size` is in the code): use the node-group viewers below | one viewer: 1000 of 3000 rows (all 200 at 200 nodes); groups: every row |

#### All nodes in Parliament and the retention column: node-group viewers

Both remaining limits are per viewer (one `size: 1000` search each), and Parliament is a multi-cluster
dashboard: it calls `GET <cluster url>/api/parliament` (stats, issues) and `/eshealth.json` on every cluster
it lists, with no limit on the number of clusters, and keeps its cluster list in the `<usersPrefix>parliament`
ES doc. So the nodes are split into groups of ≤ 1000, each group gets a stock viewer that only sees its own
nodes, and Parliament gets one cluster per group viewer. Config only:

```bash
# groups of <= 1000 nodes (auto = smallest N that fits), aliases, Parliament clusters, viewer env files
scripts/viewer-scale.sh --es http://es:9200 --prefix arkime_ groups auto \
    --url 'http://arkime-viewer-vg{N}:8005' --out /etc/arkime/groups   # [--size 1000] [--parliament NAME]
# one stock viewer per group: the main viewer's config + the generated env file
docker run --env-file /etc/arkime/groups/viewer-vg0.env -v config.ini:/opt/arkime/etc/config.ini ... docker.sh viewer
scripts/viewer-scale.sh --es http://es:9200 --prefix arkime_ check    # nodes per group
```

* **Membership**: every node seen in `stats` or `files` goes to group `hash(nodeName) % N` (31-polynomial
  string hash, computed by the script), so it does not depend on ingest order; `auto` picks the smallest N
  whose largest group has ≤ `--size` nodes (3000 nodes → 4 groups of 749–752: a hash split is not exactly
  even, keep headroom). The script fails instead of writing a group > `--size`. Membership is written into the
  alias filters: **re-run `groups` after adding interfaces** (idempotent, 0.6 s at 3000 nodes; e.g. hourly
  from cron or after the coordinator adds interfaces). A node that appears between two runs is not in any
  group viewer until the next run (the main viewer sees it at once). Changing N moves nodes between groups
  (viewers are stateless; a shrink deletes the aliases/indices of groups ≥ N and their env files).
* **Per group** (`<prefix>vg<i>_`): `stats` and `files` are aliases of the shared indices filtered by
  `terms` on the group's node names (`files` also covers an empty `<prefix>vg<i>_files_v30` with the files
  mapping, the write index: the viewer checks at start that `<prefix>files` maps to an index named
  `<prefix>files_v30`); `dstats/sequence/fields` plain aliases; an empty `queries` index (a group viewer must
  never run cron queries) and a `sessions3_template` with `molochDbVersion` (start check). Users, views,
  notifiers, … come from `usersPrefix=<prefix>` (needs `usersElasticsearch`, else `viewer/db.js` ignores it).
  Each env file sets `ARKIME__prefix=<prefix>vg<i>_`, `ARKIME__usersPrefix`, `ARKIME__usersElasticsearch`,
  `ARKIME__cronQueries=false` on top of the main viewer config (no pcap access needed).
* **Parliament**: the script upserts group `--title` (id `<prefix>vg`) with clusters `<prefix>vg<i>`, url =
  `--url` with `{N}` = i, into `<prefix>parliament/<name>` (default `parliament`; other groups are kept;
  created if Parliament never ran). Parliament re-reads it every 10 s poll. Each group viewer's Capture Stats
  page (`<url>/stats`) is the retention view for its nodes; the main viewer keeps sessions/SPI/pcap for all.
* **Parliament version**: use Arkime ≥ 6.9.0 (#4325). Older Parliaments (the 6.0 image here) rewrite the
  whole issues file on every `setIssue`: with ~3000 node issues one poll took > 10 min and the API stopped
  answering; the current one polls 4 clusters / 3001 nodes in < 1 s.
* **Helm**: `viewer.nodeGroups.count: N` (with `viewer.enabled`) deploys `<fullname>-viewer-vg<i>`
  Deployments + Services (same image, ConfigMap and Secret, env above, `nodeGroups.resources`); run
  `groups N --url 'http://<fullname>-viewer-vg{N}.<namespace>.svc:8005'` with the same N.
* **Cost**: one viewer process per 1000 nodes (~60 MB RSS idle each here, one ES search per Parliament poll
  and per Capture Stats load) and N Parliament clusters instead of one; a per-group viewer only shows its
  own nodes, so an operator looks at N Capture Stats pages to see every retention value.

Measured by `tests/viewer_ux/nodes_ux.py --nodes 3000 --scale` (`bench/viewer-3000-nodes-groups.log`, all
PASS; stock viewer image, stock Parliament from the Arkime checkout, node 22): `groups auto` 2.2 s (re-run
0.6 s) → 4 groups (749/749/752/751); each group viewer `/api/parliament` lists exactly its group (35–37 ms)
and `/api/stats` gives a retention value to every interface row (124–133 ms); the 4 groups partition all
3001 stats docs (no node twice); Parliament's first poll after start (10.6 s) counts all of them: Σ
`arkimeNodes` 151 = the docs updated within `outOfDate`, 2850 `outOfDate` issues = exactly the other docs,
Σ `deltaBPS` = the sum over all 3001 docs; `/parliament/api/parliament/stats` 492 ms, `/api/issues` 49 ms.
The main viewer still searches every node (sessions 48 h: 30000 = 10 per node, 39 ms; spiview `node`:
3000 values, 36 ms).

Worker settings (`ingestConfig.default`): `dstatsNode: fleet`, `noLockPcap: true`, optionally
`dstatsIntervals: "600"`. With `dstatsNode` set no per-interface dstats are written (the viewer's Total
would sum them twice), so the per-interface Capture Graphs rows are flat: open Capture Graphs with the
node filter `fleet$` (the `fleet` stats doc keeps fleet rates: deltas summed over the writers of the
current `statsInterval` slot, other fields from the slot's first writer, `writers` = count), and use the
Grafana dashboard (`arkworker_*`) per interface. The stock Capture Graphs page draws one row per `stats`
doc and never asks for `nodeName=Total` itself (only API clients do), so the `fleet` row is the fleet total
in the UI. `stats` docs stay per interface (Capture Stats,
`hide=old`). Postgres cluster db (`dbUrl=postgres://`): `dstatsNode` is ignored (per-node dstats).
`viewer-scale.sh check` prints the dstats window, stats count, nodes with unlocked files and the node-group sizes.
Recommendations otherwise unchanged: Capture Stats/Graphs with `hide=old`, page length 50–200.
No viewer code change is needed for sessions, SPI view, pcap or ES pages.

## 5. Sizing for < 10 TB/day (PLAN §4.10)

10 TB/day is ~116 MB/s average; plan for 3–5× peaks (hourly batches arrive together).

| Item | Recommendation |
|---|---|
| Worker classes | `small` 2 GiB/2 CPU, `streamsPerWorker: 8` for many low-rate interfaces; `standard` 8 GiB/8 CPU for normal interfaces; `large` 32 GiB/16 CPU only for scan-heavy streams or 100 GB files (reached by promotion). |
| Worker count | A few `standard` workers cover the average; set `maxReplicaCount` from the peak rate divided by measured per-worker throughput (measure with the bench before production; budget roughly one CPU core per 15–30 MB/s of mixed traffic until measured). KEDA absorbs bursts; scale-to-zero is fine for weekly/sparse interfaces. |
| Spill | Local NVMe if possible (`worker.spill.type: hostPath` or a local-PV provisioner); size ≈ 2–5× the memory budget. emptyDir `sizeLimit` evictions are treated by the coordinator as a lost lease (replay from checkpoint), but avoid them. |
| Shared FS | Sustained read ≥ peak ingest rate plus viewer reads; checkpoint writes are bursty (≤ budget per worker at SIGTERM). |
| Grace period | `terminationGracePeriodSeconds` ≥ budget / shared-FS write speed + margin (300 s default covers 32 GiB at ~150 MB/s). |
| Coordinator | 2 replicas × 100m/64–256 MiB is plenty; Postgres 2 instances, 1–2 vCPU, 10 GiB holds years of ledger rows for thousands of interfaces. |
| Elasticsearch | The real constraint. Size ES for the session rate (≈ docs/s × ~1–2 KB), not for pcap bytes; keep `esMaxInflightBulks` low per worker and raise worker count only while ES bulk latency stays flat (dashboard). |
| Thousands of interfaces | `node` = interface: one `stats` doc each; `dstatsNode: fleet`, `noLockPcap: true` and `scripts/viewer-scale.sh` for the stock viewer (§4), restrict `dstatsIntervals` (PLAN §4.14). Consider `indexMode: grouped` for per-interface deletion at scale (PLAN §4.11). |

## 6. Running on kind

Requirements: docker, `kind` (v0.27), `kubectl` (v1.32), `helm` (v3.17), an Elasticsearch reachable
from the docker host (default: the host's port 9200, reached from pods via the kind network gateway).

```bash
deploy/kind/up.sh        # builds images if missing (CARGO_BUILD_JOBS=1), creates cluster "ark",
                         # loads images, installs Postgres + chart, runs verify.sh
deploy/kind/verify.sh    # re-run the checks
WITH_VIEWER=1 deploy/kind/up.sh   # also run the stock viewer (VIEWER_IMAGE=arkime-viewer:latest)
WITH_KEDA=1 deploy/kind/up.sh     # install KEDA 2.21.1 and enable the per-class ScaledObjects
deploy/kind/down.sh      # delete the cluster and /var/lib/ark-kind/data (KEEP_DATA=1 keeps it)
```

`up.sh` mounts host `/var/lib/ark-kind/data` as `/data` in the single node and exposes it through a
hostPath PersistentVolume with `ReadWriteMany` (valid only because there is one node; use NFS for
multi-node). Postgres is a plain Deployment with emptyDir storage (`deploy/kind/postgres.yaml`).
Values for the tiny test sizes are in `deploy/kind/values-kind.yaml`.

`verify.sh` checks: coordinator 2/2 ready, exactly one leader (`arkcoord_is_leader`), `/v1/status`
answers, each worker Deployment running, a freshly generated pcap copied to
`/data/incoming/kindtest/` and POSTed to `/v1/files` is registered (`queued`) and listed, the worker
image parses it from the shared FS (`ark-ingest --dryrun` inside a worker pod), the viewer (if
enabled) answers and can read `/data`, and with KEDA: idle `worker-small` is scaled to 0, then a file
for an interface PATCHed to class `small` scales it 0 → 1 through the Postgres backlog query.

The kubeconfig is written to `~/.kube/kind-ark.yaml`:

```bash
export KUBECONFIG=~/.kube/kind-ark.yaml
kubectl -n ark get pods
kubectl -n ark port-forward svc/ark-ingest-coordinator 8090 &
curl -s localhost:8090/v1/status | jq .
```

### Scale run (PLAN Phase 7 DoD): `tests/worker/scaletest.py`

```bash
ES_URL=http://localhost:9201 tests/worker/scaletest.py data   # 500 files, 250 MB from mixed.pcap
IMAGE_TAG=ops ES_URL=... tests/worker/scaletest.py up         # db.pl init + up.sh (KEDA, viewer, 2 classes)
ES_URL=... tests/worker/scaletest.py run                      # ~15 min; result.json with events/pod timeline
ES_URL=... tests/worker/scaletest.py check | down            # re-run only the checks / tear everything down
```

200 interfaces (100 `small`: KEDA 0..3 × 8 streams, 100 `standard`: 1..2 × 4 streams), two 0.5 MB
hourly files each found by the path scanner (no manifest), 6 random force-kills of worker pods of both
classes while files register and ingest, streams finalized by max-wait (90 s), an idle period
(`small` → 0), one more file per small interface (`small` 0 → 1 → 0 again), stock viewer.
Result on the 2-core box (kind single node, scratch ES): ledger 500/500 `done`, 0 dead letters,
202 694 documents = the local single-process reference with the same batch boundaries (per-interface
content multisets equal, no `_id` twice), viewer session counts and a pcap download OK for 10 sampled
interfaces; 59 checkpoint restores, 0 fenced writes. Timeline: 400 files placed in 18 s, all done 70 s
after start (incl. the kills), max-wait finalize at 165 s, `small` at 0 replicas at 200 s; new files at
235 s → `small` ready 25 s later, files done 40 s after arrival; the phase-2 finalize took 7.5 min
because max-wait had learned the 4-minute arrival gap (`learnFactor`). Max ready replicas: small 3,
standard 2. Found and fixed on the way: the scanner registered one pass in readdir order (a lease
could take an interface's later hourly file before the earlier one: different sessions than in-order
delivery) — now sorted by path per interface; the KEDA query ignored streams waiting for a max-wait
finalize, so a class at 0 replicas never finalized them — the query now counts `finalize_requested`
streams; KEDA's 1 s probe timeouts restart-looped the operator under CPU starvation (scaling stalled
for 20 min in one run) — up.sh raises them, and the kind Postgres readiness probe tolerates slow
checks (a failing probe removed the only Postgres from the Service).

## 7. Index layout and per-interface deletion (PLAN §4.11, docs/DELETION.md)

`indexMode: shared` (default) writes the standard `<prefix>sessions3-<suffix>` indices; nothing else
to configure. `indexMode: grouped` writes `<prefix>g<NNN>_sessions3-<suffix>`; the coordinator
bin-packs interfaces into groups (`groups.targetBytesPerDay`) and hands the group to the worker in
each lease (`group_no`; single worker CLI: `ark-ingest --index-group N`, or `indexMode=grouped` +
`indexGroup=N` in the ini). Setting it up:

```bash
# 1. after db.pl init / every db.pl upgrade: clone both sessions3 templates (sessions3 + ECS) for
#    <prefix>g*_sessions3-* (order, settings, mappings and _meta.molochDbVersion copied verbatim)
scripts/grouped-indices.py --es http://es:9200 --prefix arkime_ templates [--update-existing]
# 2. viewer: add the printed line to the viewer's [default] (helm: viewer.config.queryExtraIndices)
scripts/grouped-indices.py --prefix arkime_ viewer-config
# 3. retention (db.pl expire ignores these names): run daily, e.g. as a CronJob
scripts/grouped-indices.py --es http://es:9200 --prefix arkime_ retention --days 90 [--dry-run]
scripts/grouped-indices.py --es http://es:9200 --prefix arkime_ list
```

Deleting an interface: `POST /v1/interfaces/<id>/delete` (`{"delete_pcaps": true}` also removes
pcaps when `jobs.allowPcapDeletion`); progress in `GET /v1/jobs/<id>`. The job fences the stream,
then removes sessions (shared: `_delete_by_query` `term node` on `<prefix>sessions3-*`; grouped: the
indices of every group the interface was ever in are **dropped** when it was their only live member
(`jobs.dropDedicatedGroups`), else `_delete_by_query` on those groups only, plus the shared indices
(`jobs.deleteIncludeSharedIndices`)), verifies the count is 0, then deletes files docs, `sequence
fn-<node>`, `stats/<node>`, `dstats` of the node, pcaps (optional) and ledger rows, and tombstones the
interface. `jobs.expungeDeletes: true` starts `only_expunge_deletes` forcemerges afterwards (I/O
heavy; better run off-peak by hand). `elasticsearch.deleteRequestsPerSecond` throttles the delete.

Grouped-mode caveats: the stock viewer refreshes only its own `sessions3*` pattern after tag/hunt
updates, so tags on grouped sessions become searchable after the index `refresh_interval` (60 s by
db.pl default); each group adds one index per rotation period (watch the shard count:
groups × days); `db.pl expire`/ILM do not cover the grouped names (use the retention command).

## 8. WISE re-enrich backfill (PLAN §4.7, §8.2)

A lookup that still fails after `wiseMaxHold` (default 600 s) never drops the session: the document is
saved with tag `wise-failed`. The worker records each such document (index, `_id`, its lookups
`[{t: type, v: value, m: match field}]`) in the coordinator's `wise_retry` table — inside the
`complete` transaction, or with `POST /v1/wise_retry` before a progress checkpoint becomes the resume
point. `ark-ingest reenrich` (helm: `reenrich.enabled`, a CronJob, default every 30 min) then:

1. creates/continues a `reenrich` job (`POST /v1/reenrich`), claims batches of pending rows (claims
   expire, so several runners can share a job and a crashed runner's rows come back);
2. `_mget`s the documents (missing → retry later; no `wise-failed` tag any more → `skipped`), sends one
   WISE request for all distinct lookups of the batch (WISE down → rows stay pending, `attempts`+1,
   exit code 3; `failed` after `--max-attempts`);
3. runs the reply's field ops on an empty session exactly like the live path (incl.
   `[custom-fields-remap]` match positions), serialises it with the normal document writer, merges
   it into the stored `_source` (arrays as sets, `*Cnt` recomputed, GEO/ASN/RIR arrays of IP fields
   kept parallel), removes `wise-failed` and re-indexes with `if_seq_no`/`if_primary_term`;
4. registers fields WISE defines in its replies in `<prefix>fields`.

```bash
ark-ingest reenrich -c config.ini --coordinator http://coord:8090 [--interface ID] [--max-attempts 10]
    [--batch 200] [--sweep]            # --sweep: also record wise-failed docs found in ES (crash windows)
ark-ingest reenrich -c config.ini --print-lookups doc.json   # what would be looked up for a document
curl coord:8090/v1/wise_retry?state=failed    # counts by state + rows; also in /v1/status and
                                              # arkcoord_wise_retry{state} (metrics)
```

Lookups are recomputed from the saved document, so two live-path inputs cannot be reproduced: the
`;contentType` suffix of md5 lookups of hash fields with a per-value annotation, and `[wise-types]` on
parser getters whose values are not in the document. Rules that match WISE-added fields are not
re-run. Test: `wtest.py --only wise` (14 corpus pcaps, WISE down during ingest: 271/310 docs tagged
— the rest have no lookups —, a run while WISE is still down leaves all rows pending, `--sweep`
re-records rows deleted from the table, then with WISE up 310/310 documents are identical to a run
with WISE up from the start (arrays compared as sets), no tag left, same `fields` docs; 3 s for 271 docs).

## 9. Monitoring

Import `deploy/grafana/ark-ingest.json` (regenerate with `python3 deploy/grafana/gen_dashboard.py`).
Coordinator panels: backlog bytes/files/streams and oldest age by class, files and bytes by ledger
status, registration/scan rates, active leases, streams by state, lease events (granted, completed,
released, fenced), jobs, leader count. Worker panels: Kubernetes memory vs limit, CPU, restarts/OOM, and
the worker's `arkworker_*` metrics (memory by subsystem vs budget, pressure, throughput, docs by result,
spill, checkpoint latency, ES pending/retries, lease states and events, files by status).

## 10. Worker tests

`tests/worker/wtest.py` (local Postgres + ES, real coordinator and worker processes; each test uses its
own schema `wk_<name>` and ES prefix, deleted by exact name afterwards):
`split` (2–10 hourly files == unsplit), `chaos` (kill -9 at ≥ 20 points), `dups`, `overlap`, `finalize`
(max-wait and `final:true`), `multi` (3 workers, 20 interfaces, kills), `late`, `drafts`, `sigterm`, `grouped` (lease group -> `indexGroup`),
`partition` (K=2, 3 and 3 with kill -9 of partition workers == K=1 by `_id`/`_source`, files docs equal),
`rewritechaos` (`pcapWriteMethod=rewrite`, kill -9 during rewriting with 1 and 2 packet threads: docs and every
referenced packet equal a clean run, no unfinished files docs),
`budget` (a standard worker stuck at its memory budget with only unspillable sessions releases `budget_exhausted`,
the stream is promoted to `large`, a large worker resumes from the checkpoint).
`wise` (re-enrich backfill, §8; stock WISE server via node). ES: `ES_URL` (use a throw-away ES).
`tests/worker/kindtest.py`: the same 20×3 workload through the kind deployment with a worker pod killed,
compared with a local single-worker run, plus viewer API checks (see the script header for the setup).
