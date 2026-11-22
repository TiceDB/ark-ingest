# Per-interface deletion: shared vs grouped index layout (PLAN §4.11, Phase 9)

## What exists

| Piece | Where |
|---|---|
| `indexMode=shared` (default): `<prefix>sessions3-<suffix>` | `src/config.rs` (`sessions_index`) |
| `indexMode=grouped` + `indexGroup=N` / `--index-group N`: `<prefix>g<NNN>_sessions3-<suffix>` | same; coordinator leases carry `group_no` and `sessions_index_prefix` |
| Group assignment: best-fit bin packing by bytes/day, versioned history (`interface_groups`) | `crates/coordinator/src/interfaces.rs` |
| Templates for `<prefix>g*_sessions3-*` (clone of `sessions3_template` + `sessions3_ecs_template`, `_meta` kept, re-run after `db.pl upgrade`), viewer line, list, retention | `scripts/grouped-indices.py` |
| Delete job `POST /v1/interfaces/<id>/delete` | `crates/coordinator/src/jobs.rs` |
| Benchmark | `bench/delete_bench.py`, raw results `bench/delete-results.jsonl` (5 M) and `bench/delete-results-100k.jsonl` |
| Stock-viewer e2e (grouped + delete) | `e2e/grouped-e2e.sh` |

Delete job phases: `start` (stop new leases, wait for / fence the current lease) → `drop` (grouped: groups
whose only live member ever was this interface are dropped by exact index name, re-checked under the
group lock; groups with a deleting member are never assigned or rebalanced into, so nothing new lands
there) → `sessions` (`_delete_by_query` `term node`, `slices=auto`, `conflicts=proceed`, async task,
optional `requests_per_second`; shared: `<prefix>sessions3-*`; grouped: only the interface's groups'
indices + the shared indices for pre-migration data; re-run until `_count` = 0, up to
`jobs.deleteVerifyAttempts`; optional `only_expunge_deletes` forcemerge) → `aux` (files docs,
`sequence fn-<node>`, `stats/<node>`, `dstats` of the node; the rows of an Arkime 7 Postgres cluster db
when `elasticsearch.clusterDbUrl` is set) → `pcaps` (optional) → `ledger` (rows +
tombstone). node = interface (`if-<id>`), so every Arkime per-node doc is per interface.

## Benchmark (scaled to this machine)

Setup: 5,000,000 session docs, 50 interfaces × 100,000 docs, interleaved over one day, loaded into both
layouts: **shared** = one daily index with 10 primaries; **grouped** = 10 group indices × 1 primary,
interface *i* in group *i* mod 10 (5 interfaces / 500,000 docs per group). Docs are copies of the 956
real session docs ark-ingest produces from Arkime's test corpus (mean 1.65 KB JSON, http/dns/tls/smtp/...),
with node, source port and timestamps varied; mappings from the real `arkime_sessions3_template` +
ECS template. ES 8.15, single node, dedicated container (`-Xmx2g`, the shared dev cluster has no heap
headroom for a 10 GB load), 2 vCPU shared with everything else on the box. ES CPU = container cgroup
`usage_usec` delta. Each delete removes one interface's 100,000 docs.

| Operation (one interface = 100k docs) | Wall | ES CPU | Notes |
|---|---:|---:|---|
| shared: `_delete_by_query` on the 5 M-doc daily index | 115.2 s | 33.7 s | 2nd interface: 112.1 s / 26.0 s |
| grouped: `_delete_by_query` limited to its group (500k docs) | **12.2 s** | **7.1 s** | 9.4× faster, 4.7× less CPU |
| grouped: `_delete_by_query` over all grouped indices | 25.9 s | 16.3 s | no group history; still 2× better than shared |
| grouped, dedicated group: `DELETE` the group index | **0.24 s** | **0.29 s** | here 500k docs (5 interfaces) at once |
| expunge: `_forcemerge?only_expunge_deletes` shared index (5.07 GB, 4.8 M docs) | 603 s | 217.6 s | segments 235 → 10, 5075 → 4672 MB |
| expunge: same on the group index (464 MB, 400k docs) | 49.7 s | 19.1 s | 3 → 1 segments, 464 → 386 MB |

Index size / deletes (Lucene doc counts include nested docs, so 100k sessions ≈ 150–200k deleted docs):

| | shared index | one group index |
|---|---|---|
| before | 5.0 M docs, 5515 MB, 219 segments | 500k docs, 509 MB, 33 segments |
| after 1 delete | 4.9 M docs, 147k deleted docs, 5060 MB (background merges already reclaimed some) | 400k docs, 200k deleted docs, 516 MB |
| after 2 deletes | 4.8 M docs, 259k deleted docs (5.1 %), 5075 MB | – |
| after expunge | 0 deleted, 4672 MB | 0 deleted, 386 MB |

Total size of the two layouts is the same (5.5 GB shared vs 5.3 GB grouped). Small run (100k docs,
2k per interface, on the shared dev cluster): shared 1.7 s / 3.1 CPU-s, group-limited 0.16 s / 0.23 s,
all grouped 0.44 s / 0.58 s, drop 0.08 s — the same ~10× ratio.

Load (for scale): 10 M index ops (both layouts) took 47 min on this box — the delete of one interface in
shared mode costs about as much ES CPU as indexing ~25–30k session docs.

### Reading the numbers

- `_delete_by_query` cost is not just proportional to the deleted docs: with the same 100k docs deleted,
  the shared index (10 shards, 10× the data) is ~10× slower in wall time and ~4–5× more CPU than the
  group index. It scrolls and bulk-deletes in every shard/slice and the deletes trigger merges in big
  segments.
- Extrapolation to the target (< 10 TB/day, assume ~3000 interfaces, ~150k docs per interface-day, 30-day
  retention ⇒ one interface ≈ 4.5 M docs across 30 daily indices): shared ≈ 0.3 ms ES CPU per deleted
  doc ⇒ ~25 CPU-minutes, spread over hours with throttling; group-limited ≈ 0.07 ms/doc ⇒ ~5
  CPU-minutes; dedicated group ⇒ seconds. Per-doc cost grows with index size, so on 1–2 TB daily
  indices the shared number is optimistic: measure on the real cluster (the bench runs against any ES:
  `ES=http://... bench/delete_bench.py --es-container <name> --base <tests json>`).
- Expunge is the expensive part: ~43 CPU-s per GB rewritten for the shared index, and it rewrites
  whole segments. Deleted docs (5 % after two deletes) are reclaimed by normal merging anyway; on
  read-only daily indices they simply wait until retention drops the index.

## Recommendations

1. **Default to `shared`** (what Arkime does, nothing to maintain) when per-interface deletes are rare
   (weekly or less) and may take hours: run the coordinator job with
   `elasticsearch.deleteRequestsPerSecond` set (e.g. 2000–5000) so ingest is not starved, off-peak.
   Keep `jobs.expungeDeletes: false`; deleted docs disappear with retention. Expunge only indices that
   stay a long time and have > 20 % deleted docs, by hand, off-peak.
2. **Use `grouped`** when deletes are frequent, must finish quickly, or many interfaces are deleted
   together: a delete touches only ~1/G of the data (~10× faster, ~5× less CPU at G = 10 here), and
   an interface (or a customer's set of interfaces) that owns a group is removed by dropping indices —
   effectively free. Give interfaces that are likely to be deleted as a unit their own group
   (`interfaces.<id>.bytesPerDay` ≥ `groups.targetBytesPerDay` puts it alone in a new group; only an
  interface with a 0 bytes/day estimate could still be packed next to it).
3. Grouped costs: G indices per rotation period (shards = G × days × primaries; keep G small, daily
   rotation, 1 primary of 10–50 GB per group-day; check `cluster.max_shards_per_node` and master
   heap), run `grouped-indices.py templates` after every `db.pl upgrade`, run `grouped-indices.py
   retention` daily (`db.pl expire` ignores the names), add `queryExtraIndices` to the viewer. Tags
   and hunts on grouped sessions become searchable only after the index refresh interval (the
   viewer refreshes only its own `sessions3*` pattern after an update; 60 s by db.pl default).
4. Never use custom `_routing`, rollover or data streams for sessions (viewer updates by id without
   routing; time pruning needs a date at the end of the index name).

## Verification

- `crates/coordinator/tests/delete_es.rs` (shared) and `tests/delete_grouped_es.rs` (grouped: dedicated
  group dropped, shared group delete_by_query'd with the other member untouched, a group that becomes
  dedicated after its co-member was deleted is dropped, groups with a deleting member are not assigned).
- `e2e/grouped-e2e.sh`: stock viewer, 2 interfaces in 2 groups through coordinator leases; check.py PASS
  before (time-range session list, detail/packets/pcap/raw, tags by id and by query on `x@` ids, stats
  and files per node) and after deleting `ifa` (its group indices dropped; viewer and ES show no
  sessions/files/stats/dstats/sequence of `if-ifa`; `if-ifb` fully intact).
- All benchmark and test indices/templates were deleted afterwards (by exact name); the dedicated
  benchmark container was removed.
