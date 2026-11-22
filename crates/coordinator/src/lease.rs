//! Stream leases for the worker pull API (PLAN §4.3, §4.10). Exactly one owner per stream; the lease
//! generation is the fencing token; every state change of a lease is one transaction.

use crate::config::IndexMode;
use crate::error::{Error, Result};
use crate::metrics::inc;
use crate::naming;
use crate::registry::recompute_overlaps;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

/// `streams.lease_owner` of a stream whose batch is processed by partition leases.
pub const PARTITIONED: &str = "~partitioned";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRequest {
    pub worker_id: String,
    pub class: String,
    /// Number of streams the worker can take now (default 1).
    #[serde(default = "one")]
    pub capacity: u32,
    /// Override `leases.maxBatchFiles` / `maxBatchBytes` (can only lower them).
    pub max_files: Option<u32>,
    pub max_bytes: Option<u64>,
    /// `postgres`: the worker can write files docs of the Postgres cluster db; the answer then carries
    /// pending merged files doc counters (`files_counters`, counters.rs) to apply and acknowledge.
    pub cluster_db: Option<String>,
}
fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct LeaseFile {
    pub file_id: i64,
    pub path: String,
    pub size: i64,
    pub format: Option<String>,
    pub compression: Option<String>,
    pub linktype: Option<i32>,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub sequence: Option<i64>,
    pub overlap_group: i64,
    pub is_final: bool,
    /// first_ts is before the stream watermark (lateFilePolicy decides what the worker does).
    pub late: bool,
    /// Previously allocated Arkime file number (re-parse in place reuses it).
    pub arkime_file_num: Option<i64>,
    pub sha256: Option<String>,
    pub meta: Option<Value>,
    /// Keyed Arkime file numbers recorded for this file (rewritten outputs; `filenum` with `key`).
    pub nums: BTreeMap<String, i64>,
}

/// Partition `index` of `count` (hash-partitioned stream, PLAN §4.4).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PartitionInfo {
    pub index: i32,
    pub count: i32,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Lease {
    pub stream: String,
    pub interface: String,
    pub node: String,
    /// Fencing token: send it with heartbeat/complete/release.
    #[serde(rename = "gen")]
    pub generation: i64,
    /// `ingest` | `finalize` | `reparse`.
    pub kind: String,
    pub ttl_seconds: u32,
    /// Stream (or re-parse) checkpoint to resume from; `None` = fresh state.
    pub checkpoint_ref: Option<String>,
    pub watermark: Option<i64>,
    /// `waiting` (sessions held in checkpoint) | `finalized`.
    pub state: String,
    /// Close all sessions at the end of this batch and complete with `state: finalized`.
    pub finalize: bool,
    pub class: String,
    /// Index prefix for sessions3 indices (`<prefix>` or `<prefix>gNNN_`).
    pub sessions_index_prefix: String,
    /// Arkime prefix for files/sequence/stats/dstats/fields.
    pub es_prefix: String,
    pub group_no: Option<i32>,
    pub policies: Value,
    pub reparse: Option<Value>,
    pub files: Vec<LeaseFile>,
    /// Set for a partition lease: keep only the sessions of this hash partition. Heartbeat, filenum,
    /// complete and release carry `partition: index`; `gen` is the partition lease's own token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<PartitionInfo>,
}

/// Grant up to `capacity` stream leases: first partitions of partitioned batches in flight, then
/// streams with work (a stream whose batch is partitioned yields its partition 0 to the requester).
pub async fn acquire(st: &AppState, req: &LeaseRequest) -> Result<Vec<Lease>> {
    let cfg = &st.cfg;
    let k = cfg.class_index(&req.class).ok_or_else(|| Error::BadRequest(format!("unknown class {:?}", req.class)))?;
    if req.worker_id.is_empty() {
        return Err(Error::BadRequest("worker_id required".into()));
    }
    let allowed: Vec<String> =
        if cfg.leases.allow_lower_classes { cfg.classes[..=k].iter().map(|c| c.name.clone()).collect() } else { vec![req.class.clone()] };
    let weights: Vec<f64> = allowed.iter().map(|n| cfg.classes[cfg.class_index(n).unwrap()].weight).collect();
    let cap = req.capacity.clamp(1, cfg.leases.max_capacity) as i64;
    let max_files = req.max_files.unwrap_or(u32::MAX).min(cfg.leases.max_batch_files).max(1) as usize;
    let max_bytes = req.max_bytes.unwrap_or(u64::MAX).min(cfg.leases.max_batch_bytes) as i64;

    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let mut leases = grant_partitions(st, &tx, &allowed, &req.worker_id, cap).await?;
    let rows = if (leases.len() as i64) < cap {
        tx.query(
            "SELECT s.interface_id, s.lease_gen, s.state, s.checkpoint_ref, s.watermark,
                    s.finalize_requested, s.reparse_job_id, i.node_name, i.class, i.group_no, i.policies, s.partitions
             FROM streams s JOIN interfaces i ON i.id = s.interface_id
             WHERE i.class = ANY($1) AND NOT i.deleting
               AND (s.lease_owner IS NULL OR (s.lease_owner <> $5 AND s.lease_expires < now()))
               AND ((s.finalize_requested AND s.state = 'waiting')
                    OR EXISTS (SELECT 1 FROM files_ledger f WHERE f.interface_id = s.interface_id
                               AND f.status IN ('queued','processing')))
             ORDER BY (i.class = $2) DESC,
                 extract(epoch from now() - COALESCE(
                     (SELECT min(f.registered_at) FROM files_ledger f WHERE f.interface_id = s.interface_id
                        AND f.status IN ('queued','processing')), s.updated_at))
                   * COALESCE(($3::float8[])[array_position($1::text[], i.class)], 1.0) * i.priority DESC,
                 s.interface_id
             LIMIT $4
             FOR UPDATE OF s SKIP LOCKED",
            &[&allowed, &req.class, &weights, &(cap - leases.len() as i64), &PARTITIONED],
        )
        .await?
    } else {
        vec![]
    };

    'streams: for r in rows {
        let iface: String = r.get(0);
        let generation: i64 = r.get::<_, i64>(1) + 1;
        let state: String = r.get(2);
        let mut checkpoint_ref: Option<String> = r.get(3);
        let watermark: Option<i64> = r.get(4);
        let finalize_requested: bool = r.get(5);
        let reparse_job: Option<i64> = r.get(6);
        let group_no: Option<i32> = r.get(9);
        let policies: Value = r.get(10);
        let stored_parts: i32 = r.get(11);

        // Files left in `processing` by an expired lease go back to the queue.
        tx.execute(
            "UPDATE files_ledger SET status = 'queued', lease_gen = NULL, updated_at = now()
             WHERE interface_id = $1 AND status = 'processing'",
            &[&iface],
        )
        .await?;

        let mut reparse = None;
        let (kind, files, finalize) = 'pick: {
            if let Some(job) = reparse_job {
                let (files, more) = select_batch(&tx, &iface, Some(job), watermark, max_files, max_bytes).await?;
                if !files.is_empty() {
                    let jr = tx.query_one("SELECT params, progress FROM jobs WHERE id = $1", &[&job]).await?;
                    let params: Value = jr.get(0);
                    let progress: Value = jr.get(1);
                    checkpoint_ref = progress["checkpoint_ref"].as_str().map(String::from);
                    reparse = Some(json!({
                        "job_id": job, "from": params["from"], "to": params["to"],
                        "from_ns": params["from_ns"], "to_ns": params["to_ns"],
                        "first_batch": checkpoint_ref.is_none(),
                    }));
                    tx.execute("UPDATE jobs SET state = 'running', updated_at = now() WHERE id = $1 AND state = 'pending'", &[&job]).await?;
                    break 'pick ("reparse", files, !more);
                }
            }
            // A pending finalization (max-wait or a `final` file) closes the held sessions before
            // newer files of the stream are processed.
            if finalize_requested && state == "waiting" {
                tx.execute(
                    "UPDATE jobs SET state = 'running', updated_at = now()
                     WHERE id = (SELECT finalize_job_id FROM streams WHERE interface_id = $1) AND state = 'pending'",
                    &[&iface],
                )
                .await?;
                break 'pick ("finalize", vec![], true);
            }
            let (files, _) = select_batch(&tx, &iface, None, watermark, max_files, max_bytes).await?;
            if !files.is_empty() {
                let fin = files.iter().any(|f| f.is_final);
                break 'pick ("ingest", files, fin);
            }
            continue 'streams; // nothing to do after all
        };

        let ids: Vec<i64> = files.iter().map(|f| f.file_id).collect();
        tx.execute(
            "UPDATE files_ledger SET status = 'processing', lease_gen = $2, started_at = now(),
                 attempts = attempts + 1, updated_at = now() WHERE id = ANY($1)",
            &[&ids, &generation],
        )
        .await?;
        let ttl = cfg.leases.ttl_seconds as f64;
        let nparts = if kind == "reparse" { 1 } else { partition_count(cfg, &policies, stored_parts, &state, &files) };
        if nparts > 1 {
            tx.execute(
                "UPDATE streams SET lease_owner = $2, lease_gen = $3, lease_kind = $4,
                     lease_expires = now() + make_interval(secs => $5), leased_at = now(), updated_at = now()
                 WHERE interface_id = $1",
                &[&iface, &PARTITIONED, &generation, &kind, &ttl],
            )
            .await?;
            // Partition checkpoints: kept from the previous partitioned batch (same K, sessions held),
            // else every partition starts from the stream's checkpoint (split by hash on import).
            let keep: BTreeMap<i32, Option<String>> = if stored_parts == nparts && state == "waiting" {
                tx.query("SELECT part, checkpoint_ref FROM stream_partitions WHERE interface_id = $1 AND nparts = $2", &[&iface, &nparts])
                    .await?
                    .iter()
                    .map(|r| (r.get(0), r.get(1)))
                    .collect()
            } else {
                BTreeMap::new()
            };
            tx.execute("DELETE FROM stream_partitions WHERE interface_id = $1", &[&iface]).await?;
            for p in 0..nparts {
                let base = if stored_parts == nparts && state == "waiting" {
                    keep.get(&p).cloned().flatten()
                } else if stored_parts == 1 {
                    checkpoint_ref.clone()
                } else {
                    None
                };
                tx.execute(
                    "INSERT INTO stream_partitions (interface_id, part, nparts, batch_gen, kind, finalize, lease_gen, checkpoint_ref)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                    &[&iface, &p, &nparts, &generation, &kind, &finalize, &(generation * 1_000_000 + p as i64 * 10_000), &base],
                )
                .await?;
            }
            tracing::info!(stream = %iface, generation, partitions = nparts, files = files.len(), "partitioned batch created");
            // partition 0 (and more, up to the capacity) goes to the requester, the others to the
            // next lease requests
            let n = (cap - leases.len() as i64).max(1);
            leases.extend(grant_partitions_of(st, &tx, &iface, &req.worker_id, n).await?);
            continue 'streams;
        }
        tx.execute(
            "UPDATE streams SET lease_owner = $2, lease_gen = $3, lease_kind = $4,
                 lease_expires = now() + make_interval(secs => $5), leased_at = now(), updated_at = now()
             WHERE interface_id = $1",
            &[&iface, &req.worker_id, &generation, &kind, &ttl],
        )
        .await?;
        let sessions_index_prefix = match (cfg.index_mode, group_no) {
            (IndexMode::Grouped, Some(g)) => naming::group_index_prefix(&cfg.elasticsearch.prefix, g),
            _ => cfg.elasticsearch.prefix.clone(),
        };
        leases.push(Lease {
            stream: iface.clone(),
            interface: iface,
            node: r.get(7),
            generation,
            kind: kind.into(),
            ttl_seconds: cfg.leases.ttl_seconds,
            checkpoint_ref,
            watermark,
            state,
            finalize,
            class: r.get(8),
            sessions_index_prefix,
            es_prefix: cfg.elasticsearch.prefix.clone(),
            group_no,
            policies,
            reparse,
            files,
            partition: None,
        });
    }
    tx.commit().await?;
    for l in &leases {
        inc(&st.metrics.leases_granted);
        tracing::info!(stream = %l.stream, generation = l.generation, kind = %l.kind, files = l.files.len(),
                       partition = ?l.partition, worker = %req.worker_id, "lease granted");
    }
    Ok(leases)
}

/// Number of partitions for a new batch: the interface policy `partitions`, else automatic above
/// `leases.partitionBytesPerHour`. A stream holding sessions in K partition checkpoints keeps K
/// until it is finalized (a single checkpoint can always be split).
fn partition_count(cfg: &crate::config::Config, policies: &Value, stored: i32, state: &str, files: &[LeaseFile]) -> i32 {
    let max = cfg.leases.max_partitions.max(1) as i64;
    if stored > 1 && state == "waiting" {
        return stored;
    }
    let explicit = match policies.get("partitions") {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    if let Some(k) = explicit {
        return k.clamp(1, max) as i32;
    }
    let thr = cfg.leases.partition_bytes_per_hour;
    if thr == 0 || files.is_empty() {
        return 1;
    }
    let bytes: i64 = files.iter().map(|f| f.size.max(0)).sum();
    let first = files.iter().filter_map(|f| f.first_ts).min();
    let last = files.iter().filter_map(|f| f.last_ts.or(f.first_ts)).max();
    let (Some(a), Some(b)) = (first, last) else { return 1 };
    // a batch spanning less than a minute counts as one minute
    let hours = ((b - a) as f64 / 3.6e12).max(1.0 / 60.0);
    let rate = bytes as f64 / hours;
    ((rate / thr as f64).ceil() as i64).clamp(1, max) as i32
}

const PART_COLS: &str = "sp.interface_id, sp.part, sp.nparts, sp.batch_gen, sp.kind, sp.finalize, sp.lease_gen, sp.checkpoint_ref,
                         s.state, s.watermark, i.node_name, i.class, i.group_no, i.policies";

/// Grant free partition leases of in-flight partitioned batches (classes `allowed`).
async fn grant_partitions(st: &AppState, tx: &Transaction<'_>, allowed: &[String], worker: &str, cap: i64) -> Result<Vec<Lease>> {
    let rows = tx
        .query(
            &format!(
                "SELECT {PART_COLS}
                 FROM stream_partitions sp JOIN streams s ON s.interface_id = sp.interface_id
                      JOIN interfaces i ON i.id = sp.interface_id
                 WHERE i.class = ANY($1) AND NOT i.deleting AND NOT sp.done
                   AND s.lease_owner = $3 AND s.lease_gen = sp.batch_gen
                   AND (sp.lease_owner IS NULL OR sp.lease_expires < now())
                 ORDER BY sp.updated_at, sp.interface_id, sp.part
                 LIMIT $2 FOR UPDATE OF sp SKIP LOCKED"
            ),
            &[&allowed, &cap, &PARTITIONED],
        )
        .await?;
    let mut out = vec![];
    for r in rows {
        out.push(grant_partition_row(st, tx, &r, worker).await?);
    }
    Ok(out)
}

/// Grant up to `n` free partitions of one stream's batch.
async fn grant_partitions_of(st: &AppState, tx: &Transaction<'_>, iface: &str, worker: &str, n: i64) -> Result<Vec<Lease>> {
    let rows = tx
        .query(
            &format!(
                "SELECT {PART_COLS}
                 FROM stream_partitions sp JOIN streams s ON s.interface_id = sp.interface_id
                      JOIN interfaces i ON i.id = sp.interface_id
                 WHERE sp.interface_id = $1 AND NOT sp.done AND s.lease_gen = sp.batch_gen
                   AND (sp.lease_owner IS NULL OR sp.lease_expires < now())
                 ORDER BY sp.part LIMIT $2 FOR UPDATE OF sp"
            ),
            &[&iface, &n],
        )
        .await?;
    let mut out = vec![];
    for r in rows {
        out.push(grant_partition_row(st, tx, &r, worker).await?);
    }
    Ok(out)
}

async fn grant_partition_row(st: &AppState, tx: &Transaction<'_>, r: &tokio_postgres::Row, worker: &str) -> Result<Lease> {
    let cfg = &st.cfg;
    let iface: String = r.get(0);
    let part: i32 = r.get(1);
    let nparts: i32 = r.get(2);
    let batch_gen: i64 = r.get(3);
    let generation: i64 = r.get::<_, i64>(6) + 1;
    let watermark: Option<i64> = r.get(9);
    let group_no: Option<i32> = r.get(12);
    let ttl = cfg.leases.ttl_seconds as f64;
    tx.execute(
        "UPDATE stream_partitions SET lease_owner = $3, lease_gen = $4, lease_expires = now() + make_interval(secs => $5),
             updated_at = now() WHERE interface_id = $1 AND part = $2",
        &[&iface, &part, &worker, &generation, &ttl],
    )
    .await?;
    tx.execute(
        "UPDATE streams SET lease_expires = GREATEST(lease_expires, now() + make_interval(secs => $2)) WHERE interface_id = $1",
        &[&iface, &ttl],
    )
    .await?;
    let rows = tx
        .query(
            &format!(
                "SELECT {FILE_COLS} FROM stream_files sf JOIN files_ledger f ON f.id = sf.file_id
                 WHERE sf.interface_id = $1 AND f.status = 'processing' AND f.lease_gen = $2 ORDER BY sf.order_key"
            ),
            &[&iface, &batch_gen],
        )
        .await?;
    let kind: String = r.get(4);
    let mut files: Vec<LeaseFile> = rows.iter().map(|x| lease_file(x, kind == "reparse", watermark)).collect();
    attach_nums(tx, &mut files).await?;
    let sessions_index_prefix = match (cfg.index_mode, group_no) {
        (IndexMode::Grouped, Some(g)) => naming::group_index_prefix(&cfg.elasticsearch.prefix, g),
        _ => cfg.elasticsearch.prefix.clone(),
    };
    Ok(Lease {
        stream: iface.clone(),
        interface: iface,
        node: r.get(10),
        generation,
        kind,
        ttl_seconds: cfg.leases.ttl_seconds,
        checkpoint_ref: r.get(7),
        watermark,
        state: r.get(8),
        finalize: r.get(5),
        class: r.get(11),
        sessions_index_prefix,
        es_prefix: cfg.elasticsearch.prefix.clone(),
        group_no,
        policies: r.get(13),
        reparse: None,
        files,
        partition: Some(PartitionInfo { index: part, count: nparts }),
    })
}

const FILE_COLS: &str = "f.id, f.path, f.size, f.format, f.compression, f.linktype, f.first_ts, f.last_ts,
                         f.sequence, COALESCE(sf.overlap_group, f.id), f.final, f.arkime_file_num, f.sha256, f.meta";

fn lease_file(r: &tokio_postgres::Row, reparse: bool, watermark: Option<i64>) -> LeaseFile {
    let first_ts: Option<i64> = r.get(6);
    LeaseFile {
        file_id: r.get(0),
        path: r.get(1),
        size: r.get(2),
        format: r.get(3),
        compression: r.get(4),
        linktype: r.get(5),
        first_ts,
        last_ts: r.get(7),
        sequence: r.get(8),
        overlap_group: r.get(9),
        is_final: r.get(10),
        late: !reparse && matches!((first_ts, watermark), (Some(f), Some(w)) if f < w),
        arkime_file_num: r.get(11),
        sha256: r.get(12),
        meta: r.get(13),
        nums: BTreeMap::new(),
    }
}

async fn attach_nums(tx: &Transaction<'_>, files: &mut [LeaseFile]) -> Result<()> {
    let ids: Vec<i64> = files.iter().map(|f| f.file_id).collect();
    if ids.is_empty() {
        return Ok(());
    }
    for r in tx.query("SELECT file_id, key, num FROM file_nums WHERE file_id = ANY($1)", &[&ids]).await? {
        let id: i64 = r.get(0);
        if let Some(f) = files.iter_mut().find(|f| f.file_id == id) {
            f.nums.insert(r.get(1), r.get(2));
        }
    }
    Ok(())
}

/// Head of the stream: consecutive queued files in order, whole overlap groups, stopping after a
/// group with a `final` file. Returns (files, more_remaining).
async fn select_batch(
    tx: &Transaction<'_>,
    iface: &str,
    reparse_job: Option<i64>,
    watermark: Option<i64>,
    max_files: usize,
    max_bytes: i64,
) -> Result<(Vec<LeaseFile>, bool)> {
    recompute_overlaps(tx, iface, reparse_job).await?;
    let fetch = (max_files + 10_000) as i64;
    let rows = tx
        .query(
            &format!(
                "SELECT {FILE_COLS}
                 FROM stream_files sf JOIN files_ledger f ON f.id = sf.file_id
                 WHERE sf.interface_id = $1 AND f.status = 'queued'
                   AND f.reparse_job_id IS NOT DISTINCT FROM $2
                 ORDER BY sf.order_key LIMIT $3"
            ),
            &[&iface, &reparse_job, &fetch],
        )
        .await?;
    let all: Vec<LeaseFile> = rows.iter().map(|r| lease_file(r, reparse_job.is_some(), watermark)).collect();
    let mut out: Vec<LeaseFile> = vec![];
    let mut bytes = 0i64;
    let mut i = 0;
    while i < all.len() {
        let g = all[i].overlap_group;
        let j = (i..all.len()).find(|&j| all[j].overlap_group != g).unwrap_or(all.len());
        let gbytes: i64 = all[i..j].iter().map(|f| f.size).sum();
        if !out.is_empty() && (out.len() + (j - i) > max_files || bytes + gbytes > max_bytes) {
            break;
        }
        bytes += gbytes;
        let has_final = all[i..j].iter().any(|f| f.is_final);
        out.extend(all[i..j].iter().cloned());
        i = j;
        if has_final {
            break;
        }
    }
    let more = i < all.len() || rows.len() as i64 == fetch;
    attach_nums(tx, &mut out).await?;
    Ok((out, more))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    #[serde(rename = "gen")]
    pub generation: i64,
    pub worker_id: Option<String>,
    /// Progress checkpoint written during the lease (input positions inside the leased files). Stored
    /// as the stream's (or re-parse job's) checkpoint so that a lease that expires resumes from it.
    pub checkpoint_ref: Option<String>,
    /// Partition index of a partition lease.
    pub partition: Option<i32>,
}

pub async fn heartbeat(st: &AppState, stream: &str, req: &HeartbeatRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let ttl = st.cfg.leases.ttl_seconds as f64;
    let tx = c.transaction().await?;
    if let Some(part) = req.partition {
        let n = tx
            .execute(
                "UPDATE stream_partitions SET lease_expires = now() + make_interval(secs => $4),
                     checkpoint_ref = COALESCE($5, checkpoint_ref), updated_at = now()
                 WHERE interface_id = $1 AND part = $2 AND lease_gen = $3 AND lease_owner IS NOT NULL AND NOT done
                   AND ($6::text IS NULL OR lease_owner = $6)
                   AND batch_gen = (SELECT lease_gen FROM streams WHERE interface_id = $1 AND lease_owner = $7)",
                &[&stream, &part, &req.generation, &ttl, &req.checkpoint_ref, &req.worker_id, &PARTITIONED],
            )
            .await?;
        if n == 0 {
            return Err(stale(st, stream, req.generation));
        }
        tx.execute(
            "UPDATE streams SET lease_expires = GREATEST(lease_expires, now() + make_interval(secs => $2)) WHERE interface_id = $1",
            &[&stream, &ttl],
        )
        .await?;
        tx.commit().await?;
        return Ok(json!({"ok": true, "ttl_seconds": st.cfg.leases.ttl_seconds}));
    }
    let n = tx
        .execute(
            "UPDATE streams SET lease_expires = now() + make_interval(secs => $3)
             WHERE interface_id = $1 AND lease_gen = $2 AND lease_owner IS NOT NULL
               AND ($4::text IS NULL OR lease_owner = $4)",
            &[&stream, &req.generation, &ttl, &req.worker_id],
        )
        .await?;
    if n == 0 {
        return Err(stale(st, stream, req.generation));
    }
    if let Some(r) = &req.checkpoint_ref {
        let s = lock_stream(&tx, stream).await?;
        if s.kind.as_deref() == Some("reparse") {
            tx.execute("UPDATE jobs SET progress = progress || jsonb_build_object('checkpoint_ref', $2::text) WHERE id = $1", &[&s.reparse_job, r])
                .await?;
        } else {
            tx.execute("UPDATE streams SET checkpoint_ref = $2, updated_at = now() WHERE interface_id = $1", &[&stream, r]).await?;
        }
    }
    tx.commit().await?;
    Ok(json!({"ok": true, "ttl_seconds": st.cfg.leases.ttl_seconds}))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileNumRequest {
    #[serde(rename = "gen")]
    pub generation: i64,
    pub worker_id: Option<String>,
    pub file_id: i64,
    /// Arkime file number the worker allocated (`<prefix>sequence fn-<node>`).
    pub num: i64,
    /// None: the file's own number (`files_ledger.arkime_file_num`, in-place files doc). Some: a
    /// keyed number of one rewritten output of the file (`file_nums`).
    pub key: Option<String>,
    pub partition: Option<i32>,
}

/// Record an Arkime file number of a leased file as soon as it is allocated, so that a replay after a
/// crash reuses it (files `_id` and session `fileId` stay stable). The first number stored wins; the
/// stored number is returned.
pub async fn set_file_num(st: &AppState, stream: &str, req: &FileNumRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let s = lock_stream(&tx, stream).await?;
    let batch_gen = match req.partition {
        Some(part) => {
            let p = lock_part(&tx, stream, part).await?;
            if !part_current(&s, &p, req.generation, req.worker_id.as_deref()) {
                return Err(stale(st, stream, req.generation));
            }
            p.batch_gen
        }
        None => {
            if s.owner.is_none() || s.generation != req.generation || req.worker_id.as_ref().is_some_and(|w| Some(w) != s.owner.as_ref()) {
                return Err(stale(st, stream, req.generation));
            }
            req.generation
        }
    };
    let ok = tx
        .query_opt(
            "SELECT 1 FROM files_ledger WHERE id = $1 AND interface_id = $2 AND status = 'processing' AND lease_gen = $3",
            &[&req.file_id, &stream, &batch_gen],
        )
        .await?;
    if ok.is_none() {
        return Err(Error::BadRequest(format!("file {} is not part of this lease", req.file_id)));
    }
    let num: Option<i64> = match &req.key {
        None => tx
            .query_one(
                "UPDATE files_ledger SET arkime_file_num = COALESCE(arkime_file_num, $2), updated_at = now() WHERE id = $1
                 RETURNING arkime_file_num",
                &[&req.file_id, &req.num],
            )
            .await?
            .get(0),
        Some(k) => {
            tx.execute("INSERT INTO file_nums (file_id, key, num) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", &[&req.file_id, k, &req.num]).await?;
            tx.query_one("SELECT num FROM file_nums WHERE file_id = $1 AND key = $2", &[&req.file_id, k]).await?.get(0)
        }
    };
    tx.commit().await?;
    Ok(json!({"ok": true, "num": num}))
}

fn stale(st: &AppState, stream: &str, generation: i64) -> Error {
    inc(&st.metrics.lease_stale_rejections);
    Error::Conflict(format!("lease generation {generation} for stream {stream} is not current"))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileResult {
    pub file_id: i64,
    /// done | done_with_warnings | done_with_errors | failed | queued (not processed; retry later)
    pub status: String,
    pub accounting: Option<Value>,
    pub blake3_full: Option<String>,
    pub last_ts: Option<i64>,
    pub packets: Option<i64>,
    pub arkime_file_num: Option<i64>,
    pub error: Option<String>,
    /// Partition leases: sessions counters of the in-place files doc (`{"num", "started", "present"}`,
    /// or an array of them: one per section of an Arkime 7 multi-section pcapng), summed over the
    /// partitions into the files docs when the batch is merged.
    pub files_doc: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeadLetter {
    pub file_id: Option<i64>,
    pub path: String,
    pub count: i64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteRequest {
    #[serde(rename = "gen")]
    pub generation: i64,
    pub worker_id: Option<String>,
    #[serde(default)]
    pub files: Vec<FileResult>,
    pub checkpoint_ref: Option<String>,
    pub watermark: Option<i64>,
    /// `waiting` | `finalized`
    pub state: String,
    #[serde(default)]
    pub deadletters: Vec<DeadLetter>,
    /// documents saved with tag `wise-failed` in this batch (re-enrich backfill)
    #[serde(default)]
    pub wise_retry: Vec<crate::reenrich::WiseRetryItem>,
    /// Partition index of a partition lease.
    pub partition: Option<i32>,
    /// The worker's cluster db: `elasticsearch` (default) or `postgres`. The merged files doc counters
    /// are written by the coordinator, or (`postgres` without `clusterDbUrl`) handed to workers
    /// (counters.rs).
    #[serde(default)]
    pub cluster_db: Option<String>,
}

/// Packets invariant (PLAN §8.1): packets_read == packets_in_sessions + Σ discards.packets.
/// Returns Some(message) if the accounting record has the fields and violates it.
pub fn accounting_violation(acc: &Value) -> Option<String> {
    let read = acc.get("packets_read")?.as_i64()?;
    let ins = acc.get("packets_in_sessions")?.as_i64()?;
    let mut disc = 0i64;
    if let Some(d) = acc.get("discards").and_then(|d| d.as_object()) {
        for v in d.values() {
            disc += v.as_i64().or_else(|| v.get("packets").and_then(|p| p.as_i64())).unwrap_or(0);
        }
    }
    (read != ins + disc).then(|| format!("accounting: packets_read {read} != in_sessions {ins} + discards {disc}"))
}

const FILE_RESULT_STATUSES: &[&str] = &["done", "done_with_warnings", "done_with_errors", "failed", "queued"];

fn validate_complete(req: &CompleteRequest) -> Result<()> {
    if req.state != "waiting" && req.state != "finalized" {
        return Err(Error::BadRequest("state must be waiting or finalized".into()));
    }
    for f in &req.files {
        if !FILE_RESULT_STATUSES.contains(&f.status.as_str()) {
            return Err(Error::BadRequest(format!("file {}: invalid status {:?}", f.file_id, f.status)));
        }
    }
    Ok(())
}

/// Commit a batch: file results, checkpoint, watermark and stream state, all in ONE transaction.
/// A partition lease stores its result; the last partition commits the merged batch.
pub async fn complete(st: &AppState, stream: &str, req: &CompleteRequest) -> Result<Value> {
    validate_complete(req)?;
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let s = lock_stream(&tx, stream).await?;
    if let Some(part) = req.partition {
        return complete_partition(st, tx, stream, req, &s, part).await;
    }
    if s.owner.is_none() || s.generation != req.generation || req.worker_id.as_ref().is_some_and(|w| Some(w) != s.owner.as_ref()) {
        return Err(stale(st, stream, req.generation));
    }
    insert_side_results(&tx, stream, req).await?;
    let (updated, returned) = commit_batch(&tx, stream, req, &s).await?;
    tx.commit().await?;
    inc(&st.metrics.completes);
    tracing::info!(stream, generation = req.generation, files = updated, returned, state = %req.state, "lease completed");
    Ok(json!({"ok": true, "files_updated": updated, "files_returned": returned, "state": req.state}))
}

async fn insert_side_results(tx: &Transaction<'_>, stream: &str, req: &CompleteRequest) -> Result<()> {
    for d in &req.deadletters {
        tx.execute(
            "INSERT INTO deadletters (file_id, interface_id, path, count, reason) VALUES ($1, $2, $3, $4, $5)",
            &[&d.file_id, &stream, &d.path, &d.count, &d.reason],
        )
        .await?;
    }
    crate::reenrich::insert_items(tx, stream, &req.wise_retry, false).await?;
    Ok(())
}

/// File results, stream state and lease end of a (possibly merged) batch. `req.generation` is the
/// batch generation the files were leased under.
async fn commit_batch(tx: &Transaction<'_>, stream: &str, req: &CompleteRequest, s: &LockedStream) -> Result<(usize, u64)> {
    let kind = s.kind.clone().unwrap_or_else(|| "ingest".into());
    let batch_final = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM files_ledger WHERE interface_id = $1 AND status = 'processing'
                            AND lease_gen = $2 AND final)",
            &[&stream, &req.generation],
        )
        .await?
        .get::<_, bool>(0);

    let mut updated = 0;
    for f in &req.files {
        let mut status = f.status.clone();
        let mut error = f.error.clone();
        if let Some(msg) = f.accounting.as_ref().and_then(accounting_violation)
            && (status == "done" || status == "done_with_warnings")
        {
            status = "done_with_errors".into();
            error = Some(msg);
        }
        let terminal = status != "queued";
        let n = tx
            .execute(
                "UPDATE files_ledger SET status = $3, accounting = COALESCE($4, accounting),
                     blake3_full = COALESCE($5, blake3_full),
                     last_ts = COALESCE($6, last_ts),
                     last_ts_source = CASE WHEN $6::bigint IS NULL THEN last_ts_source ELSE 'worker' END,
                     packets = COALESCE($7, packets), arkime_file_num = COALESCE($8, arkime_file_num),
                     error = $9, updated_at = now(),
                     completed_at = CASE WHEN $10 THEN now() ELSE completed_at END,
                     lease_gen = CASE WHEN $10 THEN lease_gen ELSE NULL END,
                     reparse_job_id = CASE WHEN $10 THEN NULL ELSE reparse_job_id END
                 WHERE id = $1 AND interface_id = $2 AND status = 'processing' AND lease_gen = $11",
                &[
                    &f.file_id,
                    &stream,
                    &status,
                    &f.accounting,
                    &f.blake3_full,
                    &f.last_ts,
                    &f.packets,
                    &f.arkime_file_num,
                    &error,
                    &terminal,
                    &req.generation,
                ],
            )
            .await?;
        if n != 1 {
            // Dropping `tx` rolls back everything done so far.
            return Err(Error::BadRequest(format!("file {} is not part of this lease", f.file_id)));
        }
        updated += 1;
    }
    // Files of the lease that were not reported go back to the queue.
    let returned = tx
        .execute(
            "UPDATE files_ledger SET status = 'queued', lease_gen = NULL, updated_at = now()
             WHERE interface_id = $1 AND status = 'processing' AND lease_gen = $2",
            &[&stream, &req.generation],
        )
        .await?;

    let finalized = req.state == "finalized";
    if kind == "reparse" {
        let job = s.reparse_job.ok_or_else(|| anyhow::anyhow!("reparse lease without job"))?;
        let remaining: i64 =
            tx.query_one("SELECT count(*) FROM files_ledger WHERE reparse_job_id = $1 AND status IN ('queued','processing')", &[&job]).await?.get(0);
        tx.execute(
            "UPDATE jobs SET progress = progress || jsonb_build_object('checkpoint_ref', $2::text,
                 'files_done', COALESCE((progress->>'files_done')::bigint, 0) + $3::bigint),
                 updated_at = now() WHERE id = $1",
            &[&job, &req.checkpoint_ref, &(updated as i64)],
        )
        .await?;
        if remaining == 0 && finalized {
            tx.execute("UPDATE jobs SET state = 'done', finished_at = now(), updated_at = now() WHERE id = $1", &[&job]).await?;
            tx.execute("UPDATE streams SET reparse_job_id = NULL WHERE interface_id = $1", &[&stream]).await?;
        }
    } else {
        // Finalize still needed: a final file (or finalize lease) completed without finalizing.
        let need_finalize = !finalized && (batch_final || kind == "finalize");
        tx.execute(
            "UPDATE streams SET checkpoint_ref = $2, watermark = COALESCE($3, watermark), state = $4,
                 finalize_requested = $5, last_complete_at = now(), updated_at = now()
             WHERE interface_id = $1",
            &[&stream, &req.checkpoint_ref, &req.watermark, &req.state, &need_finalize],
        )
        .await?;
        if finalized {
            tx.execute(
                "UPDATE jobs SET state = 'done', finished_at = now(), updated_at = now()
                 WHERE id = $1 AND state IN ('pending','running')",
                &[&s.finalize_job],
            )
            .await?;
            tx.execute("UPDATE streams SET finalize_job_id = NULL WHERE interface_id = $1", &[&stream]).await?;
        }
    }
    tx.execute("UPDATE streams SET lease_owner = NULL, lease_kind = NULL, lease_expires = NULL WHERE interface_id = $1", &[&stream]).await?;
    Ok((updated, returned))
}

/// A partition finished its share of the batch. The last one merges all partition results and
/// commits the batch like a single lease would.
async fn complete_partition(
    st: &AppState,
    tx: deadpool_postgres::Transaction<'_>,
    stream: &str,
    req: &CompleteRequest,
    s: &LockedStream,
    part: i32,
) -> Result<Value> {
    let p = lock_part(&tx, stream, part).await?;
    if !part_current(s, &p, req.generation, req.worker_id.as_deref()) {
        return Err(stale(st, stream, req.generation));
    }
    for f in &req.files {
        let ok = tx
            .query_opt(
                "SELECT 1 FROM files_ledger WHERE id = $1 AND interface_id = $2 AND status = 'processing' AND lease_gen = $3",
                &[&f.file_id, &stream, &p.batch_gen],
            )
            .await?;
        if ok.is_none() {
            return Err(Error::BadRequest(format!("file {} is not part of this lease", f.file_id)));
        }
    }
    insert_side_results(&tx, stream, req).await?;
    let mut stored = req.clone();
    stored.deadletters.clear();
    stored.wise_retry.clear();
    let result = serde_json::to_value(&stored).map_err(anyhow::Error::from)?;
    tx.execute(
        "UPDATE stream_partitions SET done = true, result = $3, lease_owner = NULL, lease_expires = NULL,
             checkpoint_ref = $4, updated_at = now() WHERE interface_id = $1 AND part = $2",
        &[&stream, &part, &result, &req.checkpoint_ref],
    )
    .await?;
    let rows = tx.query("SELECT part, done, result FROM stream_partitions WHERE interface_id = $1 ORDER BY part", &[&stream]).await?;
    let pending = rows.iter().filter(|r| !r.get::<_, bool>(1)).count();
    if pending > 0 {
        tx.commit().await?;
        tracing::info!(stream, partition = part, pending, "partition completed");
        return Ok(json!({"ok": true, "partition": part, "partitions_pending": pending, "state": req.state}));
    }
    let parts: Vec<CompleteRequest> =
        rows.iter().map(|r| serde_json::from_value(r.get::<_, Value>(2))).collect::<std::result::Result<_, _>>().map_err(anyhow::Error::from)?;
    let mut merged = merge_partitions(&parts);
    merged.generation = p.batch_gen;
    let nparts = parts.len() as i32;
    let refs: Vec<String> = parts.iter().filter_map(|r| r.checkpoint_ref.clone()).collect();
    merged.checkpoint_ref = (merged.state == "waiting" && !refs.is_empty()).then(|| format!("partitions:{}", refs.join(",")));
    let (updated, returned) = commit_batch(&tx, stream, &merged, s).await?;
    tx.execute("UPDATE streams SET partitions = $2 WHERE interface_id = $1", &[&stream, &nparts]).await?;
    if merged.state == "finalized" {
        tx.execute("UPDATE stream_partitions SET checkpoint_ref = NULL WHERE interface_id = $1", &[&stream]).await?;
    }
    // in-place files docs: sessions counters summed over the partitions, recorded in this
    // transaction and applied afterwards (counters.rs): by the coordinator (Elasticsearch cluster
    // db, or Postgres through clusterDbUrl), else by the completing worker (`files_counters`)
    let docs: Vec<Value> = merged
        .files
        .iter()
        .filter_map(|f| f.files_doc.as_ref())
        .flat_map(|fd| if let Some(a) = fd.as_array() { a.clone() } else { vec![fd.clone()] })
        .collect();
    let cluster_db = if parts.iter().any(|p| p.cluster_db.as_deref() == Some("postgres")) { "postgres" } else { "elasticsearch" };
    let written = crate::counters::coordinator_applies(st, cluster_db);
    let node: String = tx.query_one("SELECT node_name FROM interfaces WHERE id = $1", &[&stream]).await?.get(0);
    let counters = crate::counters::record(&tx, stream, &node, cluster_db, &docs, !written).await?;
    tx.commit().await?;
    inc(&st.metrics.completes);
    tracing::info!(stream, generation = p.batch_gen, partitions = nparts, files = updated, returned, state = %merged.state, "partitioned batch completed");
    if written && !counters.is_empty() {
        let ids: Vec<i64> = counters.iter().filter_map(|c| c["id"].as_i64()).collect();
        if let Err(e) = crate::counters::apply_pending(st, Some(&ids), ids.len() as i64).await {
            tracing::warn!(stream, "files doc session counters (retried by the job runner): {e:#}");
        }
    }
    let mut out = json!({"ok": true, "partition": part, "partitions_pending": 0, "files_updated": updated, "files_returned": returned,
                         "state": merged.state, "files_docs": docs, "files_docs_written": written});
    if !written {
        out["files_counters"] = Value::from(counters);
    }
    Ok(out)
}

/// Merge the partition results of one batch (PLAN §8.1 accounting: `packets_read` once, sessions and
/// discards summed, `other_partition` dropped).
pub fn merge_partitions(parts: &[CompleteRequest]) -> CompleteRequest {
    let rank = |s: &str| match s {
        "done" => 0,
        "done_with_warnings" => 1,
        "done_with_errors" => 2,
        "failed" => 3,
        _ => 4, // queued: not processed
    };
    let mut files: Vec<FileResult> = vec![];
    for (i, f) in parts[0].files.iter().enumerate() {
        let all: Vec<&FileResult> =
            parts.iter().map(|p| p.files.iter().find(|x| x.file_id == f.file_id).unwrap_or(&p.files[i.min(p.files.len() - 1)])).collect();
        let all: Vec<&FileResult> = all.into_iter().filter(|x| x.file_id == f.file_id).collect();
        let status = all.iter().map(|x| x.status.as_str()).max_by_key(|s| rank(s)).unwrap_or("done").to_string();
        let accs: Vec<&Value> = all.iter().filter_map(|x| x.accounting.as_ref()).collect();
        let errors: Vec<String> = all.iter().filter_map(|x| x.error.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        let mut files_doc = None;
        if let Some(fd) = all.iter().find_map(|x| x.files_doc.as_ref()) {
            // one doc, or one per pcapng section (matched by position)
            let list = |v: &Value| -> Vec<Value> { if let Some(a) = v.as_array() { a.clone() } else { vec![v.clone()] } };
            let summed: Vec<Value> = list(fd)
                .iter()
                .enumerate()
                .map(|(i, d)| {
                    let sum = |k: &str| all.iter().filter_map(|x| list(x.files_doc.as_ref()?).get(i)?.get(k)?.as_i64()).sum::<i64>();
                    json!({"num": d["num"], "started": sum("started"), "present": sum("present")})
                })
                .collect();
            files_doc = Some(if fd.is_array() { Value::from(summed) } else { summed[0].clone() });
        }
        files.push(FileResult {
            file_id: f.file_id,
            status,
            accounting: (accs.len() == all.len() && !accs.is_empty()).then(|| merge_accounting(&accs)),
            blake3_full: all.iter().find_map(|x| x.blake3_full.clone()),
            last_ts: all.iter().find_map(|x| x.last_ts),
            packets: all.iter().find_map(|x| x.packets),
            arkime_file_num: all.iter().find_map(|x| x.arkime_file_num),
            error: (!errors.is_empty()).then(|| errors.join("; ")),
            files_doc,
        });
    }
    let finalized = parts.iter().all(|p| p.state == "finalized");
    CompleteRequest {
        generation: 0,
        worker_id: None,
        files,
        checkpoint_ref: None,
        watermark: parts.iter().filter_map(|p| p.watermark).max(),
        state: if finalized { "finalized" } else { "waiting" }.into(),
        deadletters: vec![],
        wise_retry: vec![],
        partition: None,
        cluster_db: parts.iter().find_map(|p| p.cluster_db.clone()),
    }
}

/// Accounting records of the partitions of one file: counts of read input are equal in every
/// partition (taken once); session counts, discards and documents are summed.
pub fn merge_accounting(parts: &[&Value]) -> Value {
    let Some(first) = parts.first().and_then(|v| v.as_object()) else { return parts.first().map(|v| (*v).clone()).unwrap_or(Value::Null) };
    let mut keys: Vec<&String> = first.keys().collect();
    for p in &parts[1..] {
        if let Some(o) = p.as_object() {
            for k in o.keys() {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
    }
    let sum = |vals: &[&Value]| -> Value { json!(vals.iter().filter_map(|v| v.as_i64()).sum::<i64>()) };
    let mut out = Map::new();
    for k in keys {
        let vals: Vec<&Value> = parts.iter().filter_map(|p| p.get(k.as_str())).collect();
        let v = match k.as_str() {
            "packets_in_sessions" => sum(&vals),
            "discards" | "docs" => {
                let mut m: BTreeMap<String, i64> = BTreeMap::new();
                for v in &vals {
                    for (dk, dv) in v.as_object().into_iter().flatten() {
                        if dk != "other_partition" {
                            *m.entry(dk.clone()).or_default() += dv.as_i64().unwrap_or(0);
                        }
                    }
                }
                json!(m.into_iter().filter(|(_, n)| *n != 0 || k == "docs").map(|(a, b)| (a, json!(b))).collect::<Map<String, Value>>())
            }
            "rewritten" => Value::Array(vals.iter().flat_map(|v| v.as_array().cloned().unwrap_or_default()).collect()),
            "group" => merge_accounting(&vals),
            _ => vals[0].clone(),
        };
        out.insert(k.clone(), v);
    }
    out.insert("partitions".into(), json!(parts.len()));
    Value::Object(out)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRequest {
    #[serde(rename = "gen")]
    pub generation: i64,
    pub worker_id: Option<String>,
    /// e.g. `shutdown`, `error`, `budget_exhausted` (promotes the stream to the next class).
    pub reason: String,
    /// Optional checkpoint written before releasing (kept for the next holder).
    pub checkpoint_ref: Option<String>,
    pub watermark: Option<i64>,
    pub partition: Option<i32>,
}

pub async fn release(st: &AppState, stream: &str, req: &ReleaseRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let s = lock_stream(&tx, stream).await?;
    if let Some(part) = req.partition {
        // the batch stays with the stream; only this partition goes back to the pool
        let p = lock_part(&tx, stream, part).await?;
        if !part_current(&s, &p, req.generation, req.worker_id.as_deref()) {
            return Err(stale(st, stream, req.generation));
        }
        tx.execute(
            "UPDATE stream_partitions SET lease_owner = NULL, lease_expires = NULL, checkpoint_ref = COALESCE($3, checkpoint_ref),
                 updated_at = now() WHERE interface_id = $1 AND part = $2",
            &[&stream, &part, &req.checkpoint_ref],
        )
        .await?;
    } else {
        if s.owner.is_none() || s.generation != req.generation || req.worker_id.as_ref().is_some_and(|w| Some(w) != s.owner.as_ref()) {
            return Err(stale(st, stream, req.generation));
        }
        tx.execute(
            "UPDATE files_ledger SET status = 'queued', lease_gen = NULL, updated_at = now()
             WHERE interface_id = $1 AND status = 'processing' AND lease_gen = $2",
            &[&stream, &req.generation],
        )
        .await?;
        if req.checkpoint_ref.is_some() {
            if s.kind.as_deref() == Some("reparse") {
                tx.execute(
                    "UPDATE jobs SET progress = progress || jsonb_build_object('checkpoint_ref', $2::text) WHERE id = $1",
                    &[&s.reparse_job, &req.checkpoint_ref],
                )
                .await?;
            } else {
                tx.execute(
                    "UPDATE streams SET checkpoint_ref = $2, watermark = COALESCE($3, watermark), state = 'waiting'
                     WHERE interface_id = $1",
                    &[&stream, &req.checkpoint_ref, &req.watermark],
                )
                .await?;
            }
        }
    }
    let mut class: String = tx.query_one("SELECT class FROM interfaces WHERE id = $1", &[&stream]).await?.get(0);
    let mut promoted = false;
    if req.reason == "budget_exhausted"
        && let Some(next) = st.cfg.class_index(&class).and_then(|i| st.cfg.classes.get(i + 1))
    {
        class = next.name.clone();
        tx.execute("UPDATE interfaces SET class = $2, updated_at = now() WHERE id = $1", &[&stream, &class]).await?;
        tx.execute("UPDATE streams SET promotions = promotions + 1 WHERE interface_id = $1", &[&stream]).await?;
        promoted = true;
    }
    if req.partition.is_none() {
        tx.execute(
            "UPDATE streams SET lease_owner = NULL, lease_kind = NULL, lease_expires = NULL, updated_at = now()
             WHERE interface_id = $1",
            &[&stream],
        )
        .await?;
    }
    tx.commit().await?;
    inc(&st.metrics.releases);
    if promoted {
        inc(&st.metrics.promotions);
    }
    tracing::info!(stream, generation = req.generation, partition = ?req.partition, reason = %req.reason, class = %class, promoted, "lease released");
    Ok(json!({"ok": true, "class": class, "promoted": promoted}))
}

struct LockedPart {
    owner: Option<String>,
    generation: i64,
    batch_gen: i64,
    done: bool,
}

async fn lock_part(tx: &Transaction<'_>, stream: &str, part: i32) -> Result<LockedPart> {
    let r = tx
        .query_opt(
            "SELECT lease_owner, lease_gen, batch_gen, done FROM stream_partitions WHERE interface_id = $1 AND part = $2 FOR UPDATE",
            &[&stream, &part],
        )
        .await?
        .ok_or_else(|| Error::Conflict(format!("stream {stream} has no partition {part}")))?;
    Ok(LockedPart { owner: r.get(0), generation: r.get(1), batch_gen: r.get(2), done: r.get(3) })
}

/// The partition lease `generation` (held by `worker`) is current: its batch is the stream's.
fn part_current(s: &LockedStream, p: &LockedPart, generation: i64, worker: Option<&str>) -> bool {
    s.owner.as_deref() == Some(PARTITIONED)
        && s.generation == p.batch_gen
        && !p.done
        && p.generation == generation
        && p.owner.is_some()
        && worker.is_none_or(|w| p.owner.as_deref() == Some(w))
}

struct LockedStream {
    owner: Option<String>,
    generation: i64,
    kind: Option<String>,
    reparse_job: Option<i64>,
    finalize_job: Option<i64>,
}

async fn lock_stream(tx: &Transaction<'_>, stream: &str) -> Result<LockedStream> {
    let r = tx
        .query_opt(
            "SELECT lease_owner, lease_gen, lease_kind, reparse_job_id, finalize_job_id
             FROM streams WHERE interface_id = $1 FOR UPDATE",
            &[&stream],
        )
        .await?
        .ok_or_else(|| Error::NotFound(format!("stream {stream}")))?;
    Ok(LockedStream { owner: r.get(0), generation: r.get(1), kind: r.get(2), reparse_job: r.get(3), finalize_job: r.get(4) })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accounting() {
        let ok = json!({"packets_read": 10, "packets_in_sessions": 7, "discards": {"a": 1, "b": {"packets": 2, "bytes": 9}}});
        assert!(accounting_violation(&ok).is_none());
        let bad = json!({"packets_read": 10, "packets_in_sessions": 7, "discards": {}});
        assert!(accounting_violation(&bad).is_some());
        assert!(accounting_violation(&json!({})).is_none());
    }
}
