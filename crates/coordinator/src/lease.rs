//! Stream leases for the worker pull API (PLAN §4.3, §4.10). Exactly one owner per stream; the lease
//! generation is the fencing token; every state change of a lease is one transaction.

use crate::config::IndexMode;
use crate::error::{Error, Result};
use crate::metrics::inc;
use crate::naming;
use crate::registry::recompute_overlaps;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_postgres::Transaction;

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
}

/// Grant up to `capacity` stream leases.
pub async fn acquire(st: &AppState, req: &LeaseRequest) -> Result<Vec<Lease>> {
    let cfg = &st.cfg;
    let k = cfg
        .class_index(&req.class)
        .ok_or_else(|| Error::BadRequest(format!("unknown class {:?}", req.class)))?;
    if req.worker_id.is_empty() {
        return Err(Error::BadRequest("worker_id required".into()));
    }
    let allowed: Vec<String> = if cfg.leases.allow_lower_classes {
        cfg.classes[..=k].iter().map(|c| c.name.clone()).collect()
    } else {
        vec![req.class.clone()]
    };
    let weights: Vec<f64> = allowed.iter().map(|n| cfg.classes[cfg.class_index(n).unwrap()].weight).collect();
    let cap = req.capacity.clamp(1, cfg.leases.max_capacity) as i64;
    let max_files = req.max_files.unwrap_or(u32::MAX).min(cfg.leases.max_batch_files).max(1) as usize;
    let max_bytes = req.max_bytes.unwrap_or(u64::MAX).min(cfg.leases.max_batch_bytes) as i64;

    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let rows = tx
        .query(
            "SELECT s.interface_id, s.lease_gen, s.state, s.checkpoint_ref, s.watermark,
                    s.finalize_requested, s.reparse_job_id, i.node_name, i.class, i.group_no, i.policies
             FROM streams s JOIN interfaces i ON i.id = s.interface_id
             WHERE i.class = ANY($1) AND NOT i.deleting
               AND (s.lease_owner IS NULL OR s.lease_expires < now())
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
            &[&allowed, &req.class, &weights, &cap],
        )
        .await?;

    let mut leases = vec![];
    'streams: for r in rows {
        let iface: String = r.get(0);
        let generation: i64 = r.get::<_, i64>(1) + 1;
        let state: String = r.get(2);
        let mut checkpoint_ref: Option<String> = r.get(3);
        let watermark: Option<i64> = r.get(4);
        let finalize_requested: bool = r.get(5);
        let reparse_job: Option<i64> = r.get(6);
        let group_no: Option<i32> = r.get(9);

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
                    let jr = tx
                        .query_one("SELECT params, progress FROM jobs WHERE id = $1", &[&job])
                        .await?;
                    let params: Value = jr.get(0);
                    let progress: Value = jr.get(1);
                    checkpoint_ref = progress["checkpoint_ref"].as_str().map(String::from);
                    reparse = Some(json!({
                        "job_id": job, "from": params["from"], "to": params["to"],
                        "from_ns": params["from_ns"], "to_ns": params["to_ns"],
                        "first_batch": checkpoint_ref.is_none(),
                    }));
                    tx.execute(
                        "UPDATE jobs SET state = 'running', updated_at = now() WHERE id = $1 AND state = 'pending'",
                        &[&job],
                    )
                    .await?;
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
            policies: r.get(10),
            reparse,
            files,
        });
    }
    tx.commit().await?;
    for l in &leases {
        inc(&st.metrics.leases_granted);
        tracing::info!(stream = %l.stream, generation = l.generation, kind = %l.kind, files = l.files.len(),
                       worker = %req.worker_id, "lease granted");
    }
    Ok(leases)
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
            "SELECT f.id, f.path, f.size, f.format, f.compression, f.linktype, f.first_ts, f.last_ts,
                    f.sequence, COALESCE(sf.overlap_group, f.id), f.final, f.arkime_file_num, f.sha256, f.meta
             FROM stream_files sf JOIN files_ledger f ON f.id = sf.file_id
             WHERE sf.interface_id = $1 AND f.status = 'queued'
               AND f.reparse_job_id IS NOT DISTINCT FROM $2
             ORDER BY sf.order_key LIMIT $3",
            &[&iface, &reparse_job, &fetch],
        )
        .await?;
    let all: Vec<LeaseFile> = rows
        .iter()
        .map(|r| {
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
                late: reparse_job.is_none() && matches!((first_ts, watermark), (Some(f), Some(w)) if f < w),
                arkime_file_num: r.get(11),
                sha256: r.get(12),
                meta: r.get(13),
            }
        })
        .collect();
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
}

pub async fn heartbeat(st: &AppState, stream: &str, req: &HeartbeatRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let ttl = st.cfg.leases.ttl_seconds as f64;
    let tx = c.transaction().await?;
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
            tx.execute(
                "UPDATE jobs SET progress = progress || jsonb_build_object('checkpoint_ref', $2::text) WHERE id = $1",
                &[&s.reparse_job, r],
            )
            .await?;
        } else {
            tx.execute("UPDATE streams SET checkpoint_ref = $2, updated_at = now() WHERE interface_id = $1", &[&stream, r])
                .await?;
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
}

/// Record the Arkime file number of a leased file as soon as it is allocated, so that a replay after a
/// crash reuses it (files `_id` and session `fileId` stay stable). The first number stored wins; the
/// stored number is returned.
pub async fn set_file_num(st: &AppState, stream: &str, req: &FileNumRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let s = lock_stream(&tx, stream).await?;
    if s.owner.is_none() || s.generation != req.generation || req.worker_id.as_ref().is_some_and(|w| Some(w) != s.owner.as_ref()) {
        return Err(stale(st, stream, req.generation));
    }
    let r = tx
        .query_opt(
            "UPDATE files_ledger SET arkime_file_num = COALESCE(arkime_file_num, $3), updated_at = now()
             WHERE id = $1 AND interface_id = $2 AND status = 'processing' AND lease_gen = $4
             RETURNING arkime_file_num",
            &[&req.file_id, &stream, &req.num, &req.generation],
        )
        .await?
        .ok_or_else(|| Error::BadRequest(format!("file {} is not part of this lease", req.file_id)))?;
    tx.commit().await?;
    Ok(json!({"ok": true, "num": r.get::<_, Option<i64>>(0)}))
}

fn stale(st: &AppState, stream: &str, generation: i64) -> Error {
    inc(&st.metrics.lease_stale_rejections);
    Error::Conflict(format!("lease generation {generation} for stream {stream} is not current"))
}

#[derive(Debug, Clone, Deserialize)]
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
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeadLetter {
    pub file_id: Option<i64>,
    pub path: String,
    pub count: i64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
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

/// Commit a batch: file results, checkpoint, watermark and stream state, all in ONE transaction.
pub async fn complete(st: &AppState, stream: &str, req: &CompleteRequest) -> Result<Value> {
    if req.state != "waiting" && req.state != "finalized" {
        return Err(Error::BadRequest("state must be waiting or finalized".into()));
    }
    for f in &req.files {
        if !FILE_RESULT_STATUSES.contains(&f.status.as_str()) {
            return Err(Error::BadRequest(format!("file {}: invalid status {:?}", f.file_id, f.status)));
        }
    }
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let s = lock_stream(&tx, stream).await?;
    if s.owner.is_none() || s.generation != req.generation || req.worker_id.as_ref().is_some_and(|w| Some(w) != s.owner.as_ref()) {
        return Err(stale(st, stream, req.generation));
    }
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
    for d in &req.deadletters {
        tx.execute(
            "INSERT INTO deadletters (file_id, interface_id, path, count, reason) VALUES ($1, $2, $3, $4, $5)",
            &[&d.file_id, &stream, &d.path, &d.count, &d.reason],
        )
        .await?;
    }

    crate::reenrich::insert_items(&*tx, stream, &req.wise_retry, false).await?;

    let finalized = req.state == "finalized";
    if kind == "reparse" {
        let job = s.reparse_job.ok_or_else(|| anyhow::anyhow!("reparse lease without job"))?;
        let remaining: i64 = tx
            .query_one(
                "SELECT count(*) FROM files_ledger WHERE reparse_job_id = $1 AND status IN ('queued','processing')",
                &[&job],
            )
            .await?
            .get(0);
        tx.execute(
            "UPDATE jobs SET progress = progress || jsonb_build_object('checkpoint_ref', $2::text,
                 'files_done', COALESCE((progress->>'files_done')::bigint, 0) + $3::bigint),
                 updated_at = now() WHERE id = $1",
            &[&job, &req.checkpoint_ref, &(updated as i64)],
        )
        .await?;
        if remaining == 0 && finalized {
            tx.execute(
                "UPDATE jobs SET state = 'done', finished_at = now(), updated_at = now() WHERE id = $1",
                &[&job],
            )
            .await?;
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
    tx.execute(
        "UPDATE streams SET lease_owner = NULL, lease_kind = NULL, lease_expires = NULL WHERE interface_id = $1",
        &[&stream],
    )
    .await?;
    tx.commit().await?;
    inc(&st.metrics.completes);
    tracing::info!(stream, generation = req.generation, files = updated, returned, state = %req.state, "lease completed");
    Ok(json!({"ok": true, "files_updated": updated, "files_returned": returned, "state": req.state}))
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
}

pub async fn release(st: &AppState, stream: &str, req: &ReleaseRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let s = lock_stream(&tx, stream).await?;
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
    let mut class: String = tx
        .query_one("SELECT class FROM interfaces WHERE id = $1", &[&stream])
        .await?
        .get(0);
    let mut promoted = false;
    if req.reason == "budget_exhausted"
        && let Some(next) = st.cfg.class_index(&class).and_then(|i| st.cfg.classes.get(i + 1))
    {
        class = next.name.clone();
        tx.execute("UPDATE interfaces SET class = $2, updated_at = now() WHERE id = $1", &[&stream, &class])
            .await?;
        tx.execute("UPDATE streams SET promotions = promotions + 1 WHERE interface_id = $1", &[&stream]).await?;
        promoted = true;
    }
    tx.execute(
        "UPDATE streams SET lease_owner = NULL, lease_kind = NULL, lease_expires = NULL, updated_at = now()
         WHERE interface_id = $1",
        &[&stream],
    )
    .await?;
    tx.commit().await?;
    inc(&st.metrics.releases);
    if promoted {
        inc(&st.metrics.promotions);
    }
    tracing::info!(stream, generation = req.generation, reason = %req.reason, class = %class, promoted, "lease released");
    Ok(json!({"ok": true, "class": class, "promoted": promoted}))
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
    Ok(LockedStream {
        owner: r.get(0),
        generation: r.get(1),
        kind: r.get(2),
        reparse_job: r.get(3),
        finalize_job: r.get(4),
    })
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
