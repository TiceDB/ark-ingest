//! File registration: inspection, fingerprinting, duplicate detection, stream ordering and overlap
//! groups (PLAN §4.2, §4.3, §4.8.1).

use crate::config::DupScope;
use crate::error::{Error, Result};
use crate::interfaces;
use crate::metrics::inc;
use crate::naming;
use crate::pcapinfo;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio_postgres::Transaction;

const DUP_LOCK_NS: i32 = 0x41524b44; // "ARKD"

#[derive(Debug, Clone, Default)]
pub struct RegisterRequest {
    pub interface: String,
    pub path: String,
    pub sha256: Option<String>,
    /// Seconds since the epoch (fractions allowed). Used only if the file header can't provide it.
    pub first_ts: Option<f64>,
    /// Seconds since the epoch; preferred over the tail scan.
    pub last_ts: Option<f64>,
    pub sequence: Option<i64>,
    pub final_: bool,
    pub meta: Option<serde_json::Value>,
}

/// JSON form of the manifest (`final` is a Rust keyword).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestMessage {
    pub interface: String,
    pub path: String,
    pub sha256: Option<String>,
    pub first_ts: Option<f64>,
    pub last_ts: Option<f64>,
    pub sequence: Option<i64>,
    #[serde(rename = "final", default)]
    pub is_final: bool,
    pub meta: Option<serde_json::Value>,
}

impl From<ManifestMessage> for RegisterRequest {
    fn from(m: ManifestMessage) -> Self {
        RegisterRequest {
            interface: m.interface,
            path: m.path,
            sha256: m.sha256,
            first_ts: m.first_ts,
            last_ts: m.last_ts,
            sequence: m.sequence,
            final_: m.is_final,
            meta: m.meta,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RegisterResult {
    pub file_id: i64,
    pub status: String,
    /// true when this exact (path, content) was registered before (idempotent re-registration).
    pub existing: bool,
    pub duplicate_of: Option<i64>,
    pub node: String,
    pub error: Option<String>,
}

fn secs_to_ns(s: f64) -> i64 {
    (s * 1e9).round() as i64
}

struct Inspected {
    size: u64,
    mtime_ns: Option<i64>,
    qfp: String,
    info: std::result::Result<pcapinfo::FileInfo, String>,
}

fn inspect_blocking(path: &Path, tail: u64) -> std::io::Result<Inspected> {
    let md = std::fs::metadata(path)?;
    if !md.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mtime_ns = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64);
    let (size, qfp) = pcapinfo::quick_fingerprint(path)?;
    let info = pcapinfo::inspect(path, tail).map_err(|e| e.to_string());
    Ok(Inspected { size, mtime_ns, qfp, info })
}

/// Register one file. Idempotent: the same (path, content) returns the existing ledger row.
pub async fn register(st: &AppState, req: RegisterRequest, source: &str) -> Result<RegisterResult> {
    naming::validate_interface_id(&req.interface)?;
    if !req.path.starts_with('/') {
        return Err(Error::BadRequest("path must be absolute".into()));
    }
    let path = PathBuf::from(&req.path);
    let tail = st.cfg.registration.tail_scan_bytes;
    let p2 = path.clone();
    let ins = tokio::task::spawn_blocking(move || inspect_blocking(&p2, tail))
        .await
        .map_err(|e| Error::Internal(e.into()))?
        .map_err(|e| Error::BadRequest(format!("cannot read {}: {e}", req.path)))?;

    // Pre-compute content hashes outside the transaction when a quick-fingerprint match exists.
    let scope_if = (st.cfg.registration.dup_scope == DupScope::Interface).then(|| req.interface.clone());
    let mut new_full: Option<String> = None;
    {
        let c = st.pool.get().await?;
        let cands = c
            .query(
                "SELECT id FROM files_ledger WHERE quick_fingerprint = $1 AND path <> $2
                   AND status NOT IN ('skipped_duplicate','failed')
                   AND ($3::text IS NULL OR interface_id = $3) LIMIT 1",
                &[&ins.qfp, &req.path, &scope_if],
            )
            .await?;
        if !cands.is_empty() {
            new_full = Some(hash_file(&path).await?);
        }
    }

    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let iface = interfaces::ensure(&tx, &st.cfg, &req.interface).await?;
    // Serialise registrations of identical content.
    tx.execute("SELECT pg_advisory_xact_lock($1, hashtext($2))", &[&DUP_LOCK_NS, &ins.qfp]).await?;

    if let Some(r) = tx
        .query_opt(
            "SELECT id, status, duplicate_of, error, interface_id FROM files_ledger
             WHERE path = $1 AND quick_fingerprint = $2",
            &[&req.path, &ins.qfp],
        )
        .await?
    {
        let id: i64 = r.get(0);
        let status: String = r.get(1);
        if req.final_ && status != "skipped_duplicate" {
            tx.execute("UPDATE files_ledger SET final = true, updated_at = now() WHERE id = $1", &[&id])
                .await?;
            mark_final_if_processed(&tx, id).await?;
        }
        tx.commit().await?;
        return Ok(RegisterResult {
            file_id: id,
            status,
            existing: true,
            duplicate_of: r.get(2),
            node: iface.node_name,
            error: r.get(3),
        });
    }

    // Duplicate content check (quick fingerprint, confirmed by full BLAKE3).
    let mut duplicate_of = None;
    let cands = tx
        .query(
            "SELECT id, path, blake3_full FROM files_ledger WHERE quick_fingerprint = $1
               AND status NOT IN ('skipped_duplicate','failed')
               AND ($2::text IS NULL OR interface_id = $2) ORDER BY id",
            &[&ins.qfp, &scope_if],
        )
        .await?;
    for cand in &cands {
        let cid: i64 = cand.get(0);
        let cpath: String = cand.get(1);
        let cfull: Option<String> = cand.get(2);
        let cfull = match cfull {
            Some(h) => h,
            None => match hash_file(Path::new(&cpath)).await {
                Ok(h) => {
                    tx.execute("UPDATE files_ledger SET blake3_full = $2 WHERE id = $1", &[&cid, &h])
                        .await?;
                    h
                }
                Err(_) => continue, // original not readable: cannot prove duplicate
            },
        };
        if new_full.is_none() {
            new_full = Some(hash_file(&path).await?);
        }
        if new_full.as_deref() == Some(cfull.as_str()) {
            duplicate_of = Some(cid);
            break;
        }
    }

    let (status, info, error) = match (&ins.info, duplicate_of) {
        (_, Some(_)) => ("skipped_duplicate", ins.info.as_ref().ok(), None),
        (Ok(i), None) => ("queued", Some(i), None),
        (Err(e), None) => ("failed", None, Some(e.clone())),
    };
    let first_ts = info.and_then(|i| i.first_ts).or(req.first_ts.map(secs_to_ns));
    let (last_ts, last_src) = match (req.last_ts, info.and_then(|i| i.last_ts)) {
        (Some(m), _) => (Some(secs_to_ns(m)), Some("manifest")),
        (None, Some(t)) => (Some(t), Some("tail_scan")),
        _ => (None, None),
    };
    let size = ins.size as i64;
    let row = tx
        .query_one(
            "INSERT INTO files_ledger (interface_id, path, size, mtime_ns, quick_fingerprint, blake3_full,
                 sha256, status, format, compression, linktype, snaplen, first_ts, last_ts, last_ts_source,
                 sequence, final, source, meta, duplicate_of, arkime_node, error)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
             RETURNING id",
            &[
                &req.interface,
                &req.path,
                &size,
                &ins.mtime_ns,
                &ins.qfp,
                &new_full,
                &req.sha256,
                &status,
                &info.map(|i| i.format),
                &info.map(|i| i.compression),
                &info.and_then(|i| i.linktype).map(|v| v as i32),
                &info.and_then(|i| i.snaplen).map(|v| v as i64),
                &first_ts,
                &last_ts,
                &last_src,
                &req.sequence,
                &req.final_,
                &source,
                &req.meta,
                &duplicate_of,
                &iface.node_name,
                &error,
            ],
        )
        .await?;
    let id: i64 = row.get(0);
    if status == "queued" {
        let key = naming::order_key(first_ts, req.sequence, &req.path);
        tx.execute(
            "INSERT INTO stream_files (file_id, interface_id, order_key) VALUES ($1, $2, $3)",
            &[&id, &req.interface, &key],
        )
        .await?;
        recompute_overlaps(&tx, &req.interface, None).await?;
        // New data supersedes a pending (not yet leased) max-wait finalize.
        tx.execute(
            "UPDATE jobs SET state = 'cancelled', error = 'superseded by new file', updated_at = now(),
                    finished_at = now()
             WHERE id = (SELECT finalize_job_id FROM streams WHERE interface_id = $1
                         AND finalize_requested AND lease_owner IS NULL) AND state = 'pending'",
            &[&req.interface],
        )
        .await?;
        tx.execute(
            "UPDATE streams SET last_file_id = $2, last_file_at = now(), updated_at = now(),
                 finalize_requested = CASE WHEN lease_owner IS NULL AND finalize_job_id IS NOT NULL
                                           THEN false ELSE finalize_requested END,
                 finalize_job_id = CASE WHEN lease_owner IS NULL THEN NULL ELSE finalize_job_id END
             WHERE interface_id = $1",
            &[&req.interface, &id],
        )
        .await?;
    }
    tx.commit().await?;
    match status {
        "queued" => inc(&st.metrics.files_registered),
        "skipped_duplicate" => inc(&st.metrics.files_duplicate),
        _ => inc(&st.metrics.files_failed_registration),
    }
    tracing::debug!(file_id = id, path = %req.path, status, "registered");
    Ok(RegisterResult {
        file_id: id,
        status: status.into(),
        existing: false,
        duplicate_of,
        node: iface.node_name,
        error,
    })
}

/// A `final:true` manifest for a file that was already processed: finalize the stream now.
async fn mark_final_if_processed(tx: &Transaction<'_>, file_id: i64) -> Result<()> {
    tx.execute(
        "UPDATE streams s SET finalize_requested = true, updated_at = now()
         FROM files_ledger f WHERE f.id = $1 AND s.interface_id = f.interface_id
           AND f.status IN ('done','done_with_warnings','done_with_errors') AND s.state = 'waiting'",
        &[&file_id],
    )
    .await?;
    Ok(())
}

async fn hash_file(path: &Path) -> Result<String> {
    let p = path.to_path_buf();
    Ok(tokio::task::spawn_blocking(move || pcapinfo::full_blake3(&p))
        .await
        .map_err(|e| Error::Internal(e.into()))??)
}

/// Recompute overlap groups of the queued files of one interface. Files are visited in stream order;
/// a file joins the current group when its first_ts is before the group's end (max known last_ts;
/// an unknown last_ts is treated as first_ts, i.e. files are assumed contiguous until processed) or
/// equals the group's start. `reparse_job` selects the files of a re-parse instead of normal ingest.
pub async fn recompute_overlaps(tx: &Transaction<'_>, interface: &str, reparse_job: Option<i64>) -> Result<()> {
    let rows = tx
        .query(
            "SELECT f.id, f.first_ts, f.last_ts, sf.overlap_group FROM stream_files sf
             JOIN files_ledger f ON f.id = sf.file_id
             WHERE sf.interface_id = $1 AND f.status = 'queued'
               AND f.reparse_job_id IS NOT DISTINCT FROM $2
             ORDER BY sf.order_key",
            &[&interface, &reparse_job],
        )
        .await?;
    type Row4 = (i64, Option<i64>, Option<i64>, Option<i64>);
    let files: Vec<Row4> =
        rows.iter().map(|r| (r.get(0), r.get(1), r.get(2), r.get(3))).collect();
    for (id, group) in overlap_groups(&files.iter().map(|f| (f.0, f.1, f.2)).collect::<Vec<_>>()) {
        let cur = files.iter().find(|f| f.0 == id).and_then(|f| f.3);
        if cur != Some(group) {
            tx.execute("UPDATE stream_files SET overlap_group = $2 WHERE file_id = $1", &[&id, &group])
                .await?;
        }
    }
    Ok(())
}

/// Pure overlap grouping over files already in stream order: (id, first_ts, last_ts) → (id, group).
pub fn overlap_groups(files: &[(i64, Option<i64>, Option<i64>)]) -> Vec<(i64, i64)> {
    let mut out = vec![];
    let mut group: Option<(i64, i64, i64)> = None; // (group id, start, end)
    for &(id, first, last) in files {
        match (first, group) {
            (Some(f), Some((g, start, end))) if f < end || f == start => {
                group = Some((g, start, end.max(last.unwrap_or(f))));
                out.push((id, g));
            }
            _ => {
                group = first.map(|f| (id, f, last.unwrap_or(f).max(f)));
                out.push((id, id));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn groups() {
        let f = [
            (1, Some(0), Some(10)),
            (2, Some(5), Some(20)),  // overlaps 1
            (3, Some(20), Some(30)), // touches end: new group
            (4, Some(25), None),     // overlaps 3
            (5, Some(40), None),
            (6, Some(40), None), // same start as 5: overlap
            (7, Some(41), None), // unknown end of 5/6: assumed contiguous
            (8, None, None),
        ];
        assert_eq!(overlap_groups(&f), vec![(1, 1), (2, 1), (3, 3), (4, 3), (5, 5), (6, 5), (7, 7), (8, 8)]);
    }
}
