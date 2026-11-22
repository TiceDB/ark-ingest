//! HTTP API (axum). See the crate README section in `lib.rs` for the endpoint list.

use crate::error::{Error, Result};
use crate::interfaces;
use crate::jobs::{self, DeleteRequest, JOB_COLS, ReparseRequest};
use crate::lease::{self, CompleteRequest, FileNumRequest, HeartbeatRequest, LeaseRequest, ReleaseRequest};
use crate::maxwait;
use crate::registry::{self, ManifestMessage};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Map, Value, json};

pub fn router(st: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .route("/v1/files", post(post_file).get(list_files))
        .route("/v1/files/{id}", get(get_file))
        .route("/v1/lease", post(post_lease))
        .route("/v1/lease/{stream}/heartbeat", post(post_heartbeat))
        .route("/v1/lease/{stream}/complete", post(post_complete))
        .route("/v1/lease/{stream}/release", post(post_release))
        .route("/v1/lease/{stream}/filenum", post(post_filenum))
        .route("/v1/files_counters/applied", post(post_counters_applied))
        .route("/v1/status", get(status))
        .route("/v1/reparse", post(post_reparse))
        .route("/v1/interfaces", get(list_interfaces))
        .route("/v1/interfaces/{id}", get(get_interface).patch(patch_interface))
        .route("/v1/interfaces/{id}/delete", post(post_delete))
        .route("/v1/groups/rebalance", post(post_rebalance))
        .route("/v1/jobs", get(list_jobs))
        .route("/v1/jobs/{id}", get(get_job))
        .route("/v1/wise_retry", post(post_wise_retry).get(list_wise_retry))
        .route("/v1/reenrich", post(post_reenrich))
        .route("/v1/reenrich/{job}/claim", post(post_reenrich_claim))
        .route("/v1/reenrich/{job}/results", post(post_reenrich_results))
        .route("/v1/reenrich/{job}/finish", post(post_reenrich_finish))
        .with_state(st)
}

/// Parse a JSON body ourselves so that malformed input becomes a uniform 400.
fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    let body = if body.is_empty() { b"{}".as_slice() } else { body };
    serde_json::from_slice(body).map_err(|e| Error::BadRequest(format!("invalid JSON body: {e}")))
}

async fn metrics(State(st): State<AppState>) -> Result<impl IntoResponse> {
    let body = crate::metrics::render(&st).await?;
    Ok(([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body))
}

/// Manifest: register a file. Responds after the ledger insert committed (201 new, 200 existing).
async fn post_file(State(st): State<AppState>, body: axum::body::Bytes) -> Result<impl IntoResponse> {
    let m: ManifestMessage = parse(&body)?;
    let prefixes = &st.cfg.manifest.allowed_path_prefixes;
    if !prefixes.is_empty() && !prefixes.iter().any(|p| m.path.starts_with(p.as_str())) {
        return Err(Error::BadRequest(format!("path {} is outside manifest.allowedPathPrefixes", m.path)));
    }
    if m.path.split('/').any(|s| s == "..") {
        return Err(Error::BadRequest("path must not contain ..".into()));
    }
    let r = registry::register(&st, m.into(), "manifest").await?;
    let code = if r.existing { StatusCode::OK } else { StatusCode::CREATED };
    Ok((code, Json(r)))
}

const FILE_COLS: &str = "id, interface_id, path, size, status, format, compression, linktype, first_ts, last_ts,
    last_ts_source, sequence, final, source, duplicate_of, arkime_node, arkime_file_num, packets, accounting,
    error, quick_fingerprint, blake3_full, sha256, meta, lease_gen, reparse_job_id, attempts,
    extract(epoch from registered_at)::float8 AS registered, extract(epoch from completed_at)::float8 AS completed";

fn file_json(r: &tokio_postgres::Row) -> Value {
    json!({
        "file_id": r.get::<_, i64>("id"), "interface": r.get::<_, String>("interface_id"),
        "path": r.get::<_, String>("path"), "size": r.get::<_, i64>("size"),
        "status": r.get::<_, String>("status"), "format": r.get::<_, Option<String>>("format"),
        "compression": r.get::<_, Option<String>>("compression"), "linktype": r.get::<_, Option<i32>>("linktype"),
        "first_ts": r.get::<_, Option<i64>>("first_ts"), "last_ts": r.get::<_, Option<i64>>("last_ts"),
        "last_ts_source": r.get::<_, Option<String>>("last_ts_source"),
        "sequence": r.get::<_, Option<i64>>("sequence"), "final": r.get::<_, bool>("final"),
        "source": r.get::<_, String>("source"), "duplicate_of": r.get::<_, Option<i64>>("duplicate_of"),
        "arkime_node": r.get::<_, String>("arkime_node"), "arkime_file_num": r.get::<_, Option<i64>>("arkime_file_num"),
        "packets": r.get::<_, Option<i64>>("packets"), "accounting": r.get::<_, Option<Value>>("accounting"),
        "error": r.get::<_, Option<String>>("error"), "quick_fingerprint": r.get::<_, String>("quick_fingerprint"),
        "blake3_full": r.get::<_, Option<String>>("blake3_full"), "sha256": r.get::<_, Option<String>>("sha256"),
        "meta": r.get::<_, Option<Value>>("meta"), "lease_gen": r.get::<_, Option<i64>>("lease_gen"),
        "reparse_job_id": r.get::<_, Option<i64>>("reparse_job_id"), "attempts": r.get::<_, i32>("attempts"),
        "registered_at": r.get::<_, f64>("registered"), "completed_at": r.get::<_, Option<f64>>("completed"),
    })
}

#[derive(Deserialize)]
struct FilesQuery {
    status: Option<String>,
    interface: Option<String>,
    after_id: Option<i64>,
    limit: Option<i64>,
}

async fn list_files(State(st): State<AppState>, Query(q): Query<FilesQuery>) -> Result<Json<Value>> {
    let c = st.pool.get().await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 10_000);
    let statuses: Option<Vec<String>> = q.status.map(|s| s.split(',').map(String::from).collect());
    let rows = c
        .query(
            &format!(
                "SELECT {FILE_COLS} FROM files_ledger
                 WHERE ($1::text[] IS NULL OR status = ANY($1)) AND ($2::text IS NULL OR interface_id = $2)
                   AND id > $3 ORDER BY id LIMIT $4"
            ),
            &[&statuses, &q.interface, &q.after_id.unwrap_or(0), &limit],
        )
        .await?;
    let files: Vec<Value> = rows.iter().map(file_json).collect();
    let next = if files.len() as i64 == limit { files.last().map(|f| f["file_id"].clone()) } else { None };
    Ok(Json(json!({"files": files, "next_after_id": next})))
}

async fn get_file(State(st): State<AppState>, Path(id): Path<i64>) -> Result<Json<Value>> {
    let c = st.pool.get().await?;
    let r = c
        .query_opt(&format!("SELECT {FILE_COLS} FROM files_ledger WHERE id = $1"), &[&id])
        .await?
        .ok_or_else(|| Error::NotFound(format!("file {id}")))?;
    Ok(Json(file_json(&r)))
}

async fn post_lease(State(st): State<AppState>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: LeaseRequest = parse(&body)?;
    let leases = lease::acquire(&st, &req).await?;
    let mut out = json!({"leases": leases});
    if req.cluster_db.as_deref() == Some("postgres") {
        match crate::counters::hand_out(&st, 256).await {
            Ok(c) if !c.is_empty() => out["files_counters"] = Value::from(c),
            Ok(_) => {}
            Err(e) => tracing::warn!("files counters hand-out: {e:#}"),
        }
    }
    Ok(Json(out))
}

async fn post_heartbeat(State(st): State<AppState>, Path(s): Path<String>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: HeartbeatRequest = parse(&body)?;
    Ok(Json(lease::heartbeat(&st, &s, &req).await?))
}

async fn post_complete(State(st): State<AppState>, Path(s): Path<String>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: CompleteRequest = parse(&body)?;
    Ok(Json(lease::complete(&st, &s, &req).await?))
}

async fn post_filenum(State(st): State<AppState>, Path(s): Path<String>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: FileNumRequest = parse(&body)?;
    Ok(Json(lease::set_file_num(&st, &s, &req).await?))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CountersApplied {
    ids: Vec<i64>,
}

/// A worker wrote these handed-out files doc counters (counters.rs).
async fn post_counters_applied(State(st): State<AppState>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: CountersApplied = parse(&body)?;
    let n = crate::counters::mark_applied(&st, &req.ids).await?;
    Ok(Json(json!({"ok": true, "applied": n})))
}

async fn post_release(State(st): State<AppState>, Path(s): Path<String>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: ReleaseRequest = parse(&body)?;
    Ok(Json(lease::release(&st, &s, &req).await?))
}

/// Backlog per class, oldest backlog age, files by status, streams by state, active leases, jobs.
pub async fn status_snapshot(st: &AppState) -> Result<Value> {
    let c = st.pool.get().await?;
    let mut by_status = Map::new();
    for r in c.query("SELECT status, count(*), COALESCE(sum(size),0)::bigint FROM files_ledger GROUP BY status", &[]).await? {
        by_status.insert(r.get(0), json!({"files": r.get::<_, i64>(1), "bytes": r.get::<_, i64>(2)}));
    }
    let mut backlog = Map::new();
    for cl in &st.cfg.classes {
        backlog.insert(cl.name.clone(), json!({"streams": 0, "files": 0, "bytes": 0, "oldest_age_seconds": 0.0}));
    }
    for r in c
        .query(
            "SELECT i.class, count(DISTINCT f.interface_id), count(*), COALESCE(sum(f.size),0)::bigint,
                    COALESCE(extract(epoch from now() - min(f.registered_at)), 0)::float8
             FROM files_ledger f JOIN interfaces i ON i.id = f.interface_id
             WHERE f.status IN ('queued','processing') GROUP BY i.class",
            &[],
        )
        .await?
    {
        backlog.insert(
            r.get(0),
            json!({"streams": r.get::<_, i64>(1), "files": r.get::<_, i64>(2), "bytes": r.get::<_, i64>(3),
                   "oldest_age_seconds": r.get::<_, f64>(4)}),
        );
    }
    let oldest = backlog.values().filter_map(|v| v["oldest_age_seconds"].as_f64()).fold(0.0, f64::max);
    let mut streams = Map::new();
    for r in c.query("SELECT state, count(*) FROM streams GROUP BY state", &[]).await? {
        streams.insert(r.get(0), json!(r.get::<_, i64>(1)));
    }
    let active: i64 = c.query_one("SELECT count(*) FROM streams WHERE lease_owner IS NOT NULL AND lease_expires > now()", &[]).await?.get(0);
    let finalize_pending: i64 = c.query_one("SELECT count(*) FROM streams WHERE finalize_requested", &[]).await?.get(0);
    let mut jobs = Map::new();
    for r in c.query("SELECT kind || '/' || state, count(*) FROM jobs GROUP BY 1", &[]).await? {
        jobs.insert(r.get(0), json!(r.get::<_, i64>(1)));
    }
    let wise_retry = crate::reenrich::counts(&**c).await?;
    let files_counters_pending = crate::counters::pending(&**c).await?;
    Ok(json!({
        "backlog": backlog, "oldest_backlog_age_seconds": oldest, "files_by_status": by_status,
        "streams_by_state": streams, "active_leases": active, "finalize_pending": finalize_pending, "jobs": jobs,
        "wise_retry": wise_retry, "files_counters_pending": files_counters_pending,
    }))
}

async fn status(State(st): State<AppState>) -> Result<Json<Value>> {
    Ok(Json(status_snapshot(&st).await?))
}

async fn post_reparse(State(st): State<AppState>, body: axum::body::Bytes) -> Result<impl IntoResponse> {
    let req: ReparseRequest = parse(&body)?;
    Ok((StatusCode::CREATED, Json(jobs::create_reparse(&st, &req).await?)))
}

async fn post_delete(State(st): State<AppState>, Path(id): Path<String>, body: axum::body::Bytes) -> Result<impl IntoResponse> {
    let req: DeleteRequest = parse(&body)?;
    Ok((StatusCode::ACCEPTED, Json(jobs::create_delete(&st, &id, &req).await?)))
}

async fn post_rebalance(State(st): State<AppState>) -> Result<Json<Value>> {
    let est = interfaces::estimate_bytes_per_day(&st).await?;
    let moves = interfaces::rebalance(&st).await?;
    Ok(Json(json!({"estimates_updated": est, "moves": moves})))
}

const IFACE_SQL: &str = "SELECT i.id, i.node_name, i.class, i.group_no, i.max_wait_secs, i.priority, i.bytes_per_day,
    i.policies, i.deleting, s.state, s.lease_owner, s.lease_gen, s.lease_kind,
    extract(epoch from s.lease_expires)::float8, s.checkpoint_ref, s.watermark, s.finalize_requested,
    s.reparse_job_id, s.promotions,
    (SELECT count(*) FROM files_ledger f WHERE f.interface_id = i.id AND f.status IN ('queued','processing'))
    FROM interfaces i JOIN streams s ON s.interface_id = i.id";

fn iface_json(r: &tokio_postgres::Row) -> Value {
    json!({
        "id": r.get::<_, String>(0), "node": r.get::<_, String>(1), "class": r.get::<_, String>(2),
        "group_no": r.get::<_, Option<i32>>(3), "max_wait_seconds": r.get::<_, Option<i64>>(4),
        "priority": r.get::<_, f64>(5), "bytes_per_day": r.get::<_, i64>(6), "policies": r.get::<_, Value>(7),
        "deleting": r.get::<_, bool>(8),
        "stream": {
            "state": r.get::<_, String>(9), "lease_owner": r.get::<_, Option<String>>(10),
            "lease_gen": r.get::<_, i64>(11), "lease_kind": r.get::<_, Option<String>>(12),
            "lease_expires": r.get::<_, Option<f64>>(13), "checkpoint_ref": r.get::<_, Option<String>>(14),
            "watermark": r.get::<_, Option<i64>>(15), "finalize_requested": r.get::<_, bool>(16),
            "reparse_job_id": r.get::<_, Option<i64>>(17), "promotions": r.get::<_, i32>(18),
            "backlog_files": r.get::<_, i64>(19),
        },
    })
}

async fn list_interfaces(State(st): State<AppState>) -> Result<Json<Value>> {
    let c = st.pool.get().await?;
    let rows = c.query(&format!("{IFACE_SQL} ORDER BY i.id"), &[]).await?;
    Ok(Json(json!({"interfaces": rows.iter().map(iface_json).collect::<Vec<_>>()})))
}

async fn get_interface(State(st): State<AppState>, Path(id): Path<String>) -> Result<Json<Value>> {
    let c = st.pool.get().await?;
    let r = c.query_opt(&format!("{IFACE_SQL} WHERE i.id = $1"), &[&id]).await?.ok_or_else(|| Error::NotFound(format!("interface {id}")))?;
    let mut v = iface_json(&r);
    v["groups"] = json!(interfaces::group_history(&**c, &id).await?);
    v["effective_max_wait_seconds"] = json!(maxwait::max_wait_for(&st, &**c, &id).await?);
    Ok(Json(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InterfacePatch {
    class: Option<String>,
    max_wait_seconds: Option<Option<i64>>,
    priority: Option<f64>,
    bytes_per_day: Option<i64>,
    policies: Option<Value>,
}

async fn patch_interface(State(st): State<AppState>, Path(id): Path<String>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let p: InterfacePatch = parse(&body)?;
    if let Some(cl) = &p.class
        && st.cfg.class_index(cl).is_none()
    {
        return Err(Error::BadRequest(format!("unknown class {cl:?}")));
    }
    let c = st.pool.get().await?;
    let n = c
        .execute(
            "UPDATE interfaces SET class = COALESCE($2, class),
                 max_wait_secs = CASE WHEN $3 THEN $4 ELSE max_wait_secs END,
                 priority = COALESCE($5, priority), bytes_per_day = COALESCE($6, bytes_per_day),
                 policies = COALESCE($7, policies), updated_at = now()
             WHERE id = $1",
            &[&id, &p.class, &p.max_wait_seconds.is_some(), &p.max_wait_seconds.flatten(), &p.priority, &p.bytes_per_day, &p.policies],
        )
        .await?;
    if n == 0 {
        return Err(Error::NotFound(format!("interface {id}")));
    }
    drop(c);
    get_interface(State(st), Path(id)).await
}

#[derive(Deserialize)]
struct JobsQuery {
    kind: Option<String>,
    state: Option<String>,
    interface: Option<String>,
    limit: Option<i64>,
}

async fn list_jobs(State(st): State<AppState>, Query(q): Query<JobsQuery>) -> Result<Json<Value>> {
    let c = st.pool.get().await?;
    let rows = c
        .query(
            &format!(
                "SELECT {JOB_COLS} FROM jobs WHERE ($1::text IS NULL OR kind = $1)
                   AND ($2::text IS NULL OR state = $2) AND ($3::text IS NULL OR interface_id = $3)
                 ORDER BY id DESC LIMIT $4"
            ),
            &[&q.kind, &q.state, &q.interface, &q.limit.unwrap_or(100).clamp(1, 10_000)],
        )
        .await?;
    Ok(Json(json!({"jobs": rows.iter().map(jobs::job_json).collect::<Vec<_>>()})))
}

async fn get_job(State(st): State<AppState>, Path(id): Path<i64>) -> Result<Json<Value>> {
    Ok(Json(jobs::get_job(&st, id).await?))
}

async fn post_wise_retry(State(st): State<AppState>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: crate::reenrich::RecordRequest = parse(&body)?;
    Ok(Json(crate::reenrich::record(&st, &req).await?))
}

async fn list_wise_retry(State(st): State<AppState>, Query(q): Query<crate::reenrich::ListQuery>) -> Result<Json<Value>> {
    Ok(Json(crate::reenrich::list(&st, &q).await?))
}

async fn post_reenrich(State(st): State<AppState>, body: axum::body::Bytes) -> Result<impl IntoResponse> {
    let req: crate::reenrich::CreateRequest = parse(&body)?;
    Ok((StatusCode::CREATED, Json(crate::reenrich::create(&st, &req).await?)))
}

async fn post_reenrich_claim(State(st): State<AppState>, Path(job): Path<i64>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: crate::reenrich::ClaimRequest = parse(&body)?;
    Ok(Json(crate::reenrich::claim(&st, job, &req).await?))
}

async fn post_reenrich_results(State(st): State<AppState>, Path(job): Path<i64>, body: axum::body::Bytes) -> Result<Json<Value>> {
    let req: crate::reenrich::ResultsRequest = parse(&body)?;
    Ok(Json(crate::reenrich::results(&st, job, &req).await?))
}

async fn post_reenrich_finish(State(st): State<AppState>, Path(job): Path<i64>) -> Result<Json<Value>> {
    Ok(Json(crate::reenrich::finish(&st, job).await?))
}
