//! WISE re-enrich backfill (PLAN §4.7 WISE row, §8.2 `wise_retry`).
//!
//! Workers record every document saved with tag `wise-failed` (with the document's lookup values) in
//! `wise_retry`, inside the `complete` transaction or with `POST /v1/wise_retry` before a progress
//! checkpoint. A `reenrich` job is executed by `ark-ingest reenrich` (it needs the WISE client and
//! the field registry): it claims batches of pending rows (`claimed_until` lease, so several runners
//! can share a job and a crashed runner's rows come back), repeats the lookups, `_update`s the
//! documents and reports per-row outcomes. Rows that fail `max_attempts` times become `failed`.

use crate::error::{Error, Result};
use crate::jobs::{self, JOB_COLS};
use crate::state::AppState;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::GenericClient;

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct WiseRetryItem {
    pub index: String,
    pub id: String,
    #[serde(default)]
    pub values: Value,
}

/// Upsert rows. A re-recorded document (replay, re-parse) goes back to `pending` unless `keep_done`
/// (the ES sweep: a `done` row's document no longer carries the tag anyway).
pub async fn insert_items<C: GenericClient>(c: &C, iface: &str, items: &[WiseRetryItem], keep_done: bool) -> Result<u64> {
    let mut n = 0;
    for it in items {
        n += c
            .execute(
                "INSERT INTO wise_retry (doc_index, doc_id, vals, interface_id) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (doc_index, doc_id) DO UPDATE SET vals = EXCLUDED.vals,
                     interface_id = EXCLUDED.interface_id,
                     state = CASE WHEN $5 AND wise_retry.state <> 'failed' THEN wise_retry.state ELSE 'pending' END,
                     attempts = CASE WHEN $5 AND wise_retry.state <> 'failed' THEN wise_retry.attempts ELSE 0 END,
                     updated_at = now()",
                &[&it.index, &it.id, &it.values, &iface, &keep_done],
            )
            .await?;
    }
    Ok(n)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRequest {
    pub interface: String,
    pub items: Vec<WiseRetryItem>,
    #[serde(default)]
    pub keep_done: bool,
}

pub async fn record(st: &AppState, req: &RecordRequest) -> Result<Value> {
    let c = st.pool.get().await?;
    let n = insert_items(&**c, &req.interface, &req.items, req.keep_done).await?;
    Ok(json!({"recorded": n}))
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub state: Option<String>,
    pub interface: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list(st: &AppState, q: &ListQuery) -> Result<Value> {
    let c = st.pool.get().await?;
    let rows = c
        .query(
            "SELECT id, doc_index, doc_id, vals, attempts, interface_id, state, last_error, job_id
             FROM wise_retry WHERE ($1::text IS NULL OR state = $1) AND ($2::text IS NULL OR interface_id = $2)
             ORDER BY id LIMIT $3",
            &[&q.state, &q.interface, &q.limit.unwrap_or(100).clamp(1, 10_000)],
        )
        .await?;
    let items: Vec<Value> = rows.iter().map(row_json).collect();
    Ok(json!({"counts": counts(&**c).await?, "items": items}))
}

fn row_json(r: &tokio_postgres::Row) -> Value {
    json!({
        "id": r.get::<_, i64>(0), "doc_index": r.get::<_, String>(1), "doc_id": r.get::<_, String>(2),
        "vals": r.get::<_, Option<Value>>(3), "attempts": r.get::<_, i32>(4),
        "interface": r.get::<_, Option<String>>(5), "state": r.get::<_, String>(6),
        "last_error": r.get::<_, Option<String>>(7), "job_id": r.get::<_, Option<i64>>(8),
    })
}

pub async fn counts<C: GenericClient>(c: &C) -> Result<Value> {
    let mut m = serde_json::Map::new();
    for s in ["pending", "done", "failed"] {
        m.insert(s.into(), json!(0));
    }
    for r in c.query("SELECT state, count(*) FROM wise_retry GROUP BY state", &[]).await? {
        m.insert(r.get(0), json!(r.get::<_, i64>(1)));
    }
    Ok(Value::Object(m))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRequest {
    pub interface: Option<String>,
    pub max_attempts: Option<i64>,
}

/// One active reenrich job per interface filter: an existing pending/running one is returned.
pub async fn create(st: &AppState, req: &CreateRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&0x5245454e_i64]).await?;
    let existing = tx
        .query_opt(
            "SELECT id FROM jobs WHERE kind = 'reenrich' AND state IN ('pending','running')
               AND interface_id IS NOT DISTINCT FROM $1 ORDER BY id LIMIT 1",
            &[&req.interface],
        )
        .await?;
    let id: i64 = match existing {
        Some(r) => r.get(0),
        None => {
            let params = json!({"max_attempts": req.max_attempts.unwrap_or(10).max(1)});
            tx.query_one(
                "INSERT INTO jobs (kind, state, interface_id, params, progress)
                 VALUES ('reenrich', 'pending', $1, $2, '{}') RETURNING id",
                &[&req.interface, &params],
            )
            .await?
            .get(0)
        }
    };
    tx.commit().await?;
    jobs::get_job(st, id).await
}

async fn job_row<C: GenericClient>(c: &C, job: i64) -> Result<(Option<String>, i64, String)> {
    let r = c
        .query_opt("SELECT interface_id, params, state FROM jobs WHERE id = $1 AND kind = 'reenrich'", &[&job])
        .await?
        .ok_or_else(|| Error::NotFound(format!("reenrich job {job}")))?;
    let params: Value = r.get(1);
    Ok((r.get(0), params["max_attempts"].as_i64().unwrap_or(10), r.get(2)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub worker_id: String,
    pub limit: Option<i64>,
    pub claim_seconds: Option<i64>,
}

pub async fn claim(st: &AppState, job: i64, req: &ClaimRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let (iface, max_attempts, state) = job_row(&*tx, job).await?;
    if state != "pending" && state != "running" {
        return Err(Error::Conflict(format!("job {job} is {state}")));
    }
    tx.execute("UPDATE jobs SET state = 'running', updated_at = now() WHERE id = $1 AND state = 'pending'", &[&job]).await?;
    let secs = req.claim_seconds.unwrap_or(300).clamp(10, 86400) as f64;
    let rows = tx
        .query(
            "UPDATE wise_retry SET claimed_by = $1, claimed_until = now() + make_interval(secs => $2),
                 job_id = $3, updated_at = now()
             WHERE id IN (SELECT id FROM wise_retry WHERE state = 'pending' AND attempts < $4
                            AND ($5::text IS NULL OR interface_id = $5)
                            AND (claimed_until IS NULL OR claimed_until < now())
                          ORDER BY id LIMIT $6 FOR UPDATE SKIP LOCKED)
             RETURNING id, doc_index, doc_id, vals, attempts, interface_id, state, last_error, job_id",
            &[&req.worker_id, &secs, &job, &(max_attempts as i32), &iface, &req.limit.unwrap_or(200).clamp(1, 5000)],
        )
        .await?;
    tx.commit().await?;
    Ok(json!({"rows": rows.iter().map(row_json).collect::<Vec<_>>()}))
}

#[derive(Deserialize)]
pub struct RowResult {
    pub id: i64,
    pub outcome: String,
    pub error: Option<String>,
    #[serde(default)]
    pub fields_added: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultsRequest {
    pub worker_id: String,
    pub results: Vec<RowResult>,
}

pub async fn results(st: &AppState, job: i64, req: &ResultsRequest) -> Result<Value> {
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let (_, max_attempts, _) = job_row(&*tx, job).await?;
    let mut cnt = json!({"done": 0, "skipped": 0, "retry": 0, "failed": 0, "fields_added": 0});
    for r in &req.results {
        let (state, attempts_incr) = match r.outcome.as_str() {
            "done" | "skipped" => ("done", 0),
            "retry" => ("pending", 1),
            "failed" => ("failed", 1),
            o => return Err(Error::BadRequest(format!("row {}: invalid outcome {o:?}", r.id))),
        };
        let row = tx
            .query_opt(
                "UPDATE wise_retry SET attempts = attempts + $3,
                     state = CASE WHEN $2 = 'pending' AND attempts + $3 >= $4 THEN 'failed' ELSE $2 END,
                     last_error = $5, claimed_by = NULL, claimed_until = NULL, updated_at = now(),
                     done_at = CASE WHEN $2 = 'done' THEN now() ELSE done_at END
                 WHERE id = $1 AND job_id = $6 AND claimed_by = $7 RETURNING state",
                &[&r.id, &state, &attempts_incr, &(max_attempts as i32), &r.error, &job, &req.worker_id],
            )
            .await?;
        let Some(row) = row else { continue }; // claim expired and taken over: the new claimer reports
        let fin: String = row.get(0);
        let key = if fin == "failed" { "failed" } else { r.outcome.as_str() };
        cnt[key] = json!(cnt[key].as_i64().unwrap_or(0) + 1);
        cnt["fields_added"] = json!(cnt["fields_added"].as_i64().unwrap_or(0) + r.fields_added);
    }
    let mut progress: Value = tx.query_one("SELECT progress FROM jobs WHERE id = $1 FOR UPDATE", &[&job]).await?.get(0);
    for k in ["done", "skipped", "retry", "failed", "fields_added"] {
        progress[k] = json!(progress[k].as_i64().unwrap_or(0) + cnt[k].as_i64().unwrap_or(0));
    }
    tx.execute("UPDATE jobs SET progress = $2, updated_at = now() WHERE id = $1", &[&job, &progress]).await?;
    tx.commit().await?;
    Ok(cnt)
}

/// Close the job: `done` when no row of its scope is left pending (else it stays `pending` for the
/// next run, with the counts in `progress`).
pub async fn finish(st: &AppState, job: i64) -> Result<Value> {
    let c = st.pool.get().await?;
    let (iface, max_attempts, _) = job_row(&**c, job).await?;
    let r = c
        .query_one(
            "SELECT count(*) FILTER (WHERE state = 'pending' AND attempts < $2),
                    count(*) FILTER (WHERE state = 'failed')
             FROM wise_retry WHERE ($1::text IS NULL OR interface_id = $1)",
            &[&iface, &(max_attempts as i32)],
        )
        .await?;
    let (pending, failed): (i64, i64) = (r.get(0), r.get(1));
    let state = if pending == 0 { "done" } else { "pending" };
    c.execute(
        "UPDATE jobs SET state = $2, progress = progress || jsonb_build_object('pending', $3::bigint, 'failed_rows', $4::bigint),
             finished_at = CASE WHEN $2 = 'done' THEN now() ELSE NULL END, updated_at = now()
         WHERE id = $1",
        &[&job, &state, &pending, &failed],
    )
    .await?;
    let r = c.query_one(&format!("SELECT {JOB_COLS} FROM jobs WHERE id = $1"), &[&job]).await?;
    Ok(jobs::job_json(&r))
}
