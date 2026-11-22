//! Durable session counters of in-place files docs of partitioned batches.
//!
//! The last partition's `complete` sums `sessionsStarted`/`sessionsPresent` per files doc. They are
//! recorded in `files_counters` in the batch-commit transaction and applied to the cluster db
//! afterwards; a row is marked applied only after the write succeeded, and writes set absolute
//! values (idempotent), so a crash of the coordinator or the worker between commit and write cannot
//! lose them:
//! - Elasticsearch cluster db, or a Postgres one reachable through `elasticsearch.clusterDbUrl`: the
//!   coordinator applies them right after the commit and the leader's job runner retries the rest.
//! - Postgres cluster db without `clusterDbUrl`: the completing worker gets them in the `complete`
//!   answer (`files_counters`), writes them and acknowledges (`POST /v1/files_counters/applied`);
//!   unacknowledged rows are handed to the next lease request of any worker that declares
//!   `cluster_db: "postgres"` (again after 30 s while unacknowledged).

use crate::state::AppState;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio_postgres::GenericClient;

/// Seconds before an unacknowledged row is handed to a worker again.
const HAND_OUT_AGAIN_SECONDS: f64 = 30.0;

/// Whether the coordinator itself writes the counters of a batch whose workers use `cluster_db`.
pub fn coordinator_applies(st: &AppState, cluster_db: &str) -> bool {
    cluster_db != "postgres" || st.cluster_pg.is_some()
}

/// Record the summed counters (`[{num, started, present}]`) of a merged batch; older unapplied rows
/// of the same files docs are superseded. `handed_out`: the completing worker applies them. Returns
/// the rows as handed to workers (`{id, node, num, started, present}`).
pub async fn record(
    tx: &tokio_postgres::Transaction<'_>,
    stream: &str,
    node: &str,
    cluster_db: &str,
    docs: &[Value],
    handed_out: bool,
) -> anyhow::Result<Vec<Value>> {
    let mut out = vec![];
    for d in docs {
        let (Some(num), Some(a), Some(b)) = (d["num"].as_i64(), d["started"].as_i64(), d["present"].as_i64()) else { continue };
        tx.execute(
            "UPDATE files_counters SET applied_at = now(), last_error = 'superseded' WHERE node = $1 AND num = $2 AND applied_at IS NULL",
            &[&node, &num],
        )
        .await?;
        let id: i64 = tx
            .query_one(
                "INSERT INTO files_counters (interface_id, node, num, sessions_started, sessions_present, cluster_db, handed_out_at)
                 VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7 THEN now() END) RETURNING id",
                &[&stream, &node, &num, &a, &b, &cluster_db, &handed_out],
            )
            .await?
            .get(0);
        out.push(json!({"id": id, "node": node, "num": num, "started": a, "present": b}));
    }
    Ok(out)
}

/// One files doc update by the coordinator. Ok(false): the doc doesn't exist (nothing to update).
async fn apply_one(st: &AppState, cluster_db: &str, node: &str, num: i64, started: i64, present: i64) -> anyhow::Result<bool> {
    let prefix = &st.cfg.elasticsearch.prefix;
    if cluster_db == "postgres" {
        let t = st.cluster_pg.as_ref().ok_or_else(|| anyhow::anyhow!("no elasticsearch.clusterDbUrl"))?;
        let (client, h) = t.connect().await?;
        let sql = format!("UPDATE {prefix}files SET doc = doc || $2::text::jsonb, version = version + 1 WHERE id = $1");
        let n = client
            .execute(sql.as_str(), &[&format!("{node}-{num}"), &json!({"sessionsStarted": started, "sessionsPresent": present}).to_string()])
            .await?;
        drop(client);
        let _ = h.await;
        return Ok(n > 0);
    }
    let path = format!("{prefix}files/_update/{node}-{num}");
    let body = json!({"doc": {"sessionsStarted": started, "sessionsPresent": present}});
    let (status, _) = st.es.req(Method::POST, &path, Some(&body)).await?;
    Ok(status != StatusCode::NOT_FOUND)
}

/// Apply unapplied rows the coordinator can write (`ids`: only these; None: any, oldest first, at
/// most `limit`). Returns (applied, failed).
pub async fn apply_pending(st: &AppState, ids: Option<&[i64]>, limit: i64) -> anyhow::Result<(usize, usize)> {
    let pg_ok = st.cluster_pg.is_some();
    let rows = {
        let c = st.pool.get().await?;
        let sql = "SELECT id, cluster_db, node, num, sessions_started, sessions_present FROM files_counters
                   WHERE applied_at IS NULL AND (cluster_db <> 'postgres' OR $1) AND ($2::bigint[] IS NULL OR id = ANY($2))
                   ORDER BY id LIMIT $3";
        c.query(sql, &[&pg_ok, &ids.map(|i| i.to_vec()), &limit]).await?
    };
    let (mut ok, mut failed) = (0, 0);
    for r in rows {
        let (id, db, node): (i64, String, String) = (r.get(0), r.get(1), r.get(2));
        let res = apply_one(st, &db, &node, r.get(3), r.get(4), r.get(5)).await;
        let c = st.pool.get().await?;
        match res {
            Ok(found) => {
                let note: Option<&str> = (!found).then_some("files doc not found");
                c.execute("UPDATE files_counters SET applied_at = now(), last_error = $2 WHERE id = $1 AND applied_at IS NULL", &[&id, &note])
                    .await?;
                ok += 1;
            }
            Err(e) => {
                tracing::warn!(id, node = %node, "files doc session counters: {e:#}");
                c.execute("UPDATE files_counters SET attempts = attempts + 1, last_error = $2 WHERE id = $1", &[&id, &format!("{e:#}")]).await?;
                failed += 1;
            }
        }
    }
    Ok((ok, failed))
}

/// Rows a worker with a Postgres cluster db should apply (the coordinator has no `clusterDbUrl`).
pub async fn hand_out(st: &AppState, limit: i64) -> anyhow::Result<Vec<Value>> {
    if st.cluster_pg.is_some() {
        return Ok(vec![]);
    }
    let c = st.pool.get().await?;
    let rows = c
        .query(
            "UPDATE files_counters SET handed_out_at = now() WHERE id IN (
                 SELECT id FROM files_counters WHERE applied_at IS NULL AND cluster_db = 'postgres'
                   AND (handed_out_at IS NULL OR handed_out_at < now() - make_interval(secs => $1))
                 ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED)
             RETURNING id, node, num, sessions_started, sessions_present",
            &[&HAND_OUT_AGAIN_SECONDS, &limit],
        )
        .await?;
    let mut out: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({"id": r.get::<_, i64>(0), "node": r.get::<_, String>(1), "num": r.get::<_, i64>(2),
                        "started": r.get::<_, i64>(3), "present": r.get::<_, i64>(4)})
        })
        .collect();
    out.sort_by_key(|v| v["id"].as_i64());
    Ok(out)
}

/// A worker wrote these rows.
pub async fn mark_applied(st: &AppState, ids: &[i64]) -> anyhow::Result<u64> {
    let c = st.pool.get().await?;
    Ok(c.execute("UPDATE files_counters SET applied_at = now() WHERE id = ANY($1) AND applied_at IS NULL", &[&ids.to_vec()]).await?)
}

/// Job runner tick: retry what the coordinator can write, drop old applied rows.
pub async fn tick(st: &AppState) -> anyhow::Result<()> {
    let (ok, failed) = apply_pending(st, None, 1000).await?;
    if ok + failed > 0 {
        tracing::info!(applied = ok, failed, "files doc session counters");
    }
    let c = st.pool.get().await?;
    // applied rows are kept a day (diagnostics)
    c.execute("DELETE FROM files_counters WHERE applied_at < now() - interval '24 hours'", &[]).await?;
    Ok(())
}

/// Unapplied rows (status).
pub async fn pending(c: &impl GenericClient) -> anyhow::Result<i64> {
    Ok(c.query_one("SELECT count(*) FROM files_counters WHERE applied_at IS NULL", &[]).await?.get(0))
}
