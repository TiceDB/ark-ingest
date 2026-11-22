//! Jobs: re-parse (served to workers via leases) and per-interface deletion (run by the leader).

use crate::config::IndexMode;
use crate::error::{Error, Result};
use crate::naming;
use crate::state::AppState;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::Transaction;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReparseRequest {
    pub interface: String,
    /// Seconds since the epoch (inclusive range over packet time).
    pub from: f64,
    pub to: f64,
    pub reason: Option<String>,
}

pub fn job_json(r: &tokio_postgres::Row) -> Value {
    json!({
        "id": r.get::<_, i64>("id"),
        "kind": r.get::<_, String>("kind"),
        "state": r.get::<_, String>("state"),
        "interface": r.get::<_, Option<String>>("interface_id"),
        "params": r.get::<_, Value>("params"),
        "progress": r.get::<_, Value>("progress"),
        "error": r.get::<_, Option<String>>("error"),
        "created_at": r.get::<_, f64>("created"),
        "updated_at": r.get::<_, f64>("updated"),
        "finished_at": r.get::<_, Option<f64>>("finished"),
    })
}

pub const JOB_COLS: &str = "id, kind, state, interface_id, params, progress, error,
    extract(epoch from created_at)::float8 AS created, extract(epoch from updated_at)::float8 AS updated,
    extract(epoch from finished_at)::float8 AS finished";

pub async fn get_job(st: &AppState, id: i64) -> Result<Value> {
    let c = st.pool.get().await?;
    let r = c.query_opt(&format!("SELECT {JOB_COLS} FROM jobs WHERE id = $1"), &[&id]).await?.ok_or_else(|| Error::NotFound(format!("job {id}")))?;
    Ok(job_json(&r))
}

/// Mark the processed files of an interface overlapping [from, to] for reprocessing as a separate
/// re-parse pass (fresh state; the worker deletes the old docs of that range first).
pub async fn create_reparse(st: &AppState, req: &ReparseRequest) -> Result<Value> {
    if req.to < req.from {
        return Err(Error::BadRequest("to < from".into()));
    }
    let from_ns = (req.from * 1e9).floor() as i64;
    let to_ns = (req.to * 1e9).ceil() as i64;
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let s = tx
        .query_opt("SELECT reparse_job_id FROM streams WHERE interface_id = $1 FOR UPDATE", &[&req.interface])
        .await?
        .ok_or_else(|| Error::NotFound(format!("interface {}", req.interface)))?;
    if let Some(j) = s.get::<_, Option<i64>>(0) {
        return Err(Error::Conflict(format!("re-parse job {j} is still active for {}", req.interface)));
    }
    let params = json!({"from": req.from, "to": req.to, "from_ns": from_ns, "to_ns": to_ns, "reason": req.reason});
    let job: i64 = tx
        .query_one(
            "INSERT INTO jobs (kind, state, interface_id, params) VALUES ('reparse', 'pending', $1, $2) RETURNING id",
            &[&req.interface, &params],
        )
        .await?
        .get(0);
    let n = tx
        .execute(
            "UPDATE files_ledger f SET status = 'queued', reparse_job_id = $2, lease_gen = NULL,
                 completed_at = NULL, updated_at = now()
             WHERE f.interface_id = $1
               AND (f.status IN ('done','done_with_warnings','done_with_errors')
                    -- a late file handed back by a worker (lateFilePolicy=reparse-window)
                    OR (f.status = 'queued' AND f.reparse_job_id IS NULL))
               AND f.first_ts IS NOT NULL AND f.first_ts <= $4 AND COALESCE(f.last_ts, f.first_ts) >= $3
               AND EXISTS (SELECT 1 FROM stream_files sf WHERE sf.file_id = f.id)",
            &[&req.interface, &job, &from_ns, &to_ns],
        )
        .await?;
    if n == 0 {
        tx.execute("UPDATE jobs SET state = 'done', progress = '{\"files\":0}', finished_at = now() WHERE id = $1", &[&job]).await?;
    } else {
        tx.execute("UPDATE jobs SET progress = jsonb_build_object('files', $2::bigint) WHERE id = $1", &[&job, &(n as i64)]).await?;
        tx.execute("UPDATE streams SET reparse_job_id = $2, updated_at = now() WHERE interface_id = $1", &[&req.interface, &job]).await?;
    }
    tx.commit().await?;
    tracing::info!(interface = %req.interface, job, files = n, "re-parse job created");
    get_job(st, job).await
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRequest {
    /// Also delete the pcap files on disk (requires `jobs.allowPcapDeletion`).
    #[serde(default)]
    pub delete_pcaps: bool,
}

/// Create a delete job for an interface; new leases stop immediately.
pub async fn create_delete(st: &AppState, iface: &str, req: &DeleteRequest) -> Result<Value> {
    if req.delete_pcaps && !st.cfg.jobs.allow_pcap_deletion {
        return Err(Error::BadRequest("pcap deletion is disabled (jobs.allowPcapDeletion)".into()));
    }
    let mut c = st.pool.get().await?;
    let tx = c.transaction().await?;
    let node: String = tx
        .query_opt("SELECT node_name FROM interfaces WHERE id = $1 FOR UPDATE", &[&iface])
        .await?
        .ok_or_else(|| Error::NotFound(format!("interface {iface}")))?
        .get(0);
    if let Some(r) =
        tx.query_opt("SELECT id FROM jobs WHERE kind = 'delete' AND interface_id = $1 AND state IN ('pending','running')", &[&iface]).await?
    {
        return Err(Error::Conflict(format!("delete job {} already active", r.get::<_, i64>(0))));
    }
    let params = json!({"node": node, "delete_pcaps": req.delete_pcaps});
    let job: i64 = tx
        .query_one(
            "INSERT INTO jobs (kind, state, interface_id, params, progress)
             VALUES ('delete', 'pending', $1, $2, '{\"phase\":\"start\"}') RETURNING id",
            &[&iface, &params],
        )
        .await?
        .get(0);
    tx.execute("UPDATE interfaces SET deleting = true, updated_at = now() WHERE id = $1", &[&iface]).await?;
    tx.commit().await?;
    tracing::info!(interface = iface, node = %node, job, "delete job created");
    get_job(st, job).await
}

/// Advance every active delete job by as many phases as possible without waiting.
/// Returns the number of jobs that reached a terminal state.
pub async fn run_jobs_once(st: &AppState) -> Result<usize> {
    let ids: Vec<i64> = {
        let c = st.pool.get().await?;
        c.query("SELECT id FROM jobs WHERE kind = 'delete' AND state IN ('pending','running') ORDER BY id", &[])
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect()
    };
    let mut finished = 0;
    for id in ids {
        let mut c = st.pool.get().await?;
        let tx = c.transaction().await?;
        let Some(r) = tx
            .query_opt(
                "SELECT interface_id, params, progress FROM jobs WHERE id = $1 AND state IN ('pending','running')
                 FOR UPDATE SKIP LOCKED",
                &[&id],
            )
            .await?
        else {
            continue;
        };
        let iface: String = r.get(0);
        let params: Value = r.get(1);
        let mut progress: Value = r.get(2);
        let res = delete_step(st, &tx, &iface, &params, &mut progress).await;
        let (state, error) = match res {
            Ok(true) => ("done", None),
            Ok(false) => ("running", None),
            Err(e) => {
                let errors = progress["errors"].as_i64().unwrap_or(0) + 1;
                progress["errors"] = json!(errors);
                progress["last_error"] = json!(format!("{e:#}"));
                tracing::warn!(job = id, "delete job step failed: {e:#}");
                if errors >= 10 { ("failed", Some(format!("{e:#}"))) } else { ("running", None) }
            }
        };
        tx.execute(
            "UPDATE jobs SET state = $2, progress = $3, error = $4, updated_at = now(),
                 finished_at = CASE WHEN $2 IN ('done','failed') THEN now() END
             WHERE id = $1",
            &[&id, &state, &progress, &error],
        )
        .await?;
        tx.commit().await?;
        if state != "running" {
            finished += 1;
            tracing::info!(job = id, interface = %iface, state, "delete job finished");
        }
    }
    Ok(finished)
}

/// Groups an interface ever belonged to, each with "dedicated": no other interface that may still
/// have documents there (an existing interface, or one without a completed delete) was ever a member.
async fn group_plan(tx: &Transaction<'_>, iface: &str) -> Result<Vec<(i32, bool)>> {
    let rows = tx
        .query(
            "SELECT g.group_no, NOT EXISTS (
                 SELECT 1 FROM interface_groups o
                 WHERE o.group_no = g.group_no AND o.interface_id <> $1
                   AND (EXISTS (SELECT 1 FROM interfaces i WHERE i.id = o.interface_id)
                        OR NOT EXISTS (SELECT 1 FROM interface_tombstones t WHERE t.interface_id = o.interface_id)))
             FROM (SELECT DISTINCT group_no FROM interface_groups WHERE interface_id = $1) g ORDER BY 1",
            &[&iface],
        )
        .await?;
    Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
}

/// Sessions index patterns to `_delete_by_query` (comma separated, may be empty) and the index groups
/// whose indices are dropped instead (grouped mode, dedicated groups).
async fn session_indices(st: &AppState, tx: &Transaction<'_>, iface: &str) -> Result<(String, Vec<i32>)> {
    let p = &st.cfg.elasticsearch.prefix;
    let shared = format!("{p}sessions3-*");
    if st.cfg.index_mode != IndexMode::Grouped {
        return Ok((shared, vec![]));
    }
    let plan = group_plan(tx, iface).await?;
    if plan.is_empty() {
        return Ok((shared, vec![]));
    }
    let mut dbq = vec![];
    let mut drop = vec![];
    for (g, dedicated) in plan {
        if dedicated && st.cfg.jobs.drop_dedicated_groups {
            drop.push(g);
        } else {
            dbq.push(group_pattern(p, g));
        }
    }
    if st.cfg.jobs.delete_include_shared_indices {
        dbq.push(shared);
    }
    Ok((dbq.join(","), drop))
}

fn group_pattern(prefix: &str, g: i32) -> String {
    format!("{}sessions3-*", naming::group_index_prefix(prefix, g))
}

/// Returns Ok(true) when the job is complete.
async fn delete_step(st: &AppState, tx: &Transaction<'_>, iface: &str, params: &Value, progress: &mut Value) -> anyhow::Result<bool> {
    let es = &st.es;
    let p = &st.cfg.elasticsearch.prefix;
    let node = params["node"].as_str().unwrap_or_default().to_string();
    anyhow::ensure!(!node.is_empty(), "job has no node");
    let node_q = json!({"term": {"node": node}});
    loop {
        let phase = progress["phase"].as_str().unwrap_or("start").to_string();
        match phase.as_str() {
            "start" => {
                tx.execute("UPDATE interfaces SET deleting = true WHERE id = $1", &[&iface]).await?;
                let active = tx
                    .query_opt(
                        "SELECT lease_owner FROM streams WHERE interface_id = $1 AND lease_owner IS NOT NULL
                           AND lease_expires > now()",
                        &[&iface],
                    )
                    .await?;
                if active.is_some() {
                    progress["waiting_for"] = json!("active lease");
                    return Ok(false);
                }
                // Fence out an expired holder: its generation can no longer complete.
                tx.execute(
                    "UPDATE streams SET lease_owner = NULL, lease_kind = NULL, lease_expires = NULL,
                         lease_gen = lease_gen + 1 WHERE interface_id = $1",
                    &[&iface],
                )
                .await?;
                progress["waiting_for"] = Value::Null;
                let (indices, drop) = session_indices(st, tx, iface).await?;
                progress["indices"] = json!(indices);
                progress["drop_groups"] = json!(drop);
                progress["phase"] = json!("drop");
            }
            "drop" => {
                let groups: Vec<i32> =
                    progress["drop_groups"].as_array().map(|a| a.iter().filter_map(|g| g.as_i64().map(|g| g as i32)).collect()).unwrap_or_default();
                if !groups.is_empty() {
                    // Serialise with group assignment, then re-check: a group that gained a member
                    // falls back to _delete_by_query.
                    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&crate::interfaces::GROUP_LOCK]).await?;
                    let plan = group_plan(tx, iface).await?;
                    let mut dropped = vec![];
                    let mut indices = progress["indices"].as_str().unwrap_or_default().to_string();
                    for g in groups {
                        let gp = naming::group_index_prefix(p, g);
                        if plan.contains(&(g, true)) {
                            let base = format!("{gp}sessions3-");
                            let names: Vec<String> = es.indices(&format!("{base}*")).await?.into_iter().filter(|n| n.starts_with(&base)).collect();
                            es.delete_indices(&names).await?;
                            dropped.extend(names);
                        } else {
                            indices = if indices.is_empty() { group_pattern(p, g) } else { format!("{},{indices}", group_pattern(p, g)) };
                        }
                    }
                    progress["indices"] = json!(indices);
                    progress["indices_dropped"] = json!(dropped);
                }
                progress["phase"] = json!("sessions");
            }
            "sessions" => {
                let indices = progress["indices"].as_str().unwrap_or_default().to_string();
                if indices.is_empty() {
                    progress["phase"] = json!("aux");
                    continue;
                }
                if let Some(task) = progress["task"].as_str().map(String::from) {
                    let Some(t) = es.task(&task).await? else {
                        if let Some(s) = es.task_status(&task).await? {
                            progress["task_status"] = s;
                        }
                        return Ok(false);
                    };
                    let resp = &t["response"];
                    if let Some(f) = resp["failures"].as_array()
                        && !f.is_empty()
                    {
                        progress["task"] = Value::Null;
                        anyhow::bail!("delete_by_query failures: {}", Value::Array(f.clone()));
                    }
                    if let Some(e) = t.get("error") {
                        progress["task"] = Value::Null;
                        anyhow::bail!("delete_by_query task error: {e}");
                    }
                    let deleted = progress["sessions_deleted"].as_i64().unwrap_or(0) + resp["deleted"].as_i64().unwrap_or(0);
                    progress["sessions_deleted"] = json!(deleted);
                    progress["task"] = Value::Null;
                    progress["task_status"] = Value::Null;
                    es.refresh(&indices).await?;
                    let remaining = es.count(&indices, &node_q).await?;
                    progress["sessions_remaining"] = json!(remaining);
                    if remaining > 0 {
                        let runs = progress["sessions_runs"].as_i64().unwrap_or(1);
                        anyhow::ensure!(
                            runs < st.cfg.jobs.delete_verify_attempts as i64,
                            "{remaining} session documents remain after {runs} delete_by_query runs"
                        );
                        continue; // submit again
                    }
                    if st.cfg.jobs.expunge_deletes && progress["sessions_deleted"].as_i64().unwrap_or(0) > 0 {
                        match es.expunge_deletes_async(&indices).await {
                            Ok(t) => progress["expunge_task"] = json!(t),
                            Err(e) => progress["expunge_error"] = json!(format!("{e:#}")),
                        }
                    }
                    progress["phase"] = json!("aux");
                } else {
                    let task = es.delete_by_query_async(&indices, &node_q).await?;
                    progress["sessions_runs"] = json!(progress["sessions_runs"].as_i64().unwrap_or(0) + 1);
                    progress["task"] = json!(task);
                    return Ok(false);
                }
            }
            "aux" => {
                let (files, seq, stats, dstats) = match st.cfg.elasticsearch.cluster_db_url.as_deref().filter(|u| u.starts_with("postgres")) {
                    Some(url) => pg_cluster_delete(url, p, &node).await?,
                    None => (
                        es.delete_by_query(&format!("{p}files"), &node_q).await?,
                        es.delete_doc(&format!("{p}sequence"), &format!("fn-{node}")).await?,
                        es.delete_doc(&format!("{p}stats"), &node).await?,
                        es.delete_by_query(&format!("{p}dstats"), &json!({"term": {"nodeName": node}})).await?,
                    ),
                };
                progress["files_docs_deleted"] = json!(files);
                progress["sequence_deleted"] = json!(seq);
                progress["stats_deleted"] = json!(stats);
                progress["dstats_deleted"] = json!(dstats);
                progress["phase"] = json!("pcaps");
            }
            "pcaps" => {
                if params["delete_pcaps"].as_bool() == Some(true) && st.cfg.jobs.allow_pcap_deletion {
                    let rows = tx.query("SELECT path FROM files_ledger WHERE interface_id = $1", &[&iface]).await?;
                    let marker = st.cfg.scanner.done_marker_suffix.clone();
                    let paths: Vec<String> = rows.iter().map(|r| r.get(0)).collect();
                    let removed = tokio::task::spawn_blocking(move || {
                        let mut n = 0u64;
                        for p in paths {
                            if std::fs::remove_file(&p).is_ok() {
                                n += 1;
                            }
                            if !marker.is_empty() {
                                let _ = std::fs::remove_file(format!("{p}{marker}"));
                            }
                        }
                        n
                    })
                    .await?;
                    progress["pcaps_deleted"] = json!(removed);
                }
                progress["phase"] = json!("ledger");
            }
            "ledger" => {
                let n = tx.execute("DELETE FROM files_ledger WHERE interface_id = $1", &[&iface]).await?;
                tx.execute("DELETE FROM deadletters WHERE interface_id = $1", &[&iface]).await?;
                tx.execute("DELETE FROM wise_retry WHERE interface_id = $1", &[&iface]).await?;
                tx.execute("DELETE FROM stream_files WHERE interface_id = $1", &[&iface]).await?;
                tx.execute("DELETE FROM streams WHERE interface_id = $1", &[&iface]).await?;
                tx.execute("UPDATE interface_groups SET valid_to = now() WHERE interface_id = $1 AND valid_to IS NULL", &[&iface]).await?;
                tx.execute("DELETE FROM interfaces WHERE id = $1", &[&iface]).await?;
                tx.execute(
                    "INSERT INTO interface_tombstones (interface_id, node_name, deleted_at)
                     VALUES ($1, $2, now())
                     ON CONFLICT (interface_id) DO UPDATE SET node_name = EXCLUDED.node_name, deleted_at = now()",
                    &[&iface, &node],
                )
                .await?;
                progress["ledger_rows_deleted"] = json!(n);
                progress["phase"] = json!("done");
                return Ok(true);
            }
            "done" => return Ok(true),
            other => anyhow::bail!("unknown phase {other}"),
        }
    }
}

impl crate::es::EsClient {
    /// Progress of a running task (`task.status`), if available.
    pub async fn task_status(&self, task: &str) -> anyhow::Result<Option<Value>> {
        let (_, v) = self.req(reqwest::Method::GET, &format!("_tasks/{task}"), None).await?;
        Ok(v.get("task").and_then(|t| t.get("status")).cloned())
    }
}

/// The node's rows of an Arkime 7 Postgres cluster db (`elasticsearch.clusterDbUrl`, tables
/// `<prefix><name>` as dev7 db.pg.c creates them): files docs, the `fn-<node>` sequence, stats, dstats.
/// A missing table counts as nothing to delete. Returns (files, sequence, stats, dstats) like the ES path.
async fn pg_cluster_delete(url: &str, prefix: &str, node: &str) -> anyhow::Result<(i64, bool, bool, i64)> {
    let (client, h) = pg_cluster_connect(url, prefix).await?;
    let del = |sql: String, arg: String| {
        let client = &client;
        async move {
            match client.execute(sql.as_str(), &[&arg]).await {
                Ok(n) => Ok(n as i64),
                Err(e) if e.code() == Some(&tokio_postgres::error::SqlState::UNDEFINED_TABLE) => Ok(0),
                Err(e) => Err(anyhow::Error::from(e)),
            }
        }
    };
    let files = del(format!("DELETE FROM {prefix}files WHERE doc->>'node' = $1"), node.to_string()).await?;
    let seq = del(format!("DELETE FROM {prefix}sequence WHERE id = $1"), format!("fn-{node}")).await? > 0;
    let stats = del(format!("DELETE FROM {prefix}stats WHERE id = $1"), node.to_string()).await? > 0;
    let dstats = del(format!("DELETE FROM {prefix}dstats WHERE \"nodeName\" = $1"), node.to_string()).await?;
    drop(client);
    let _ = h.await;
    Ok((files, seq, stats, dstats))
}

/// Connect to the workers' Postgres cluster db. The coordinator has no TLS client (like its own
/// database connection): the workers' TLS settings (libpq sslmode values tokio-postgres doesn't know,
/// root certificates) are dropped.
async fn pg_cluster_connect(url: &str, prefix: &str) -> anyhow::Result<(tokio_postgres::Client, tokio::task::JoinHandle<()>)> {
    anyhow::ensure!(prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'), "cluster prefix '{prefix}' isn't a Postgres table prefix");
    let url = match url.split_once('?') {
        Some((base, q)) => {
            let keep: Vec<&str> = q.split('&').filter(|kv| !kv.starts_with("ssl") && !kv.starts_with("requiressl")).collect();
            if keep.is_empty() { base.to_string() } else { format!("{base}?{}", keep.join("&")) }
        }
        None => url.to_string(),
    };
    let (client, conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
    let h = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((client, h))
}

/// Merged session counters of in-place files docs (`{"num", "started", "present"}`) of a partitioned
/// batch into the Postgres cluster db's files docs (db.pg.c update: `doc || $2`).
pub async fn pg_cluster_files_sessions(url: &str, prefix: &str, node: &str, docs: &[Value]) -> anyhow::Result<()> {
    let (client, h) = pg_cluster_connect(url, prefix).await?;
    let sql = format!("UPDATE {prefix}files SET doc = doc || $2::text::jsonb, version = version + 1 WHERE id = $1");
    for d in docs {
        let (Some(num), Some(a), Some(b)) = (d["num"].as_i64(), d["started"].as_i64(), d["present"].as_i64()) else { continue };
        client.execute(sql.as_str(), &[&format!("{node}-{num}"), &json!({"sessionsStarted": a, "sessionsPresent": b}).to_string()]).await?;
    }
    drop(client);
    let _ = h.await;
    Ok(())
}
