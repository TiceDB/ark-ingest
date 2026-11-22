//! Shared by tests/counters.rs and tests/pg_tls.rs.
use super::*;
use ark_coordinator::lease::{self, CompleteRequest, FileResult};
use ark_coordinator::{AppState, counters, registry};
use serde_json::{Value, json};

pub fn creq(generation: i64, part: i32, file_id: i64, sessions: i64, cluster_db: &str) -> CompleteRequest {
    CompleteRequest {
        generation,
        worker_id: None,
        files: vec![FileResult {
            file_id,
            status: "done".into(),
            accounting: None,
            blake3_full: None,
            last_ts: None,
            packets: Some(10),
            arkime_file_num: Some(7),
            error: None,
            files_doc: Some(json!({"num": 7, "started": sessions, "present": sessions + 1})),
        }],
        checkpoint_ref: Some(format!("ck{part}")),
        watermark: None,
        state: "finalized".into(),
        deadletters: vec![],
        wise_retry: vec![],
        partition: Some(part),
        cluster_db: Some(cluster_db.into()),
    }
}

/// One file in a K=2 partitioned batch of `iface`, both partitions completed (3 + 4 sessions).
/// Returns the answer of the last complete.
pub async fn partitioned_batch(st: &AppState, iface: &str, cluster_db: &str) -> Value {
    let d = tmpdir(&format!("counters_{iface}"));
    let p = d.join("a.pcap");
    write_pcap(&p, 1, 1000, 3);
    let id = registry::register(st, reg(iface, &p), "manifest").await.unwrap().file_id;
    let mut r = lease_req("w", "standard");
    r.capacity = 2;
    let ls = lease::acquire(st, &r).await.unwrap();
    assert_eq!(ls.len(), 2);
    let r0 = lease::complete(st, iface, &creq(ls[0].generation, 0, id, 3, cluster_db)).await.unwrap();
    assert_eq!(r0["partitions_pending"], 1);
    lease::complete(st, iface, &creq(ls[1].generation, 1, id, 4, cluster_db)).await.unwrap()
}

pub async fn run_coordinator_applies(st: &AppState, iface: &str) {
    let prefix = st.cfg.elasticsearch.prefix.clone();
    let (cl, h) = st.cluster_pg.as_ref().unwrap().connect().await.unwrap();
    cl.batch_execute(&format!("DROP TABLE IF EXISTS {prefix}files")).await.unwrap();
    let r = partitioned_batch(st, iface, "postgres").await;
    assert_eq!(r["files_docs_written"], true);
    assert!(r.get("files_counters").is_none());
    let pend = || async { counters::pending(&**st.pool.get().await.unwrap()).await.unwrap() };
    assert_eq!(pend().await, 1, "write failed: no files table");
    let (attempts, err): (i32, Option<String>) = {
        let c = st.pool.get().await.unwrap();
        let r = c.query_one("SELECT attempts, last_error FROM files_counters", &[]).await.unwrap();
        (r.get(0), r.get(1))
    };
    assert_eq!(attempts, 1);
    assert!(err.unwrap_or_default().contains("does not exist"));
    cl.batch_execute(&format!(
        "CREATE TABLE {prefix}files (id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 1, doc JSONB);
         INSERT INTO {prefix}files (id, doc) VALUES ('if-{iface}-7', '{{\"num\": 7, \"name\": \"/a.pcap\"}}')"
    ))
    .await
    .unwrap();
    counters::tick(st).await.unwrap();
    assert_eq!(pend().await, 0);
    let doc: Value = cl.query_one(&format!("SELECT doc FROM {prefix}files WHERE id = $1"), &[&format!("if-{iface}-7")]).await.unwrap().get(0);
    assert_eq!(doc, json!({"num": 7, "name": "/a.pcap", "sessionsStarted": 7, "sessionsPresent": 9}));
    // idempotent: applying again changes nothing
    exec(st, "UPDATE files_counters SET applied_at = NULL", &[]).await;
    counters::tick(st).await.unwrap();
    let doc2: Value = cl.query_one(&format!("SELECT doc FROM {prefix}files WHERE id = $1"), &[&format!("if-{iface}-7")]).await.unwrap().get(0);
    assert_eq!(doc, doc2);
    cl.batch_execute(&format!("DROP TABLE {prefix}files")).await.unwrap();
    drop(cl);
    let _ = h.await;
}
