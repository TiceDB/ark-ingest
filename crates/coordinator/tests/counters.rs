//! Durable merged files doc session counters of partitioned batches (counters.rs).
mod common;
use ark_coordinator::config::InterfaceOverride;
use ark_coordinator::counters;
use common::counters::*;
use common::*;
use serde_json::json;

fn cfg(name: &str, iface: &str) -> ark_coordinator::Config {
    let mut cfg = test_config(name);
    cfg.elasticsearch.prefix = format!("{name}_");
    cfg.interfaces.insert(iface.into(), InterfaceOverride { policies: Some(json!({"partitions": 2})), ..Default::default() });
    cfg
}

/// Postgres cluster db the coordinator can't reach: the completing worker gets the counters; when
/// it dies before acknowledging, the next lease request of a Postgres worker gets them again.
#[tokio::test]
async fn worker_applies_and_handout_survives_crash() {
    let st = setup_with(cfg("ctcnt_w", "cw")).await;
    let r = partitioned_batch(&st, "cw", "postgres").await;
    assert_eq!(r["files_docs_written"], false);
    let fc = r["files_counters"].as_array().unwrap().clone();
    assert_eq!(fc.len(), 1);
    assert_eq!(
        (fc[0]["node"].as_str(), fc[0]["num"].as_i64(), fc[0]["started"].as_i64(), fc[0]["present"].as_i64()),
        (Some("if-cw"), Some(7), Some(7), Some(9))
    );
    // the worker dies here: just handed out, not again yet
    assert!(counters::hand_out(&st, 10).await.unwrap().is_empty());
    assert_eq!(counters::pending(&**st.pool.get().await.unwrap()).await.unwrap(), 1);
    // the coordinator can't apply them itself
    assert_eq!(counters::apply_pending(&st, None, 10).await.unwrap(), (0, 0));
    exec(&st, "UPDATE files_counters SET handed_out_at = now() - interval '1 minute'", &[]).await;
    let again = counters::hand_out(&st, 10).await.unwrap();
    assert_eq!(again, fc);
    assert_eq!(counters::mark_applied(&st, &[fc[0]["id"].as_i64().unwrap()]).await.unwrap(), 1);
    assert_eq!(counters::pending(&**st.pool.get().await.unwrap()).await.unwrap(), 0);
    exec(&st, "UPDATE files_counters SET handed_out_at = now() - interval '1 minute'", &[]).await;
    assert!(counters::hand_out(&st, 10).await.unwrap().is_empty());
    // a newer batch's counters for the same files doc supersede unapplied older ones
    let c = st.pool.get().await.unwrap();
    c.execute(
        "INSERT INTO files_counters (interface_id, node, num, sessions_started, sessions_present, cluster_db) VALUES ('cw', 'if-cw', 8, 1, 1, 'postgres')",
        &[],
    )
    .await
    .unwrap();
    drop(c);
    let mut c = st.pool.get().await.unwrap();
    let tx = c.transaction().await.unwrap();
    counters::record(&tx, "cw", "if-cw", "postgres", &[json!({"num": 8, "started": 5, "present": 6})], false).await.unwrap();
    tx.commit().await.unwrap();
    exec(&st, "UPDATE files_counters SET handed_out_at = NULL", &[]).await;
    let h = counters::hand_out(&st, 10).await.unwrap();
    assert_eq!(h.len(), 1);
    assert_eq!((h[0]["num"].as_i64(), h[0]["started"].as_i64()), (Some(8), Some(5)));
    teardown(&st).await;
}

/// Postgres cluster db through `clusterDbUrl`: the coordinator writes the counters; a failed write
/// (here: the files table doesn't exist yet) stays pending and the job runner tick applies it.
#[tokio::test]
async fn coordinator_applies_with_retry() {
    let mut c = cfg("ctcnt_c", "cc");
    let url = std::env::var("ARKCOORD_TEST_CLUSTER_DB").unwrap_or_else(|_| c.database.url.clone());
    c.elasticsearch.cluster_db_url = Some(url.clone());
    let st = setup_with(c).await;
    run_coordinator_applies(&st, "cc").await;
    teardown(&st).await;
}
