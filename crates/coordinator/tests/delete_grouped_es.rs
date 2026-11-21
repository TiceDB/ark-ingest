//! Grouped index mode delete against the real local Elasticsearch: a dedicated group's indices are
//! dropped, a shared group is cleaned with `_delete_by_query`. Only `coordtestg_*` indices created
//! here are touched; they are deleted by exact name at the end.

mod common;
use ark_coordinator::config::{IndexMode, InterfaceOverride};
use ark_coordinator::jobs::{self, DeleteRequest};
use ark_coordinator::registry;
use common::*;
use serde_json::{Value, json};
use std::time::Duration;

const ES: &str = "http://localhost:9200";
const SESS: &[&str] = &[
    "coordtestg_g001_sessions3-251120",
    "coordtestg_g001_sessions3-251121",
    "coordtestg_g002_sessions3-251120",
    "coordtestg_sessions3-251119",
];
const AUX: &[&str] = &["coordtestg_files", "coordtestg_sequence", "coordtestg_stats", "coordtestg_dstats"];

async fn cleanup(c: &reqwest::Client) {
    for i in SESS.iter().chain(AUX) {
        c.delete(format!("{ES}/{i}")).send().await.unwrap();
    }
}

async fn count(c: &reqwest::Client, index: &str, node: &str) -> i64 {
    let r = c
        .post(format!("{ES}/{index}/_count?ignore_unavailable=true&allow_no_indices=true"))
        .json(&json!({"query": {"term": {"node": node}}}))
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    v["count"].as_i64().unwrap_or_else(|| panic!("count {index}: {v}"))
}

async fn exists(c: &reqwest::Client, index: &str) -> bool {
    c.head(format!("{ES}/{index}")).send().await.unwrap().status().is_success()
}

async fn run_job(st: &ark_coordinator::AppState, job: &Value) -> Value {
    let id = job["id"].as_i64().unwrap();
    for _ in 0..120 {
        jobs::run_jobs_once(st).await.unwrap();
        let j = jobs::get_job(st, id).await.unwrap();
        if j["state"] == "done" || j["state"] == "failed" {
            println!("job: {j}");
            return j;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("job {id} did not finish");
}

#[tokio::test]
async fn delete_interface_grouped() {
    let c = reqwest::Client::new();
    cleanup(&c).await;
    let mapping = json!({"mappings": {"properties": {"node": {"type": "keyword"}, "nodeName": {"type": "keyword"}}}});
    for i in SESS.iter().chain(AUX) {
        let r = c.put(format!("{ES}/{i}")).json(&mapping).send().await.unwrap();
        assert!(r.status().is_success(), "create {i}");
    }

    let mut cfg = test_config("delete_grouped_es");
    cfg.elasticsearch.prefix = "coordtestg_".into();
    cfg.index_mode = IndexMode::Grouped;
    cfg.groups.target_bytes_per_day = 25;
    // ifa (20) fills group 1 alone; ifb + ifc (10 each) share group 2.
    for (i, b) in [("ifa", 20u64), ("ifb", 10), ("ifc", 10)] {
        cfg.interfaces.insert(i.into(), InterfaceOverride { bytes_per_day: Some(b), ..Default::default() });
    }
    let st = setup_with(cfg).await;
    let d = tmpdir("delete_grouped_es");
    let mut groups = vec![];
    for (k, i) in ["ifa", "ifb", "ifc"].iter().enumerate() {
        let p = d.join(format!("{i}.pcap"));
        write_pcap(&p, k as u32, 1000, 3);
        registry::register(&st, reg(i, &p), "manifest").await.unwrap();
        groups.push(q1::<Option<i32>>(&st, "SELECT group_no FROM interfaces WHERE id = $1", &[i]).await);
    }
    assert_eq!(groups, vec![Some(1), Some(2), Some(2)]);

    let mut bulk = String::new();
    let mut add = |idx: &str, node: &str, n: usize| {
        for k in 0..n {
            bulk += &format!("{}\n{}\n", json!({"index": {"_index": idx}}), json!({"node": node, "k": k}));
        }
    };
    add(SESS[0], "if-ifa", 10);
    add(SESS[1], "if-ifa", 10);
    add(SESS[2], "if-ifb", 7);
    add(SESS[2], "if-ifc", 5);
    add(SESS[3], "if-ifb", 3); // written before switching to grouped mode
    add(SESS[3], "if-ifa", 2);
    let r = c.post(format!("{ES}/_bulk?refresh=true")).header("content-type", "application/x-ndjson").body(bulk).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["errors"], false, "{v}");

    // Dedicated group 1: its indices are dropped; the shared index is cleaned by delete_by_query.
    let job = jobs::create_delete(&st, "ifa", &DeleteRequest::default()).await.unwrap();
    let j = run_job(&st, &job).await;
    assert_eq!(j["state"], "done", "{j}");
    assert_eq!(j["progress"]["drop_groups"], json!([1]));
    assert_eq!(j["progress"]["indices_dropped"], json!([SESS[0], SESS[1]]));
    assert_eq!(j["progress"]["indices"], "coordtestg_sessions3-*");
    assert_eq!(j["progress"]["sessions_deleted"], 2);
    assert!(!exists(&c, SESS[0]).await && !exists(&c, SESS[1]).await);
    assert_eq!(count(&c, SESS[2], "if-ifb").await, 7);
    assert_eq!(count(&c, SESS[3], "if-ifa").await, 0);
    assert_eq!(count(&c, SESS[3], "if-ifb").await, 3);

    // Shared group 2: delete_by_query limited to group 2 (+ shared), ifc untouched, nothing dropped.
    let job = jobs::create_delete(&st, "ifb", &DeleteRequest::default()).await.unwrap();
    let j = run_job(&st, &job).await;
    assert_eq!(j["state"], "done", "{j}");
    assert_eq!(j["progress"]["drop_groups"], json!([]));
    assert_eq!(j["progress"]["indices"], "coordtestg_g002_sessions3-*,coordtestg_sessions3-*");
    assert_eq!(j["progress"]["sessions_deleted"], 10);
    assert!(exists(&c, SESS[2]).await);
    assert_eq!(count(&c, SESS[2], "if-ifb").await, 0);
    assert_eq!(count(&c, SESS[2], "if-ifc").await, 5);

    // ifb is gone (tombstoned), so ifc now owns group 2 alone: its delete drops the index.
    let job = jobs::create_delete(&st, "ifc", &DeleteRequest::default()).await.unwrap();
    let j = run_job(&st, &job).await;
    assert_eq!(j["state"], "done", "{j}");
    assert_eq!(j["progress"]["indices_dropped"], json!([SESS[2]]));
    assert!(!exists(&c, SESS[2]).await);
    assert!(exists(&c, SESS[3]).await);

    cleanup(&c).await;
    teardown(&st).await;
}

/// A group with a member being deleted is never chosen for a new interface.
#[tokio::test]
async fn deleting_group_is_blocked() {
    let mut cfg = test_config("deleting_group_blocked");
    cfg.index_mode = IndexMode::Grouped;
    cfg.groups.target_bytes_per_day = 100;
    cfg.groups.default_interface_bytes_per_day = 10;
    let st = setup_with(cfg).await;
    let d = tmpdir("deleting_group_blocked");
    let p = d.join("a.pcap");
    write_pcap(&p, 1, 1000, 3);
    registry::register(&st, reg("ga", &p), "manifest").await.unwrap();
    jobs::create_delete(&st, "ga", &DeleteRequest::default()).await.unwrap();
    let p = d.join("b.pcap");
    write_pcap(&p, 2, 1000, 3);
    registry::register(&st, reg("gb", &p), "manifest").await.unwrap();
    let g: Option<i32> = q1(&st, "SELECT group_no FROM interfaces WHERE id = 'gb'", &[]).await;
    assert_eq!(g, Some(2));
    teardown(&st).await;
}
