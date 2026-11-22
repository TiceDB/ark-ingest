//! Delete-interface job against the real local Elasticsearch. Only indices named `coordtest_*`
//! created here are touched; they are deleted by exact name at the end.

mod common;
use ark_coordinator::jobs::{self, DeleteRequest};
use ark_coordinator::{lease, registry};
use common::*;
use serde_json::{Value, json};
use std::time::Duration;

const ES: common::EsUrl = common::EsUrl;
const INDICES: &[&str] =
    &["coordtest_sessions3-251120", "coordtest_sessions3-251121", "coordtest_files", "coordtest_sequence", "coordtest_stats", "coordtest_dstats"];

async fn es(c: &reqwest::Client, method: reqwest::Method, path: &str, body: Option<Value>) -> Value {
    let mut r = c.request(method, format!("{ES}/{path}"));
    if let Some(b) = body {
        r = r.json(&b);
    }
    let resp = r.send().await.unwrap();
    resp.json().await.unwrap_or(Value::Null)
}

async fn cleanup(c: &reqwest::Client) {
    for i in INDICES {
        c.delete(format!("{ES}/{i}")).send().await.unwrap();
    }
}

async fn count(c: &reqwest::Client, index: &str, field: &str, node: &str) -> i64 {
    let v = es(c, reqwest::Method::POST, &format!("{index}/_count"), Some(json!({"query": {"term": {field: node}}}))).await;
    v["count"].as_i64().unwrap_or_else(|| panic!("count {index}: {v}"))
}

async fn exists(c: &reqwest::Client, index: &str, id: &str) -> bool {
    c.get(format!("{ES}/{index}/_doc/{id}")).send().await.unwrap().status().is_success()
}

#[tokio::test]
async fn delete_interface_job() {
    let c = reqwest::Client::new();
    cleanup(&c).await;
    let mapping = json!({"mappings": {"properties": {"node": {"type": "keyword"}, "nodeName": {"type": "keyword"}}}});
    for i in INDICES {
        let v = es(&c, reqwest::Method::PUT, i, Some(mapping.clone())).await;
        assert_eq!(v["acknowledged"], true, "create {i}: {v}");
    }
    // Two nodes: if-ifa (to delete) and if-ifb (must survive).
    let mut bulk = String::new();
    for node in ["if-ifa", "if-ifb"] {
        for k in 0..30 {
            let idx = if k % 2 == 0 { "coordtest_sessions3-251120" } else { "coordtest_sessions3-251121" };
            bulk += &format!("{}\n{}\n", json!({"index": {"_index": idx}}), json!({"node": node, "k": k}));
        }
        for n in [101, 102] {
            bulk += &format!(
                "{}\n{}\n",
                json!({"index": {"_index": "coordtest_files", "_id": format!("{node}-{n}")}}),
                json!({"node": node, "num": n, "name": format!("/x/{node}-{n}.pcap")})
            );
        }
        bulk += &format!("{}\n{}\n", json!({"index": {"_index": "coordtest_sequence", "_id": format!("fn-{node}")}}), json!({}));
        bulk += &format!("{}\n{}\n", json!({"index": {"_index": "coordtest_stats", "_id": node}}), json!({"nodeName": node}));
        for iv in [60, 600] {
            bulk += &format!(
                "{}\n{}\n",
                json!({"index": {"_index": "coordtest_dstats", "_id": format!("{node}-7-{iv}")}}),
                json!({"nodeName": node, "interval": iv})
            );
        }
    }
    let r = c.post(format!("{ES}/_bulk?refresh=true")).header("content-type", "application/x-ndjson").body(bulk).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["errors"], false, "{v}");

    let mut cfg = test_config("delete_es");
    cfg.jobs.allow_pcap_deletion = true;
    let st = setup_with(cfg).await;
    let d = tmpdir("delete_es");
    let (pa, pb) = (d.join("a.pcap"), d.join("b.pcap"));
    write_pcap(&pa, 1, 1000, 3);
    write_pcap(&pb, 2, 1000, 3);
    write(&d.join("a.pcap.done"), b"");
    assert_eq!(registry::register(&st, reg("ifa", &pa), "manifest").await.unwrap().node, "if-ifa");
    assert_eq!(registry::register(&st, reg("ifb", &pb), "manifest").await.unwrap().node, "if-ifb");

    // Not allowed twice; leasing stops immediately for the deleted interface.
    let job = jobs::create_delete(&st, "ifa", &DeleteRequest { delete_pcaps: true }).await.unwrap();
    assert!(jobs::create_delete(&st, "ifa", &DeleteRequest::default()).await.is_err());
    let mut r = lease_req("w", "standard");
    r.capacity = 5;
    let ls = lease::acquire(&st, &r).await.unwrap();
    assert_eq!(ls.iter().map(|l| l.stream.as_str()).collect::<Vec<_>>(), vec!["ifb"]);

    let id = job["id"].as_i64().unwrap();
    let mut state = String::new();
    for _ in 0..120 {
        jobs::run_jobs_once(&st).await.unwrap();
        let j = jobs::get_job(&st, id).await.unwrap();
        state = j["state"].as_str().unwrap().to_string();
        if state == "done" || state == "failed" {
            println!("job: {j}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let j = jobs::get_job(&st, id).await.unwrap();
    assert_eq!(state, "done", "{j}");
    assert_eq!(j["progress"]["sessions_deleted"], 30);
    assert_eq!(j["progress"]["sessions_remaining"], 0);
    assert_eq!(j["progress"]["files_docs_deleted"], 2);
    assert_eq!(j["progress"]["dstats_deleted"], 2);
    assert_eq!(j["progress"]["pcaps_deleted"], 1);

    es(&c, reqwest::Method::POST, "coordtest_*/_refresh", None).await;
    let sess = "coordtest_sessions3-251120,coordtest_sessions3-251121";
    assert_eq!(count(&c, sess, "node", "if-ifa").await, 0);
    assert_eq!(count(&c, sess, "node", "if-ifb").await, 30);
    assert_eq!(count(&c, "coordtest_files", "node", "if-ifa").await, 0);
    assert_eq!(count(&c, "coordtest_files", "node", "if-ifb").await, 2);
    assert_eq!(count(&c, "coordtest_dstats", "nodeName", "if-ifa").await, 0);
    assert_eq!(count(&c, "coordtest_dstats", "nodeName", "if-ifb").await, 2);
    assert!(!exists(&c, "coordtest_sequence", "fn-if-ifa").await);
    assert!(exists(&c, "coordtest_sequence", "fn-if-ifb").await);
    assert!(!exists(&c, "coordtest_stats", "if-ifa").await);
    assert!(exists(&c, "coordtest_stats", "if-ifb").await);
    // Ledger: ifa gone (tombstoned), ifb intact; pcap of ifa removed, of ifb kept.
    let n: i64 = q1(&st, "SELECT count(*) FROM files_ledger WHERE interface_id = 'ifa'", &[]).await;
    assert_eq!(n, 0);
    let n: i64 = q1(&st, "SELECT count(*) FROM files_ledger WHERE interface_id = 'ifb'", &[]).await;
    assert_eq!(n, 1);
    let n: i64 = q1(&st, "SELECT count(*) FROM interfaces WHERE id = 'ifa'", &[]).await;
    assert_eq!(n, 0);
    let n: i64 = q1(&st, "SELECT count(*) FROM interface_tombstones WHERE interface_id = 'ifa'", &[]).await;
    assert_eq!(n, 1);
    assert!(!pa.exists() && !d.join("a.pcap.done").exists());
    assert!(pb.exists());

    cleanup(&c).await;
    teardown(&st).await;
}
