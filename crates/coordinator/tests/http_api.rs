mod common;
use ark_coordinator::api;
use common::*;
use serde_json::{Value, json};

async fn serve(st: ark_coordinator::AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, api::router(st)).await.unwrap() });
    format!("http://{addr}")
}

async fn post(c: &reqwest::Client, url: String, body: Value) -> (u16, Value) {
    let r = c.post(url).json(&body).send().await.unwrap();
    let code = r.status().as_u16();
    (code, r.json().await.unwrap_or(Value::Null))
}

async fn get(c: &reqwest::Client, url: String) -> Value {
    let r = c.get(url).send().await.unwrap();
    assert!(r.status().is_success());
    r.json().await.unwrap()
}

#[tokio::test]
async fn manifest_and_worker_api() {
    let st = setup("http_api").await;
    let d = tmpdir("http_api");
    let base = serve(st.clone()).await;
    let c = reqwest::Client::new();
    let p1 = d.join("one.pcap");
    let p2 = d.join("two.pcap.zst");
    write_pcap(&p1, 1, 1_700_000_000, 10);
    write(&p2, &zstd(&pcap_bytes(2, &[(1_700_000_100, 0), (1_700_000_200, 0)])));

    // Manifest: 201 after commit, then 200 idempotent.
    let m1 = json!({"interface": "tap-1", "path": p1, "sha256": "ab", "sequence": 1, "meta": {"producer": "x"}});
    let (code, r1) = post(&c, format!("{base}/v1/files"), m1.clone()).await;
    assert_eq!(code, 201, "{r1}");
    assert_eq!((r1["status"].as_str(), r1["node"].as_str()), (Some("queued"), Some("if-tap-1")));
    let (code, r1b) = post(&c, format!("{base}/v1/files"), m1).await;
    assert_eq!((code, &r1b["file_id"], r1b["existing"].as_bool()), (200, &r1["file_id"], Some(true)));
    // Manifest last_ts (seconds) is used for the compressed file (no tail scan possible).
    let (code, r2) = post(&c, format!("{base}/v1/files"), json!({"interface": "tap-1", "path": p2, "last_ts": 1_700_000_200.5})).await;
    assert_eq!(code, 201, "{r2}");
    let f2 = get(&c, format!("{base}/v1/files/{}", r2["file_id"])).await;
    assert_eq!(f2["last_ts"], json!(1_700_000_200_500_000_000i64));
    assert_eq!((f2["last_ts_source"].as_str(), f2["compression"].as_str()), (Some("manifest"), Some("zstd")));
    // Validation errors.
    for bad in [
        json!({"interface": "tap-1", "path": "relative.pcap"}),
        json!({"interface": "bad/iface", "path": p1}),
        json!({"interface": "tap-1", "path": d.join("missing.pcap")}),
        json!({"interface": "tap-1", "path": p1, "unknown_field": 1}),
        json!({"path": p1}),
    ] {
        let (code, body) = post(&c, format!("{base}/v1/files"), bad.clone()).await;
        assert_eq!(code, 400, "{bad} → {body}");
    }
    let r = c.post(format!("{base}/v1/files")).body("{not json").header("content-type", "application/json").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);

    let files = get(&c, format!("{base}/v1/files?status=queued")).await;
    assert_eq!(files["files"].as_array().unwrap().len(), 2);
    let status = get(&c, format!("{base}/v1/status")).await;
    assert_eq!(status["backlog"]["standard"]["files"], 2);
    assert_eq!(status["files_by_status"]["queued"]["files"], 2);
    assert!(status["oldest_backlog_age_seconds"].as_f64().unwrap() >= 0.0);

    // Worker cycle over HTTP.
    let (code, l) = post(&c, format!("{base}/v1/lease"), json!({"worker_id": "w1", "class": "standard", "capacity": 4})).await;
    assert_eq!(code, 200, "{l}");
    let lease = &l["leases"][0];
    assert_eq!(l["leases"].as_array().unwrap().len(), 1);
    assert_eq!((lease["stream"].as_str(), lease["gen"].as_i64(), lease["kind"].as_str()), (Some("tap-1"), Some(1), Some("ingest")));
    assert_eq!(lease["sessions_index_prefix"], "coordtest_");
    assert_eq!(lease["files"].as_array().unwrap().len(), 2);
    assert_eq!(lease["files"][0]["meta"]["producer"], "x");
    let (code, _) = post(&c, format!("{base}/v1/lease/tap-1/heartbeat"), json!({"gen": 1})).await;
    assert_eq!(code, 200);
    let (code, _) = post(&c, format!("{base}/v1/lease/tap-1/heartbeat"), json!({"gen": 7})).await;
    assert_eq!(code, 409);
    let (code, _) = post(&c, format!("{base}/v1/lease/nope/heartbeat"), json!({"gen": 1})).await;
    assert_eq!(code, 409);
    let fid = |i: usize| lease["files"][i]["file_id"].clone();
    let done = json!({"gen": 1, "state": "waiting", "checkpoint_ref": "/ck/tap-1/1", "watermark": 1_700_000_200_000_000_000i64,
                      "files": [{"file_id": fid(0), "status": "done", "packets": 10, "arkime_file_num": 101,
                                 "blake3_full": "ff", "accounting": {"packets_read": 10, "packets_in_sessions": 10, "discards": {}}},
                                {"file_id": fid(1), "status": "done_with_warnings", "arkime_file_num": 102}]});
    let (code, body) = post(&c, format!("{base}/v1/lease/tap-1/complete"), done.clone()).await;
    assert_eq!(code, 200, "{body}");
    let (code, _) = post(&c, format!("{base}/v1/lease/tap-1/complete"), done).await;
    assert_eq!(code, 409);
    let files = get(&c, format!("{base}/v1/files?status=done,done_with_warnings")).await;
    assert_eq!(files["files"].as_array().unwrap().len(), 2);
    assert_eq!(files["files"][0]["accounting"]["packets_read"], 10);

    // Re-parse a time range: done files are queued again for a reparse lease with fresh state.
    let (code, job) = post(&c, format!("{base}/v1/reparse"), json!({"interface": "tap-1", "from": 1_700_000_000.0, "to": 1_700_000_050.0})).await;
    assert_eq!(code, 201, "{job}");
    assert_eq!((job["kind"].as_str(), job["progress"]["files"].as_i64()), (Some("reparse"), Some(1)));
    let (code, _) = post(&c, format!("{base}/v1/reparse"), json!({"interface": "tap-1", "from": 0, "to": 1})).await;
    assert_eq!(code, 409, "one active re-parse per stream");
    let (_, l) = post(&c, format!("{base}/v1/lease"), json!({"worker_id": "w2", "class": "standard"})).await;
    let rl = &l["leases"][0];
    assert_eq!((rl["kind"].as_str(), rl["finalize"].as_bool(), rl["gen"].as_i64()), (Some("reparse"), Some(true), Some(2)));
    assert_eq!(rl["checkpoint_ref"], Value::Null);
    assert_eq!(rl["reparse"]["first_batch"], true);
    assert_eq!(rl["files"][0]["file_id"], fid(0));
    assert_eq!(rl["files"][0]["arkime_file_num"], 101);
    let (code, body) = post(
        &c,
        format!("{base}/v1/lease/tap-1/complete"),
        json!({"gen": 2, "state": "finalized", "checkpoint_ref": null, "files": [{"file_id": fid(0), "status": "done"}]}),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let job = get(&c, format!("{base}/v1/jobs/{}", job["id"])).await;
    assert_eq!(job["state"], "done");
    // The stream's own checkpoint is untouched by the re-parse.
    let iface = get(&c, format!("{base}/v1/interfaces/tap-1")).await;
    assert_eq!(iface["stream"]["checkpoint_ref"], "/ck/tap-1/1");
    assert_eq!(iface["node"], "if-tap-1");
    assert!(iface["effective_max_wait_seconds"].as_u64().unwrap() >= 900);

    // PATCH an interface, release with budget_exhausted.
    let r = c.patch(format!("{base}/v1/interfaces/tap-1")).json(&json!({"max_wait_seconds": 30, "priority": 2.0})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["effective_max_wait_seconds"], 30);

    let metrics = c.get(format!("{base}/metrics")).send().await.unwrap().text().await.unwrap();
    assert!(metrics.contains("arkcoord_leases_granted_total 2"), "{metrics}");
    assert!(metrics.contains("arkcoord_files{status=\"done\"} 1"), "{metrics}");
    assert!(metrics.contains("arkcoord_backlog_files{class=\"standard\"} 0"));
    teardown(&st).await;
}
