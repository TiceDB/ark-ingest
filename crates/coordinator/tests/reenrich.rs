//! wise_retry rows and the reenrich job protocol (claim / results / finish).
mod common;
use ark_coordinator::reenrich::{self, ClaimRequest, CreateRequest, RecordRequest, ResultsRequest, RowResult, WiseRetryItem};
use common::*;
use serde_json::json;

fn item(i: usize) -> WiseRetryItem {
    WiseRetryItem { index: "arkime_sessions3-261121".into(), id: format!("doc{i}"), values: json!([{"t": "ip", "v": "10.0.0.1", "m": "ip.src"}]) }
}

#[tokio::test]
async fn reenrich_job_protocol() {
    let st = setup("reenrich").await;
    let items: Vec<_> = (0..5).map(item).collect();
    reenrich::record(&st, &RecordRequest { interface: "eth0".into(), items: items.clone(), keep_done: false }).await.unwrap();
    // re-recording the same docs is an upsert
    reenrich::record(&st, &RecordRequest { interface: "eth0".into(), items, keep_done: false }).await.unwrap();
    let job = reenrich::create(&st, &CreateRequest { interface: None, max_attempts: Some(2) }).await.unwrap();
    let id = job["id"].as_i64().unwrap();
    // a second create returns the active job
    let again = reenrich::create(&st, &CreateRequest { interface: None, max_attempts: None }).await.unwrap();
    assert_eq!(again["id"].as_i64(), Some(id));

    let c1 = reenrich::claim(&st, id, &ClaimRequest { worker_id: "a".into(), limit: Some(3), claim_seconds: None }).await.unwrap();
    let rows = c1["rows"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 3);
    // claimed rows are not handed out twice
    let c2 = reenrich::claim(&st, id, &ClaimRequest { worker_id: "b".into(), limit: Some(10), claim_seconds: None }).await.unwrap();
    assert_eq!(c2["rows"].as_array().unwrap().len(), 2);

    let rid = |r: &serde_json::Value| r["id"].as_i64().unwrap();
    let res = |o: &str, r: &serde_json::Value| RowResult { id: rid(r), outcome: o.into(), error: None, fields_added: 1 };
    reenrich::results(
        &st,
        id,
        &ResultsRequest { worker_id: "a".into(), results: vec![res("done", &rows[0]), res("skipped", &rows[1]), res("retry", &rows[2])] },
    )
    .await
    .unwrap();
    // results of another worker's claim are ignored
    let r = reenrich::results(&st, id, &ResultsRequest { worker_id: "a".into(), results: vec![res("done", &c2["rows"][0])] }).await.unwrap();
    assert_eq!(r["done"], 0);
    let c2rows = c2["rows"].as_array().unwrap().clone();
    reenrich::results(&st, id, &ResultsRequest { worker_id: "b".into(), results: c2rows.iter().map(|r| res("retry", r)).collect() }).await.unwrap();
    let f = reenrich::finish(&st, id).await.unwrap();
    assert_eq!(f["state"], "pending");
    assert_eq!(f["progress"]["pending"], 3);

    // second attempt: max_attempts 2 -> retry turns into failed
    let c3 = reenrich::claim(&st, id, &ClaimRequest { worker_id: "a".into(), limit: Some(10), claim_seconds: None }).await.unwrap();
    let c3rows = c3["rows"].as_array().unwrap().clone();
    assert_eq!(c3rows.len(), 3);
    reenrich::results(&st, id, &ResultsRequest { worker_id: "a".into(), results: c3rows.iter().map(|r| res("retry", r)).collect() }).await.unwrap();
    let f = reenrich::finish(&st, id).await.unwrap();
    assert_eq!(f["state"], "done");
    let counts = reenrich::list(&st, &reenrich::ListQuery { state: None, interface: None, limit: None }).await.unwrap()["counts"].clone();
    assert_eq!(counts, json!({"pending": 0, "done": 2, "failed": 3}));
    // a re-recorded failed doc becomes pending again
    reenrich::record(&st, &RecordRequest { interface: "eth0".into(), items: vec![item(4)], keep_done: true }).await.unwrap();
    let counts = reenrich::list(&st, &reenrich::ListQuery { state: None, interface: None, limit: None }).await.unwrap()["counts"].clone();
    assert_eq!(counts["pending"], 1);
}
