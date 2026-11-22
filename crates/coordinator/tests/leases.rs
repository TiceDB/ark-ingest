mod common;
use ark_coordinator::error::Error;
use ark_coordinator::lease::{self, CompleteRequest, FileResult, HeartbeatRequest, ReleaseRequest};
use ark_coordinator::registry;
use common::*;
use serde_json::json;
use std::collections::HashSet;

fn fr(id: i64, status: &str) -> FileResult {
    FileResult {
        file_id: id,
        status: status.into(),
        accounting: Some(json!({"packets_read": 5, "packets_in_sessions": 5, "discards": {}})),
        blake3_full: None,
        last_ts: None,
        packets: Some(5),
        arkime_file_num: Some(101),
        error: None,
        files_doc: None,
    }
}

fn complete_req(generation: i64, files: Vec<FileResult>, state: &str, ckpt: &str) -> CompleteRequest {
    CompleteRequest {
        generation,
        worker_id: None,
        files,
        checkpoint_ref: Some(ckpt.into()),
        watermark: Some(123),
        state: state.into(),
        deadletters: vec![],
        wise_retry: vec![],
        partition: None,
        cluster_db: None,
    }
}

#[tokio::test]
async fn lease_exclusivity_under_concurrency() {
    let st = setup("lease_race").await;
    let d = tmpdir("lease_race");
    for i in 0..10u32 {
        let p = d.join(format!("if{i}.pcap"));
        write_pcap(&p, i, 1000 + i, 3);
        registry::register(&st, reg(&format!("if{i}"), &p), "manifest").await.unwrap();
    }
    let mut tasks = vec![];
    for w in 0..20 {
        let st = st.clone();
        tasks.push(tokio::spawn(async move { lease::acquire(&st, &lease_req(&format!("w{w}"), "standard")).await.unwrap() }));
    }
    let mut granted = vec![];
    for t in tasks {
        granted.extend(t.await.unwrap());
    }
    let streams: HashSet<String> = granted.iter().map(|l| l.stream.clone()).collect();
    assert_eq!(granted.len(), streams.len(), "a stream was granted twice");
    assert!(granted.len() <= 10);
    // Whatever was not granted in the race is grantable now; afterwards nothing is left.
    let mut more = vec![];
    loop {
        let l = lease::acquire(&st, &lease_req("late", "standard")).await.unwrap();
        if l.is_empty() {
            break;
        }
        more.extend(l);
    }
    let all: HashSet<String> = granted.iter().chain(more.iter()).map(|l| l.stream.clone()).collect();
    assert_eq!(all.len(), 10);
    assert_eq!(granted.len() + more.len(), 10);
    let processing: i64 = q1(&st, "SELECT count(*) FROM files_ledger WHERE status = 'processing'", &[]).await;
    assert_eq!(processing, 10);
    teardown(&st).await;
}

#[tokio::test]
async fn stale_generation_rejected_after_expiry_and_regrant() {
    let st = setup("lease_stale").await;
    let d = tmpdir("lease_stale");
    let p = d.join("a.pcap");
    write_pcap(&p, 1, 1000, 3);
    let f = registry::register(&st, reg("eth0", &p), "manifest").await.unwrap();
    let l1 = lease::acquire(&st, &lease_req("w1", "standard")).await.unwrap().remove(0);
    assert_eq!((l1.generation, l1.kind.as_str()), (1, "ingest"));
    // Not re-grantable while live.
    assert!(lease::acquire(&st, &lease_req("w2", "standard")).await.unwrap().is_empty());
    lease::heartbeat(&st, "eth0", &HeartbeatRequest { generation: 1, worker_id: Some("w1".into()), checkpoint_ref: None, partition: None })
        .await
        .unwrap();
    // Expire it.
    exec(&st, "UPDATE streams SET lease_expires = now() - interval '1 second'", &[]).await;
    let l2 = lease::acquire(&st, &lease_req("w2", "standard")).await.unwrap().remove(0);
    assert_eq!(l2.generation, 2);
    assert_eq!(l2.files.len(), 1);
    assert_eq!(l2.files[0].file_id, f.file_id);
    // Old holder is fenced out everywhere.
    let hb = lease::heartbeat(&st, "eth0", &HeartbeatRequest { generation: 1, worker_id: None, checkpoint_ref: None, partition: None }).await;
    assert!(matches!(hb, Err(Error::Conflict(_))));
    let c = lease::complete(&st, "eth0", &complete_req(1, vec![fr(f.file_id, "done")], "waiting", "ck-old")).await;
    assert!(matches!(c, Err(Error::Conflict(_))), "{c:?}");
    let r = lease::release(
        &st,
        "eth0",
        &ReleaseRequest { generation: 1, worker_id: None, reason: "x".into(), checkpoint_ref: None, watermark: None, partition: None },
    )
    .await;
    assert!(matches!(r, Err(Error::Conflict(_))));
    // The current holder commits.
    lease::complete(&st, "eth0", &complete_req(2, vec![fr(f.file_id, "done")], "waiting", "ck-2")).await.unwrap();
    let (status, ck): (String, String) = {
        let c = st.pool.get().await.unwrap();
        let r = c.query_one("SELECT f.status, s.checkpoint_ref FROM files_ledger f, streams s WHERE f.id = $1", &[&f.file_id]).await.unwrap();
        (r.get(0), r.get(1))
    };
    assert_eq!((status.as_str(), ck.as_str()), ("done", "ck-2"));
    // Completing twice with the same generation is rejected (lease gone).
    let again = lease::complete(&st, "eth0", &complete_req(2, vec![], "waiting", "ck-3")).await;
    assert!(matches!(again, Err(Error::Conflict(_))));
    let rej: u64 = st.metrics.lease_stale_rejections.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(rej, 4);
    teardown(&st).await;
}

#[tokio::test]
async fn complete_is_atomic() {
    let st = setup("lease_atomic").await;
    let d = tmpdir("lease_atomic");
    let mut a = vec![];
    for i in 0..2 {
        let p = d.join(format!("a{i}.pcap"));
        write_pcap(&p, i, 1000 + 100 * i, 3);
        a.push(registry::register(&st, reg("A", &p), "manifest").await.unwrap().file_id);
    }
    let pb = d.join("b.pcap");
    write_pcap(&pb, 9, 1000, 3);
    let b = registry::register(&st, reg("B", &pb), "manifest").await.unwrap().file_id;
    let mut r = lease_req("w", "standard");
    r.capacity = 2;
    let ls = lease::acquire(&st, &r).await.unwrap();
    assert_eq!(ls.len(), 2);
    let la = ls.iter().find(|l| l.stream == "A").unwrap();
    // One bad file id (belongs to stream B) → nothing at all is committed.
    let bad = complete_req(la.generation, vec![fr(a[0], "done"), fr(b, "done")], "waiting", "ck-bad");
    assert!(matches!(lease::complete(&st, "A", &bad).await, Err(Error::BadRequest(_))));
    let n: i64 = q1(&st, "SELECT count(*) FROM files_ledger WHERE status = 'processing'", &[]).await;
    assert_eq!(n, 3);
    let ck: Option<String> = q1(&st, "SELECT checkpoint_ref FROM streams WHERE interface_id = 'A'", &[]).await;
    assert_eq!(ck, None);
    let owner: Option<String> = q1(&st, "SELECT lease_owner FROM streams WHERE interface_id = 'A'", &[]).await;
    assert_eq!(owner.as_deref(), Some("w"));
    // Invalid status → rejected before touching anything.
    let bad2 = complete_req(la.generation, vec![fr(a[0], "bogus")], "waiting", "x");
    assert!(lease::complete(&st, "A", &bad2).await.is_err());
    // Partial complete: a0 done (with an accounting violation → done_with_errors), a1 not reported → requeued.
    let mut f0 = fr(a[0], "done");
    f0.accounting = Some(json!({"packets_read": 5, "packets_in_sessions": 3, "discards": {"truncated": 1}}));
    let mut ok = complete_req(la.generation, vec![f0], "waiting", "ck-1");
    ok.deadletters = vec![lease::DeadLetter { file_id: Some(a[0]), path: "/dl/a0.ndjson".into(), count: 2, reason: Some("mapping".into()) }];
    let res = lease::complete(&st, "A", &ok).await.unwrap();
    assert_eq!(res["files_returned"], 1);
    let s0: String = q1(&st, "SELECT status FROM files_ledger WHERE id = $1", &[&a[0]]).await;
    let s1: String = q1(&st, "SELECT status FROM files_ledger WHERE id = $1", &[&a[1]]).await;
    assert_eq!((s0.as_str(), s1.as_str()), ("done_with_errors", "queued"));
    let dl: i64 = q1(&st, "SELECT count(*) FROM deadletters", &[]).await;
    assert_eq!(dl, 1);
    let (ck, wm, state): (String, i64, String) = {
        let c = st.pool.get().await.unwrap();
        let r = c.query_one("SELECT checkpoint_ref, watermark, state FROM streams WHERE interface_id = 'A'", &[]).await.unwrap();
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!((ck.as_str(), wm, state.as_str()), ("ck-1", 123, "waiting"));
    // Next lease of A resumes from the checkpoint with the remaining file; late flag from watermark.
    let l = lease::acquire(&st, &lease_req("w2", "standard")).await.unwrap().remove(0);
    assert_eq!(l.stream, "A");
    assert_eq!(l.checkpoint_ref.as_deref(), Some("ck-1"));
    assert_eq!(l.files.iter().map(|f| f.file_id).collect::<Vec<_>>(), vec![a[1]]);
    assert!(!l.files[0].late);
    teardown(&st).await;
}

#[tokio::test]
async fn release_and_promotion() {
    let st = setup("lease_release").await;
    let d = tmpdir("lease_release");
    let p = d.join("a.pcap");
    write_pcap(&p, 1, 1000, 3);
    registry::register(&st, reg("big", &p), "manifest").await.unwrap();
    // A small worker cannot take a standard stream; a large one can (lower classes allowed).
    assert!(lease::acquire(&st, &lease_req("s", "small")).await.unwrap().is_empty());
    let l = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    let r = lease::release(
        &st,
        "big",
        &ReleaseRequest {
            generation: l.generation,
            worker_id: Some("w".into()),
            reason: "budget_exhausted".into(),
            checkpoint_ref: None,
            watermark: None,
            partition: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(r["class"], "large");
    assert!(lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().is_empty());
    let l2 = lease::acquire(&st, &lease_req("L", "large")).await.unwrap().remove(0);
    assert_eq!((l2.stream.as_str(), l2.generation, l2.class.as_str()), ("big", 2, "large"));
    assert_eq!(l2.files.len(), 1);
    teardown(&st).await;
}

#[tokio::test]
async fn grouped_mode_assignment_and_rebalance() {
    let mut cfg = test_config("grouped");
    cfg.index_mode = ark_coordinator::config::IndexMode::Grouped;
    cfg.groups.target_bytes_per_day = 3 << 30;
    cfg.groups.default_interface_bytes_per_day = 1 << 30;
    let st = setup_with(cfg).await;
    let d = tmpdir("grouped");
    for i in 0..4u32 {
        let p = d.join(format!("g{i}.pcap"));
        write_pcap(&p, i, 1000, 2);
        registry::register(&st, reg(&format!("g{i}"), &p), "manifest").await.unwrap();
    }
    let groups: Vec<i32> = {
        let c = st.pool.get().await.unwrap();
        c.query("SELECT group_no FROM interfaces ORDER BY id", &[]).await.unwrap().iter().map(|r| r.get(0)).collect()
    };
    assert_eq!(groups, vec![1, 1, 1, 2]);
    let mut r = lease_req("w", "standard");
    r.capacity = 4;
    let ls = lease::acquire(&st, &r).await.unwrap();
    let g3 = ls.iter().find(|l| l.stream == "g3").unwrap();
    assert_eq!((g3.sessions_index_prefix.as_str(), g3.es_prefix.as_str(), g3.group_no), ("coordtest_g002_", "coordtest_", Some(2)));
    // g0 grows to 5 GiB/day: group 1 is overloaded; the smaller members move out, history is kept.
    exec(&st, "UPDATE interfaces SET bytes_per_day = 5368709120 WHERE id = 'g0'", &[]).await;
    let moves = ark_coordinator::interfaces::rebalance(&st).await.unwrap();
    assert_eq!(moves.len(), 2, "{moves:?}");
    let groups: Vec<i32> = {
        let c = st.pool.get().await.unwrap();
        c.query("SELECT group_no FROM interfaces ORDER BY id", &[]).await.unwrap().iter().map(|r| r.get(0)).collect()
    };
    assert_eq!(groups, vec![1, 2, 2, 2]);
    let hist: i64 = q1(&st, "SELECT count(*) FROM interface_groups WHERE interface_id = 'g1'", &[]).await;
    assert_eq!(hist, 2);
    let open: i64 = q1(&st, "SELECT count(*) FROM interface_groups WHERE valid_to IS NULL", &[]).await;
    assert_eq!(open, 4);
    teardown(&st).await;
}
