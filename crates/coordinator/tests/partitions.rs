//! Hash-partitioned stream leases (PLAN §4.4): one batch, K partition leases, merged complete.
mod common;
use ark_coordinator::config::InterfaceOverride;
use ark_coordinator::error::Error;
use ark_coordinator::lease::{self, CompleteRequest, FileNumRequest, FileResult, HeartbeatRequest, ReleaseRequest};
use ark_coordinator::registry;
use common::*;
use serde_json::{Value, json};

fn res(id: i64, part: i32, ins: i64) -> FileResult {
    // 10 packets read; partition 0 also has 1 packet without a session
    let mut disc = json!({"other_partition": 10 - ins});
    if part == 0 {
        disc = json!({"other_partition": 9 - ins, "corrupt": 1});
    }
    FileResult {
        file_id: id,
        status: "done".into(),
        accounting: Some(json!({"packets_read": 10, "bytes_read": 600, "packets_in_sessions": ins, "discards": disc, "docs": {"emitted": ins}})),
        blake3_full: Some("b3".into()),
        last_ts: Some(5),
        packets: Some(10),
        arkime_file_num: Some(7),
        error: None,
        files_doc: Some(json!({"num": 7, "started": ins, "present": ins})),
    }
}

fn creq(generation: i64, part: i32, files: Vec<FileResult>, state: &str, ck: &str) -> CompleteRequest {
    CompleteRequest {
        generation,
        worker_id: None,
        files,
        checkpoint_ref: Some(ck.into()),
        watermark: Some(100 + part as i64),
        state: state.into(),
        deadletters: vec![],
        wise_retry: vec![],
        partition: Some(part),
        cluster_db: None,
    }
}

#[tokio::test]
async fn partitioned_batch() {
    let mut cfg = test_config("partitions");
    cfg.interfaces.insert("big".into(), InterfaceOverride { policies: Some(json!({"partitions": 3})), ..Default::default() });
    let st = setup_with(cfg).await;
    let d = tmpdir("partitions");
    let mut ids = vec![];
    for i in 0..2u32 {
        let p = d.join(format!("big{i}.pcap"));
        write_pcap(&p, i, 1000 + 10 * i, 3);
        ids.push(registry::register(&st, reg("big", &p), "manifest").await.unwrap().file_id);
    }
    // the requester gets partition 0 of the new batch
    let l0 = lease::acquire(&st, &lease_req("w0", "standard")).await.unwrap().remove(0);
    let p0 = l0.partition.clone().unwrap();
    assert_eq!((p0.index, p0.count, l0.files.len()), (0, 3, 2));
    // the other partitions go to the next requests; the stream itself is not leasable
    let mut r = lease_req("w1", "standard");
    r.capacity = 5;
    let ls = lease::acquire(&st, &r).await.unwrap();
    assert_eq!(ls.iter().map(|l| l.partition.as_ref().unwrap().index).collect::<Vec<_>>(), vec![1, 2]);
    assert!(lease::acquire(&st, &lease_req("w2", "standard")).await.unwrap().is_empty());
    let (l1, l2) = (&ls[0], &ls[1]);
    assert!(l1.files.iter().map(|f| f.file_id).eq(ids.iter().copied()));

    // heartbeat / filenum with the partition token
    let hb =
        HeartbeatRequest { generation: l1.generation, worker_id: Some("w1".into()), checkpoint_ref: Some("p1-progress".into()), partition: Some(1) };
    lease::heartbeat(&st, "big", &hb).await.unwrap();
    let bad = HeartbeatRequest { generation: l1.generation, worker_id: None, checkpoint_ref: None, partition: Some(2) };
    assert!(matches!(lease::heartbeat(&st, "big", &bad).await, Err(Error::Conflict(_))));
    let fnr = |generation, part, key: Option<&str>, num| FileNumRequest {
        generation,
        worker_id: None,
        file_id: ids[0],
        num,
        key: key.map(String::from),
        partition: Some(part),
    };
    // the in-place number is shared by all partitions (first wins), keyed numbers per key
    assert_eq!(lease::set_file_num(&st, "big", &fnr(l0.generation, 0, None, 7)).await.unwrap()["num"], 7);
    assert_eq!(lease::set_file_num(&st, "big", &fnr(l1.generation, 1, None, 8)).await.unwrap()["num"], 7);
    assert_eq!(lease::set_file_num(&st, "big", &fnr(l1.generation, 1, Some("p1of3.o1.s0.r0"), 9)).await.unwrap()["num"], 9);
    assert_eq!(lease::set_file_num(&st, "big", &fnr(l1.generation, 1, Some("p1of3.o1.s0.r0"), 10)).await.unwrap()["num"], 9);

    // partition 1 dies: its lease expires and is granted again with its progress checkpoint
    exec(&st, "UPDATE stream_partitions SET lease_expires = now() - interval '1 second' WHERE part = 1", &[]).await;
    let l1b = lease::acquire(&st, &lease_req("w3", "standard")).await.unwrap().remove(0);
    assert_eq!(l1b.partition.as_ref().unwrap().index, 1);
    assert_eq!(l1b.checkpoint_ref.as_deref(), Some("p1-progress"));
    assert_eq!(l1b.files[0].nums.get("p1of3.o1.s0.r0"), Some(&9));
    let stale = creq(l1.generation, 1, vec![], "waiting", "x");
    assert!(matches!(lease::complete(&st, "big", &stale).await, Err(Error::Conflict(_))));

    // complete 0 and 2, release 1 once (shutdown), then complete it
    let r0 = lease::complete(&st, "big", &creq(l0.generation, 0, ids.iter().map(|&i| res(i, 0, 3)).collect(), "waiting", "ck0")).await.unwrap();
    assert_eq!(r0["partitions_pending"], 2);
    lease::complete(&st, "big", &creq(l2.generation, 2, ids.iter().map(|&i| res(i, 2, 2)).collect(), "waiting", "ck2")).await.unwrap();
    let rel = ReleaseRequest {
        generation: l1b.generation,
        worker_id: Some("w3".into()),
        reason: "shutdown".into(),
        checkpoint_ref: Some("p1-progress2".into()),
        watermark: None,
        partition: Some(1),
    };
    lease::release(&st, "big", &rel).await.unwrap();
    let st_files: i64 = q1(&st, "SELECT count(*) FROM files_ledger WHERE status = 'processing'", &[]).await;
    assert_eq!(st_files, 2, "a partition release keeps the batch");
    let l1c = lease::acquire(&st, &lease_req("w4", "standard")).await.unwrap().remove(0);
    assert_eq!((l1c.partition.as_ref().unwrap().index, l1c.checkpoint_ref.as_deref()), (1, Some("p1-progress2")));
    let rm = lease::complete(&st, "big", &creq(l1c.generation, 1, ids.iter().map(|&i| res(i, 1, 4)).collect(), "waiting", "ck1")).await.unwrap();
    assert_eq!(rm["partitions_pending"], 0);
    assert_eq!(rm["files_updated"], 2);

    // merged: packets_read once, sessions summed, other_partition gone, invariant holds
    let acc: Value = q1(&st, "SELECT accounting FROM files_ledger WHERE id = $1", &[&ids[0]]).await;
    assert_eq!(acc["packets_read"], 10);
    assert_eq!(acc["packets_in_sessions"], 9);
    assert_eq!(acc["discards"], json!({"corrupt": 1}));
    assert_eq!(acc["docs"]["emitted"], 9);
    assert_eq!(acc["partitions"], 3);
    let status: String = q1(&st, "SELECT status FROM files_ledger WHERE id = $1", &[&ids[0]]).await;
    assert_eq!(status, "done");
    let (owner, parts, ck, wm): (Option<String>, i32, Option<String>, i64) = {
        let c = st.pool.get().await.unwrap();
        let r = c.query_one("SELECT lease_owner, partitions, checkpoint_ref, watermark FROM streams WHERE interface_id = 'big'", &[]).await.unwrap();
        (r.get(0), r.get(1), r.get(2), r.get(3))
    };
    assert_eq!((owner, parts, ck.as_deref(), wm), (None, 3, Some("partitions:ck0,ck1,ck2"), 102));

    // next batch: same K (sessions held per partition), each partition resumes its own checkpoint
    let p = d.join("big9.pcap");
    write_pcap(&p, 9, 2000, 3);
    let id3 = registry::register(&st, reg("big", &p), "manifest").await.unwrap().file_id;
    let mut r = lease_req("w5", "standard");
    r.capacity = 3;
    let ls = lease::acquire(&st, &r).await.unwrap();
    assert_eq!(ls.len(), 3);
    let refs: Vec<(i32, Option<String>)> = ls.iter().map(|l| (l.partition.as_ref().unwrap().index, l.checkpoint_ref.clone())).collect();
    assert_eq!(refs, vec![(0, Some("ck0".into())), (1, Some("ck1".into())), (2, Some("ck2".into()))]);
    assert_eq!(ls[0].files.iter().map(|f| f.file_id).collect::<Vec<_>>(), vec![id3]);
    teardown(&st).await;
}

#[tokio::test]
async fn split_and_automatic_partitions() {
    let mut cfg = test_config("partitions_auto");
    cfg.leases.partition_bytes_per_hour = 1000; // tiny threshold: 3 files of ~300 bytes over 2 s
    cfg.leases.max_partitions = 4;
    cfg.interfaces.insert("one".into(), InterfaceOverride { policies: Some(json!({"partitions": 1})), ..Default::default() });
    let st = setup_with(cfg).await;
    let d = tmpdir("partitions_auto");
    let p = d.join("a.pcap");
    write_pcap(&p, 1, 1000, 3);
    registry::register(&st, reg("auto", &p), "manifest").await.unwrap();
    let p = d.join("b.pcap");
    write_pcap(&p, 2, 1000, 3);
    registry::register(&st, reg("one", &p), "manifest").await.unwrap();
    let mut r = lease_req("w", "standard");
    r.capacity = 2;
    let ls = lease::acquire(&st, &r).await.unwrap();
    let auto = ls.iter().find(|l| l.stream == "auto").unwrap();
    assert_eq!(auto.partition.as_ref().map(|p| p.count), Some(4));
    let one = ls.iter().find(|l| l.stream == "one").unwrap();
    assert!(one.partition.is_none(), "explicit partitions=1");
    teardown(&st).await;
}
