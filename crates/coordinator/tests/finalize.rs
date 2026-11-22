mod common;
use ark_coordinator::config::InterfaceOverride;
use ark_coordinator::lease::{self, CompleteRequest, FileResult};
use ark_coordinator::{maxwait, registry};
use common::*;

fn done(id: i64) -> FileResult {
    FileResult {
        file_id: id,
        status: "done".into(),
        accounting: None,
        blake3_full: None,
        last_ts: None,
        packets: None,
        arkime_file_num: None,
        error: None,
        files_doc: None,
    }
}

fn complete(generation: i64, files: Vec<FileResult>, state: &str) -> CompleteRequest {
    CompleteRequest {
        generation,
        worker_id: None,
        files,
        checkpoint_ref: Some(format!("ck-{generation}")),
        watermark: None,
        state: state.into(),
        deadletters: vec![],
        wise_retry: vec![],
        partition: None,
        cluster_db: None,
    }
}

#[tokio::test]
async fn max_wait_finalize() {
    let mut cfg = test_config("fin_maxwait");
    cfg.interfaces.insert("eth0".into(), InterfaceOverride { max_wait_seconds: Some(600), ..Default::default() });
    let st = setup_with(cfg).await;
    let d = tmpdir("fin_maxwait");
    let p = d.join("a.pcap");
    write_pcap(&p, 1, 1000, 3);
    let f = registry::register(&st, reg("eth0", &p), "manifest").await.unwrap();
    let l = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    assert!(!l.finalize);
    lease::complete(&st, "eth0", &complete(l.generation, vec![done(f.file_id)], "waiting")).await.unwrap();
    // Not idle long enough yet.
    assert_eq!(maxwait::tick(&st).await.unwrap(), 0);
    assert!(lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().is_empty());
    // Pretend the last file arrived 11 minutes ago.
    exec(&st, "UPDATE streams SET last_file_at = now() - interval '11 minutes'", &[]).await;
    assert_eq!(maxwait::tick(&st).await.unwrap(), 1);
    assert_eq!(maxwait::tick(&st).await.unwrap(), 0, "only one finalize job");
    let fl = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    assert_eq!((fl.kind.as_str(), fl.finalize, fl.files.len()), ("finalize", true, 0));
    assert_eq!(fl.checkpoint_ref.as_deref(), Some("ck-1"));
    let job_state: String = q1(&st, "SELECT state FROM jobs WHERE kind = 'finalize'", &[]).await;
    assert_eq!(job_state, "running");
    lease::complete(&st, "eth0", &complete(fl.generation, vec![], "finalized")).await.unwrap();
    let job_state: String = q1(&st, "SELECT state FROM jobs WHERE kind = 'finalize'", &[]).await;
    assert_eq!(job_state, "done");
    let (state, req): (String, bool) = {
        let c = st.pool.get().await.unwrap();
        let r = c.query_one("SELECT state, finalize_requested FROM streams", &[]).await.unwrap();
        (r.get(0), r.get(1))
    };
    assert_eq!((state.as_str(), req), ("finalized", false));
    assert_eq!(maxwait::tick(&st).await.unwrap(), 0, "finalized streams are not finalized again");

    // A new file arriving while a finalize job is pending (not leased) supersedes it.
    let l = {
        let p = d.join("b.pcap");
        write_pcap(&p, 2, 2000, 3);
        let f = registry::register(&st, reg("eth0", &p), "manifest").await.unwrap();
        let l = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
        lease::complete(&st, "eth0", &complete(l.generation, vec![done(f.file_id)], "waiting")).await.unwrap();
        l
    };
    exec(&st, "UPDATE streams SET last_file_at = now() - interval '11 minutes'", &[]).await;
    assert_eq!(maxwait::tick(&st).await.unwrap(), 1);
    let p = d.join("c.pcap");
    write_pcap(&p, 3, 3000, 3);
    registry::register(&st, reg("eth0", &p), "manifest").await.unwrap();
    let cancelled: i64 = q1(&st, "SELECT count(*) FROM jobs WHERE kind = 'finalize' AND state = 'cancelled'", &[]).await;
    assert_eq!(cancelled, 1);
    let next = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    assert_eq!((next.kind.as_str(), next.finalize, next.generation), ("ingest", false, l.generation + 1));
    teardown(&st).await;
}

#[tokio::test]
async fn manifest_final_finalizes_immediately() {
    let st = setup("fin_final").await;
    let d = tmpdir("fin_final");
    let (p1, p2, p3) = (d.join("1.pcap"), d.join("2.pcap"), d.join("3.pcap"));
    write_pcap(&p1, 1, 1000, 3);
    write_pcap(&p2, 2, 2000, 3);
    write_pcap(&p3, 3, 3000, 3);
    let f1 = registry::register(&st, reg("e", &p1), "manifest").await.unwrap();
    let mut r2 = reg("e", &p2);
    r2.final_ = true;
    let f2 = registry::register(&st, r2, "manifest").await.unwrap();
    registry::register(&st, reg("e", &p3), "manifest").await.unwrap();
    // The batch stops after the final file and asks for finalization.
    let l = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    assert_eq!(l.files.iter().map(|f| f.file_id).collect::<Vec<_>>(), vec![f1.file_id, f2.file_id]);
    assert!(l.finalize && l.files[1].is_final);
    // Worker did not finalize → a finalize lease follows before anything else.
    lease::complete(&st, "e", &complete(l.generation, vec![done(f1.file_id), done(f2.file_id)], "waiting")).await.unwrap();
    let req: bool = q1(&st, "SELECT finalize_requested FROM streams", &[]).await;
    assert!(req);
    let l2 = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    assert_eq!((l2.kind.as_str(), l2.files.len()), ("finalize", 0));
    lease::complete(&st, "e", &complete(l2.generation, vec![], "finalized")).await.unwrap();
    let req: bool = q1(&st, "SELECT finalize_requested FROM streams", &[]).await;
    assert!(!req);
    // Then p3 starts from a fresh, finalized stream.
    let l3 = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    assert_eq!((l3.kind.as_str(), l3.state.as_str(), l3.files.len()), ("ingest", "finalized", 1));
    lease::complete(&st, "e", &complete(l3.generation, vec![done(l3.files[0].file_id)], "waiting")).await.unwrap();
    // final:true for an already processed file of a waiting stream → finalize lease.
    let mut again = reg("e", &p1);
    again.final_ = true;
    assert!(registry::register(&st, again, "manifest").await.unwrap().existing);
    let l4 = lease::acquire(&st, &lease_req("w", "standard")).await.unwrap().remove(0);
    assert_eq!((l4.kind.as_str(), l4.finalize), ("finalize", true));
    teardown(&st).await;
}
