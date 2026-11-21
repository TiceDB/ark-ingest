mod common;
use ark_coordinator::config::DupScope;
use ark_coordinator::{lease, pcapinfo, registry, scanner::Scanner};
use common::*;

#[test]
fn inspect_formats() {
    let d = tmpdir("inspect");
    let ts = [(1_700_000_000u32, 1u32), (1_700_000_001, 2), (1_700_000_005, 999_999)];
    let raw = pcap_bytes(1, &ts);
    let p = d.join("a.pcap");
    write(&p, &raw);
    let i = pcapinfo::inspect(&p, 1 << 20).unwrap();
    assert_eq!((i.format, i.compression, i.linktype), ("pcap", "none", Some(1)));
    assert_eq!(i.first_ts, Some(s_to_ns(1_700_000_000, 1)));
    assert_eq!(i.last_ts, Some(s_to_ns(1_700_000_005, 999_999)));

    // gzip / zstd: first_ts only
    for (name, bytes, comp) in [("a.pcap.gz", gzip(&raw), "gzip"), ("a.pcap.zst", zstd(&raw), "zstd")] {
        let p = d.join(name);
        write(&p, &bytes);
        let i = pcapinfo::inspect(&p, 1 << 20).unwrap();
        assert_eq!((i.format, i.compression, i.linktype), ("pcap", comp, Some(1)), "{name}");
        assert_eq!(i.first_ts, Some(s_to_ns(1_700_000_000, 1)));
        assert_eq!(i.last_ts, None);
    }

    // big file: last_ts found by the backward chain search in a small window
    let many: Vec<(u32, u32)> = (0..2000).map(|k| (1_700_000_000 + k, 7)).collect();
    let p = d.join("big.pcap");
    write(&p, &pcap_bytes(2, &many));
    let i = pcapinfo::inspect(&p, 4096).unwrap();
    assert_eq!(i.last_ts, Some(s_to_ns(1_700_001_999, 7)));
    // truncated tail: no chain reaches EOF → unknown (never wrong)
    let mut t = pcap_bytes(2, &many);
    t.truncate(t.len() - 10);
    write(&p, &t);
    let i = pcapinfo::inspect(&p, 4096).unwrap();
    assert_eq!(i.last_ts, None);

    // pcapng with ns resolution, plain and zstd
    let ng = pcapng_bytes(113, Some(9), &[1_700_000_000_123_456_789, 1_700_000_009_000_000_001]);
    let p = d.join("a.pcapng");
    write(&p, &ng);
    let i = pcapinfo::inspect(&p, 1 << 20).unwrap();
    assert_eq!((i.format, i.linktype), ("pcapng", Some(113)));
    assert_eq!(i.first_ts, Some(1_700_000_000_123_456_789));
    assert_eq!(i.last_ts, Some(1_700_000_009_000_000_001));
    let p = d.join("a.pcapng.zst");
    write(&p, &zstd(&ng));
    let i = pcapinfo::inspect(&p, 1 << 20).unwrap();
    assert_eq!((i.format, i.compression), ("pcapng", "zstd"));
    assert_eq!(i.first_ts, Some(1_700_000_000_123_456_789));
    // default µs resolution
    let p = d.join("b.pcapng");
    write(&p, &pcapng_bytes(1, None, &[1_700_000_000_000_001]));
    assert_eq!(pcapinfo::inspect(&p, 1 << 20).unwrap().first_ts, Some(1_700_000_000_000_001_000));

    // garbage
    let p = d.join("x.pcap");
    write(&p, b"this is not a capture file at all");
    assert!(pcapinfo::inspect(&p, 1 << 20).is_err());
}

#[tokio::test]
async fn ordering_and_duplicates() {
    let st = setup("reg_order").await;
    let d = tmpdir("reg_order");
    // Registered out of order; c and b share first_ts → sequence decides; a2/a1 tie → path.
    write_pcap(&d.join("c.pcap"), 3, 1000, 5);
    write_pcap(&d.join("b.pcap"), 2, 1000, 5);
    write_pcap(&d.join("late.pcap"), 4, 5000, 5);
    write_pcap(&d.join("early.pcap"), 1, 100, 5);
    let mut ids = std::collections::HashMap::new();
    for (name, seq) in [("late.pcap", None), ("c.pcap", Some(2)), ("b.pcap", Some(1)), ("early.pcap", None)] {
        let mut r = reg("eth0", &d.join(name));
        r.sequence = seq;
        let res = registry::register(&st, r, "manifest").await.unwrap();
        assert_eq!(res.status, "queued");
        assert_eq!(res.node, "if-eth0");
        ids.insert(name, res.file_id);
    }
    // The same path again → idempotent.
    let again = registry::register(&st, reg("eth0", &d.join("b.pcap")), "scanner").await.unwrap();
    assert!(again.existing);
    assert_eq!(again.file_id, ids["b.pcap"]);
    // Same content at a different path, even for another interface (dupScope=global).
    std::fs::copy(d.join("c.pcap"), d.join("c-copy.pcap")).unwrap();
    let dup = registry::register(&st, reg("eth1", &d.join("c-copy.pcap")), "manifest").await.unwrap();
    assert_eq!(dup.status, "skipped_duplicate");
    assert_eq!(dup.duplicate_of, Some(ids["c.pcap"]));
    // Re-registering the duplicate path is idempotent too.
    let dup2 = registry::register(&st, reg("eth1", &d.join("c-copy.pcap")), "manifest").await.unwrap();
    assert!(dup2.existing && dup2.status == "skipped_duplicate");
    // Full hash was stored for both sides of the comparison.
    let n: i64 = q1(&st, "SELECT count(*) FROM files_ledger WHERE blake3_full IS NOT NULL", &[]).await;
    assert_eq!(n, 2);

    // Lease order: early, b (seq 1), c (seq 2), late.
    let l = lease::acquire(&st, &lease_req("w1", "standard")).await.unwrap();
    assert_eq!(l.len(), 1);
    let got: Vec<i64> = l[0].files.iter().map(|f| f.file_id).collect();
    assert_eq!(got, vec![ids["early.pcap"], ids["b.pcap"], ids["c.pcap"], ids["late.pcap"]]);
    assert_eq!(l[0].files[0].first_ts, Some(s_to_ns(100, 500)));
    assert_eq!(l[0].files[0].last_ts, Some(s_to_ns(104, 500)));
    // b and c start together → one overlap group
    assert_eq!(l[0].files[1].overlap_group, l[0].files[2].overlap_group);
    assert_ne!(l[0].files[0].overlap_group, l[0].files[1].overlap_group);
    // eth1 has no work (its only file was a duplicate)
    assert!(lease::acquire(&st, &lease_req("w2", "standard")).await.unwrap().is_empty());
    teardown(&st).await;
}

#[tokio::test]
async fn quick_fingerprint_collision_and_interface_scope() {
    let mut cfg = test_config("reg_qfp");
    cfg.registration.dup_scope = DupScope::Interface;
    let st = setup_with(cfg).await;
    let d = tmpdir("reg_qfp");
    // Same size, same first and last MiB, different middle → same quick fp, different content.
    let base = pcap_bytes(9, &(0..40_000).map(|k| (2_000_000 + k, 0)).collect::<Vec<_>>());
    assert!(base.len() > 2 << 20);
    let mut other = base.clone();
    let mid = other.len() / 2;
    other[mid] ^= 0xff;
    write(&d.join("x.pcap"), &base);
    write(&d.join("y.pcap"), &other);
    let a = registry::register(&st, reg("e", &d.join("x.pcap")), "manifest").await.unwrap();
    let b = registry::register(&st, reg("e", &d.join("y.pcap")), "manifest").await.unwrap();
    assert_eq!((a.status.as_str(), b.status.as_str()), ("queued", "queued"));
    let qfps: i64 = q1(&st, "SELECT count(DISTINCT quick_fingerprint) FROM files_ledger", &[]).await;
    assert_eq!(qfps, 1);
    // interface scope: identical content on another interface is not a duplicate...
    std::fs::copy(d.join("x.pcap"), d.join("x2.pcap")).unwrap();
    let c = registry::register(&st, reg("f", &d.join("x2.pcap")), "manifest").await.unwrap();
    assert_eq!(c.status, "queued");
    // ...but on the same interface it is.
    std::fs::copy(d.join("x.pcap"), d.join("x3.pcap")).unwrap();
    let e = registry::register(&st, reg("e", &d.join("x3.pcap")), "manifest").await.unwrap();
    assert_eq!((e.status.as_str(), e.duplicate_of), ("skipped_duplicate", Some(a.file_id)));
    // Unreadable header → ledgered as failed (visible), not dropped.
    write(&d.join("bad.pcap"), b"garbage garbage garbage garbage");
    let f = registry::register(&st, reg("e", &d.join("bad.pcap")), "manifest").await.unwrap();
    assert_eq!(f.status, "failed");
    assert!(f.error.is_some());
    teardown(&st).await;
}

#[tokio::test]
async fn overlap_group_kept_whole() {
    let st = setup("reg_overlap").await;
    let d = tmpdir("reg_overlap");
    write_pcap(&d.join("p1.pcap"), 1, 1000, 100); // 1000..1099
    write_pcap(&d.join("p2.pcap"), 2, 1050, 100); // overlaps p1 (tail scan gives last_ts)
    write_pcap(&d.join("p3.pcap"), 3, 2000, 10);
    for n in ["p3.pcap", "p2.pcap", "p1.pcap"] {
        registry::register(&st, reg("e", &d.join(n)), "scanner").await.unwrap();
    }
    let mut r = lease_req("w", "standard");
    r.max_files = Some(1);
    let l = lease::acquire(&st, &r).await.unwrap();
    // max_files=1 but the overlap group (p1,p2) is never split
    let paths: Vec<&str> = l[0].files.iter().map(|f| f.path.rsplit('/').next().unwrap()).collect();
    assert_eq!(paths, vec!["p1.pcap", "p2.pcap"]);
    assert_eq!(l[0].files[0].overlap_group, l[0].files[1].overlap_group);
    let g: i64 = q1(&st, "SELECT count(DISTINCT overlap_group) FROM stream_files", &[]).await;
    assert_eq!(g, 2);
    teardown(&st).await;
}

#[tokio::test]
async fn scanner_readiness() {
    let d = tmpdir("scan");
    let mut cfg = test_config("scan");
    cfg.scanner.templates = vec![format!("{}/{{interface}}/**/*.{{pcap,pcap.gz}}", d.display())];
    cfg.scanner.ready_quiet_seconds = 0;
    let st = setup_with(cfg).await;
    write_pcap(&d.join("eth0/2025/01/a.pcap"), 1, 100, 3);
    write_pcap(&d.join("eth0/b.pcap"), 2, 200, 3);
    write(&d.join("eth0/b.pcap.done"), b"");
    write(&d.join("eth1/c.pcap.gz"), &gzip(&pcap_bytes(3, &[(300, 0)])));
    write(&d.join("eth1/ignored.txt"), b"x");
    write_pcap(&d.join("eth1/.hidden.pcap"), 4, 400, 3);
    let mut sc = Scanner::new(&st.cfg.scanner).unwrap();
    let s1 = sc.scan_once(&st).await.unwrap();
    assert_eq!((s1.seen, s1.registered, s1.not_ready), (3, 1, 2), "{s1:?}"); // marker → immediately
    let s2 = sc.scan_once(&st).await.unwrap();
    assert_eq!(s2.registered, 2, "{s2:?}"); // unchanged across two scans
    let s3 = sc.scan_once(&st).await.unwrap();
    assert_eq!(s3.registered, 0);
    let ifs: Vec<String> = {
        let c = st.pool.get().await.unwrap();
        c.query("SELECT interface_id FROM files_ledger ORDER BY interface_id, path", &[])
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect()
    };
    assert_eq!(ifs, vec!["eth0", "eth0", "eth1"]);
    // A new scanner (restart) does not re-register.
    let mut sc2 = Scanner::new(&st.cfg.scanner).unwrap();
    sc2.scan_once(&st).await.unwrap();
    assert_eq!(sc2.scan_once(&st).await.unwrap().registered, 0);
    let n: i64 = q1(&st, "SELECT count(*) FROM files_ledger", &[]).await;
    assert_eq!(n, 3);
    teardown(&st).await;
}
