//! Real-ES test. Runs only when ES_URL is set, e.g.
//! `ES_URL=http://localhost:9200 cargo test -j1 --test es_integration -- --nocapture`.
//! Creates one index named `estest_sink_<pid>_<millis>` and deletes exactly that
//! index (by full name) at the end, even on assertion failure.

use es_sink::{Action, EsConfig, EsSink, Op};
use std::time::{Duration, Instant};

struct IndexGuard {
    admin: EsSink,
    name: String,
}

impl Drop for IndexGuard {
    fn drop(&mut self) {
        assert!(self.name.starts_with("estest_") && !self.name.contains(['*', ',']));
        let r = self.admin.request_json("DELETE", &format!("/{}", self.name), None);
        eprintln!("deleted {}: {:?}", self.name, r.map(|r| r.status));
    }
}

#[test]
fn es_bulk_100k_create() {
    let Ok(url) = std::env::var("ES_URL") else {
        eprintln!("ES_URL not set; skipping");
        return;
    };
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    let name = format!("estest_sink_{}_{}", std::process::id(), ts);
    let dl = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-deadletter/integration");
    let _ = std::fs::remove_dir_all(&dl);
    let mk = |bulk| EsConfig {
        bulk_target_bytes: bulk,
        dead_letter_dir: dl.clone(),
        retry_forever: false,
        max_attempts: 20,
        ..EsConfig::new(&url)
    };

    let guard = IndexGuard { admin: EsSink::new(mk(1)).unwrap(), name: name.clone() };
    let r = guard
        .admin
        .put_json(
            &format!("/{name}"),
            &serde_json::json!({
                "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                "mappings": {"properties": {"n": {"type": "long"}, "s": {"type": "keyword"}}}
            }),
        )
        .unwrap();
    assert_eq!(r.status, 200, "{:?}", r.body);

    let sink = EsSink::new(mk(1024 * 1024)).unwrap();
    let t = Instant::now();
    const N: u64 = 100_000;
    for i in 0..N {
        sink.submit(Op {
            action: Action::Create,
            index: name.clone(),
            id: Some(format!("d{i}")),
            body: format!(r#"{{"n":{i},"s":"doc {i}"}}"#).into_bytes(),
            tag: i / 10_000,
        });
    }
    for tag in 0..10 {
        sink.seal_tag(tag);
    }
    // 100 duplicates (create 409 -> dup) and one mapping error (dead letter)
    for i in 0..100 {
        sink.submit(Op {
            action: Action::Create,
            index: name.clone(),
            id: Some(format!("d{i}")),
            body: format!(r#"{{"n":{i}}}"#).into_bytes(),
            tag: 100,
        });
    }
    sink.submit(Op {
        action: Action::Create,
        index: name.clone(),
        id: Some("bad".into()),
        body: br#"{"n":"not a number"}"#.to_vec(),
        tag: 100,
    });
    sink.seal_tag(100);
    sink.flush();
    while sink.pending_total() > 0 {
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut acked = sink.acked_tags();
    acked.sort();
    assert_eq!(acked, vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 100]);
    let st = sink.finish();
    eprintln!("{st:?} ({:.0} docs/s)", N as f64 / t.elapsed().as_secs_f64());
    assert_eq!(st.docs_ok + st.dup, N + 100);
    assert_eq!(st.dup, 100);
    assert_eq!(st.dead_lettered, 1);

    let r = guard.admin.request_json("POST", &format!("/{name}/_refresh"), None).unwrap();
    assert_eq!(r.status, 200, "{:?}", r.body);
    let c = guard.admin.get_json(&format!("/{name}/_count")).unwrap();
    assert_eq!(c.body["count"].as_u64(), Some(N), "{:?}", c.body);
    let dead = std::fs::read_dir(&dl).unwrap().count();
    assert_eq!(dead, 1);
}
