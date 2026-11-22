//! Unit tests against a tiny scripted in-process HTTP server.

use super::*;
use flate2::read::GzDecoder;
use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicUsize;

#[derive(Debug, Clone)]
struct Req {
    method: String,
    path: String,
    gzip: bool,
    auth: Option<String>,
    body: Vec<u8>,
}

impl Req {
    /// (action, _id) pairs of a bulk body
    fn bulk_ids(&self) -> Vec<(String, String)> {
        let text = String::from_utf8(self.body.clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        lines
            .chunks(2)
            .map(|c| {
                let v: serde_json::Value = serde_json::from_str(c[0]).unwrap();
                let (k, m) = v.as_object().unwrap().iter().next().unwrap();
                (k.clone(), m["_id"].as_str().unwrap_or("").to_string())
            })
            .collect()
    }
}

enum Reply {
    Http(u16, String),
    /// close the connection without answering (transport error)
    Hangup,
    Delay(Duration, u16, String),
}

type Handler = Arc<dyn Fn(&Req, usize) -> Reply + Send + Sync>;

struct FakeEs {
    url: String,
    reqs: Arc<Mutex<Vec<Req>>>,
}

impl FakeEs {
    fn start(h: impl Fn(&Req, usize) -> Reply + Send + Sync + 'static) -> FakeEs {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let n = Arc::new(AtomicUsize::new(0));
        let h: Handler = Arc::new(h);
        let r2 = reqs.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { continue };
                let (h, r, n) = (h.clone(), r2.clone(), n.clone());
                std::thread::spawn(move || serve(s, &h, &r, &n));
            }
        });
        FakeEs { url, reqs }
    }

    fn reqs(&self) -> Vec<Req> {
        self.reqs.lock().unwrap().clone()
    }
}

fn serve(s: TcpStream, h: &Handler, reqs: &Mutex<Vec<Req>>, n: &AtomicUsize) {
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut line = String::new();
    if r.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut it = line.split_whitespace();
    let method = it.next().unwrap_or("").to_string();
    let path = it.next().unwrap_or("").to_string();
    let (mut len, mut gzip, mut auth) = (0usize, false, None);
    loop {
        let mut hl = String::new();
        r.read_line(&mut hl).unwrap();
        let hl = hl.trim_end();
        if hl.is_empty() {
            break;
        }
        let (k, v) = hl.split_once(':').unwrap();
        match k.to_ascii_lowercase().as_str() {
            "content-length" => len = v.trim().parse().unwrap(),
            "content-encoding" => gzip = v.trim() == "gzip",
            "authorization" => auth = Some(v.trim().to_string()),
            _ => {}
        }
    }
    let mut raw = vec![0u8; len];
    r.read_exact(&mut raw).unwrap();
    let body = if gzip {
        let mut out = Vec::new();
        GzDecoder::new(&raw[..]).read_to_end(&mut out).unwrap();
        out
    } else {
        raw
    };
    let req = Req { method, path, gzip, auth, body };
    let i = n.fetch_add(1, Ordering::SeqCst);
    reqs.lock().unwrap().push(req.clone());
    let (status, text) = match h(&req, i) {
        Reply::Hangup => return,
        Reply::Http(s, t) => (s, t),
        Reply::Delay(d, s, t) => {
            std::thread::sleep(d);
            (s, t)
        }
    };
    let mut s = s;
    let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
}

/// Bulk reply with one status per item.
fn bulk_reply(statuses: &[u16]) -> String {
    let errors = statuses.iter().any(|s| !(200..300).contains(s));
    let items: Vec<String> = statuses
        .iter()
        .map(|s| {
            if (200..300).contains(s) {
                format!(r#"{{"create":{{"status":{s}}}}}"#)
            } else {
                format!(r#"{{"create":{{"status":{s},"error":{{"type":"e{s}","reason":"r"}}}}}}"#)
            }
        })
        .collect();
    format!(r#"{{"errors":{errors},"items":[{}]}}"#, items.join(","))
}

fn all_ok(req: &Req) -> Reply {
    Reply::Http(200, bulk_reply(&vec![201; req.bulk_ids().len()]))
}

fn test_dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-deadletter").join(name);
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn cfg(url: &str, name: &str) -> EsConfig {
    EsConfig {
        retry_backoff_base: Duration::from_millis(1),
        retry_backoff_max: Duration::from_millis(5),
        max_in_flight_bulks: 1,
        dead_letter_dir: test_dir(name),
        flush_interval: None,
        log: false,
        ..EsConfig::new(url)
    }
}

fn op(id: &str, tag: u64) -> Op {
    Op { action: Action::Create, index: "idx".into(), id: Some(id.into()), body: format!(r#"{{"v":"{id}"}}"#).into_bytes(), tag }
}

fn read_dead(dir: &PathBuf) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let t = std::fs::read_to_string(e.unwrap().path()).unwrap();
        out.extend(t.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()));
    }
    out
}

#[test]
fn retries_only_failed_items() {
    let es = FakeEs::start(|req, i| {
        let ids = req.bulk_ids();
        if i == 0 {
            let st: Vec<u16> = ids
                .iter()
                .map(|(_, id)| match id.as_str() {
                    "2" | "5" => 429,
                    "7" => 503,
                    "8" => 409,
                    _ => 201,
                })
                .collect();
            Reply::Http(200, bulk_reply(&st))
        } else {
            all_ok(req)
        }
    });
    let sink = EsSink::new(cfg(&es.url, "retry")).unwrap();
    for i in 0..10 {
        sink.submit(op(&i.to_string(), 1));
    }
    let st = sink.finish();
    let reqs = es.reqs();
    assert_eq!(reqs.len(), 2);
    assert!(reqs[0].path.starts_with("/_bulk?filter_path=errors,items.*.status,items.*.error"));
    assert_eq!(reqs[0].method, "POST");
    let second: Vec<String> = reqs[1].bulk_ids().into_iter().map(|x| x.1).collect();
    assert_eq!(second, vec!["2", "5", "7"]);
    assert_eq!((st.docs_ok, st.dup, st.retries, st.retried_items, st.bulks, st.dead_lettered), (9, 1, 1, 3, 2, 0));
}

#[test]
fn incomplete_reply_is_retried_not_assumed_ok() {
    // a 200 without per-item results says nothing about the items: resend, 409 = already there
    let es = FakeEs::start(|req, i| match i {
        0 => Reply::Http(200, r#"{"errors":false}"#.into()),
        1 => Reply::Http(200, r#"{"errors":false,"items":[{"create":{"status":201}}]}"#.into()),
        _ => Reply::Http(200, bulk_reply(&vec![409; req.bulk_ids().len()])),
    });
    let sink = EsSink::new(cfg(&es.url, "incomplete")).unwrap();
    for i in 0..4 {
        sink.submit(op(&i.to_string(), 1));
    }
    let st = sink.finish();
    assert_eq!(es.reqs().len(), 3);
    assert_eq!((st.docs_ok, st.dup, st.retries, st.dead_lettered), (0, 4, 2, 0));
}

#[test]
fn mapping_error_goes_to_dead_letter_and_tag_acks() {
    let es = FakeEs::start(|req, _| {
        let st: Vec<u16> = req.bulk_ids().iter().map(|(_, id)| if id == "bad" { 400 } else { 201 }).collect();
        Reply::Http(200, bulk_reply(&st))
    });
    let c = cfg(&es.url, "mapping");
    let dir = c.dead_letter_dir.clone();
    let sink = EsSink::new(c).unwrap();
    sink.submit(op("a", 7));
    sink.submit(op("bad", 7));
    sink.submit(op("c", 8));
    sink.seal_tag(7);
    sink.flush();
    while sink.pending_total() > 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(sink.acked_tags(), vec![7]);
    sink.seal_tag(8);
    assert_eq!(sink.acked_tags(), vec![8]);
    sink.seal_tag(99); // never used: acks immediately
    assert_eq!(sink.acked_tags(), vec![99]);
    let st = sink.finish();
    assert_eq!((st.docs_ok, st.dead_lettered, st.retries), (2, 1, 0));
    let dead = read_dead(&dir);
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0]["id"], "bad");
    assert_eq!(dead[0]["status"], 400);
    assert_eq!(dead[0]["tag"], 7);
    assert_eq!(dead[0]["error"]["type"], "e400");
    assert_eq!(dead[0]["body"]["v"], "bad");
}

#[test]
fn whole_413_splits_in_half() {
    let es = FakeEs::start(|req, _| if req.bulk_ids().len() > 3 { Reply::Http(413, String::new()) } else { all_ok(req) });
    let sink = EsSink::new(cfg(&es.url, "split")).unwrap();
    for i in 0..10 {
        sink.submit(op(&i.to_string(), 0));
    }
    let st = sink.finish();
    let mut got: Vec<String> = es.reqs().iter().filter(|r| r.bulk_ids().len() <= 3).flat_map(|r| r.bulk_ids().into_iter().map(|x| x.1)).collect();
    got.sort();
    let mut want: Vec<String> = (0..10).map(|i| i.to_string()).collect();
    want.sort();
    assert_eq!(got, want);
    assert_eq!((st.docs_ok, st.dead_lettered), (10, 0));
}

#[test]
fn whole_400_isolates_bad_op() {
    let es = FakeEs::start(|req, _| {
        if req.bulk_ids().iter().any(|(_, id)| id == "5") {
            Reply::Http(400, r#"{"error":{"type":"x_content_parse_exception"},"status":400}"#.into())
        } else {
            all_ok(req)
        }
    });
    let c = cfg(&es.url, "split400");
    let dir = c.dead_letter_dir.clone();
    let sink = EsSink::new(c).unwrap();
    for i in 0..9 {
        sink.submit(op(&i.to_string(), 0));
    }
    let st = sink.finish();
    assert_eq!((st.docs_ok, st.dead_lettered), (8, 1));
    let dead = read_dead(&dir);
    assert_eq!(dead[0]["id"], "5");
    assert_eq!(dead[0]["error"]["error"]["type"], "x_content_parse_exception");
}

#[test]
fn transport_errors_and_5xx_are_retried() {
    let es = FakeEs::start(|req, i| match i {
        0 => Reply::Hangup,
        1 => Reply::Http(503, "busy".into()),
        2 => Reply::Http(200, "not json".into()),
        _ => all_ok(req),
    });
    let sink = EsSink::new(cfg(&es.url, "transport")).unwrap();
    for i in 0..4 {
        sink.submit(op(&i.to_string(), 0));
    }
    let st = sink.finish();
    assert_eq!((st.docs_ok, st.retries, st.retried_items, st.bulks), (4, 3, 12, 4));
}

#[test]
fn request_timeout_is_retried() {
    let es = FakeEs::start(|req, i| if i == 0 { Reply::Delay(Duration::from_millis(1500), 200, bulk_reply(&[201])) } else { all_ok(req) });
    let c = EsConfig { request_timeout: Duration::from_millis(300), ..cfg(&es.url, "timeout") };
    let sink = EsSink::new(c).unwrap();
    sink.submit(op("x", 0));
    let st = sink.finish();
    // the first attempt may have been applied by ES: a create retry would then
    // come back 409 (dup), which is still success
    assert_eq!((st.docs_ok, st.retries), (1, 1));
}

#[test]
fn bounded_retries_dead_letter() {
    let es = FakeEs::start(|req, _| Reply::Http(200, bulk_reply(&vec![429; req.bulk_ids().len()])));
    let c = EsConfig { retry_forever: false, max_attempts: 3, ..cfg(&es.url, "bounded") };
    let dir = c.dead_letter_dir.clone();
    let sink = EsSink::new(c).unwrap();
    sink.submit(op("a", 0));
    sink.submit(op("b", 0));
    let st = sink.finish();
    assert_eq!((st.docs_ok, st.dead_lettered, st.bulks, st.retries), (0, 2, 3, 2));
    let dead = read_dead(&dir);
    assert_eq!(dead.len(), 2);
    assert!(dead[0]["error"]["last_error"].as_str().unwrap().contains("429"));
}

#[test]
fn back_pressure_gzip_and_ack_callback() {
    let es = FakeEs::start(|req, _| Reply::Delay(Duration::from_millis(2), 200, bulk_reply(&vec![201; req.bulk_ids().len()])));
    let c = EsConfig { bulk_target_bytes: 2000, in_flight_budget_bytes: 6000, max_in_flight_bulks: 3, ..cfg(&es.url, "bp") };
    let sink = EsSink::new(c).unwrap();
    let acked = Arc::new(Mutex::new(Vec::new()));
    let a2 = acked.clone();
    sink.set_ack_callback(move |t| a2.lock().unwrap().push(t));
    let peak = Arc::new(AtomicUsize::new(0));
    for tag in 0..20u64 {
        for i in 0..50 {
            sink.submit(op(&format!("{tag}-{i}"), tag));
            let ob = lock(&sink.inner.state).outstanding_bytes;
            peak.fetch_max(ob, Ordering::Relaxed);
        }
        sink.seal_tag(tag);
    }
    let st = sink.finish();
    assert_eq!(st.docs_ok, 1000);
    assert!(peak.load(Ordering::Relaxed) <= 6000, "peak {}", peak.load(Ordering::Relaxed));
    let mut a = acked.lock().unwrap().clone();
    a.sort();
    assert_eq!(a, (0..20).collect::<Vec<_>>());
    let reqs = es.reqs();
    assert!(reqs.iter().all(|r| r.gzip == (r.body.len() > 256)));
    assert!(st.bytes_sent_compressed < st.bytes_sent_uncompressed);
    let n: usize = reqs.iter().map(|r| r.bulk_ids().len()).sum();
    assert_eq!(n, 1000);
}

#[test]
fn flush_interval_sends_partial_bulk() {
    let es = FakeEs::start(|req, _| all_ok(req));
    let c = EsConfig { flush_interval: Some(Duration::from_millis(50)), ..cfg(&es.url, "interval") };
    let sink = EsSink::new(c).unwrap();
    sink.submit(op("a", 3));
    sink.seal_tag(3);
    let t = Instant::now();
    while sink.acked_tags().is_empty() {
        assert!(t.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(sink.finish().docs_ok, 1);
}

#[test]
fn action_lines_and_update() {
    let es = FakeEs::start(|req, i| {
        let n = req.bulk_ids().len();
        // version conflict on update -> retried
        if i == 0 { Reply::Http(200, bulk_reply(&vec![409; n])) } else { all_ok(req) }
    });
    let sink = EsSink::new(cfg(&es.url, "update")).unwrap();
    sink.submit(Op { action: Action::Update, index: "we\"ird".into(), id: Some("i\\d".into()), body: br#"{"doc":{"a":1}}"#.to_vec(), tag: 0 });
    sink.submit(Op { action: Action::Index, index: "x".into(), id: None, body: b"{}".to_vec(), tag: 0 });
    let st = sink.finish();
    assert_eq!((st.docs_ok, st.retried_items), (1, 1)); // the index op 409 -> dead
    assert_eq!(st.dead_lettered, 1);
    let body = String::from_utf8(es.reqs()[0].body.clone()).unwrap();
    assert_eq!(body, "{\"update\":{\"_index\":\"we\\\"ird\",\"_id\":\"i\\\\d\"}}\n{\"doc\":{\"a\":1}}\n{\"index\":{\"_index\":\"x\"}}\n{}\n");
}

#[test]
fn json_helpers_retry_and_auth() {
    let es = FakeEs::start(|req, i| match (req.method.as_str(), i) {
        (_, 0) => Reply::Http(503, "{}".into()),
        ("GET", _) => Reply::Http(404, r#"{"found":false}"#.into()),
        _ => Reply::Http(200, r#"{"ok":true}"#.into()),
    });
    let sink = EsSink::new(EsConfig { api_key: Some("K".into()), ..cfg(&es.url, "json") }).unwrap();
    let r = sink.get_json("/arkime_files/_doc/1").unwrap();
    assert_eq!((r.status, r.body["found"].as_bool()), (404, Some(false)));
    let r = sink.put_json("/arkime_files/_doc/2", &serde_json::json!({"a": 1})).unwrap();
    assert_eq!(r.body["ok"], true);
    let reqs = es.reqs();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[2].method, "PUT");
    assert_eq!(reqs[2].body, br#"{"a":1}"#);
    assert!(reqs.iter().all(|r| r.auth.as_deref() == Some("ApiKey K")));
    let es3 = FakeEs::start(|_, _| Reply::Http(200, "{}".into()));
    let s3 = EsSink::new(EsConfig { basic_auth: Some(("u".into(), "p".into())), ..cfg(&es3.url, "json3") }).unwrap();
    s3.get_json("/").unwrap();
    assert_eq!(es3.reqs()[0].auth.as_deref(), Some("Basic dTpw"));

    // bounded policy gives up with Err
    let es2 = FakeEs::start(|_, _| Reply::Http(500, "x".into()));
    let s2 = EsSink::new(EsConfig { retry_forever: false, max_attempts: 2, ..cfg(&es2.url, "json2") }).unwrap();
    assert!(s2.post_json("/x", &serde_json::json!({})).is_err());
    assert_eq!(es2.reqs().len(), 2);
}
