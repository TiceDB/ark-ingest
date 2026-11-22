//! ark-ingest (ES mode) against an in-process fake Elasticsearch that misbehaves: whole-request 429 / 503 / 502,
//! requests that are applied and then time out or lose their reply, connections closed before the reply,
//! partial bulk item failures (429 es_rejected, 503), garbage reply bodies, and read-only index blocks for a while
//! (ES 8 flood stage: item 429 cluster_block_exception; ES 7 / OpenSearch: item 403 FORBIDDEN cluster_block_exception).
//! Every document of a generated pcap must arrive exactly once and ark-ingest must exit 0; with permanent mapping
//! errors it must exit 4 and dead-letter exactly the rejected docs. No docker, no network beyond 127.0.0.1.
//! The real-ES counterpart is bench/es-stress.sh (bench/ES-STRESS.md).

use flate2::read::GzDecoder;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SESSIONS: u32 = 12_000;
const REQUEST_TIMEOUT_S: u64 = 5; // esRequestTimeout (its minimum)

// ------------------------------------------------------------------------------------------- pcap

fn csum(data: &[u8]) -> u16 {
    let mut s = 0u32;
    for c in data.chunks(2) {
        s += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// `n` one-packet TCP SYN flows 10.x.y.z:sport -> 192.0.2.1:dport (each its own session), plus a DNS query.
fn write_pcap(path: &Path, n: u32) {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    let t0 = 1_700_000_000u32;
    for i in 0..n {
        let src = [10, (i >> 16) as u8, (i >> 8) as u8, i as u8];
        let dst = [192, 0, 2, 1];
        let sport = 20000 + (i % 40000) as u16;
        let dport = 1 + (i % 1000) as u16;
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&(i.wrapping_mul(7919)).to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x02; // SYN
        tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&tcp);
        let c = csum(&pseudo);
        tcp[16..18].copy_from_slice(&c.to_be_bytes());
        let mut ip = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0];
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        let c = csum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        let mut frame = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00];
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&tcp);
        out.extend_from_slice(&(t0 + i / 1000).to_le_bytes());
        out.extend_from_slice(&((i % 1000) * 1000).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
    }
    std::fs::write(path, out).unwrap();
}

// ------------------------------------------------------------------------------------------- fake ES

#[derive(Clone, Copy, Debug, PartialEq)]
enum Chaos {
    None,
    /// transient faults of every kind
    Transient,
    /// transient faults + docs with destination.port % 97 == 0 are rejected 400 mapper_parsing_exception
    Mapping,
}

#[derive(Default)]
struct Store {
    /// _id -> (index, number of successful creates)
    docs: HashMap<String, (String, u32)>,
    /// other indices: id -> source (files, stats, sequence ...)
    other: BTreeMap<String, Value>,
    seq: HashMap<String, u64>,
    unknown: BTreeSet<String>,
    faults: BTreeMap<&'static str, u64>,
}

struct Fake {
    url: String,
    store: Arc<Mutex<Store>>,
}

struct Ctx {
    chaos: Chaos,
    store: Arc<Mutex<Store>>,
    bulk_n: AtomicUsize,
    first_bulk: Mutex<Option<Instant>>,
    seen_paths: Mutex<BTreeSet<String>>,
    garbage_rejects: AtomicU64,
}

impl Fake {
    fn start(chaos: Chaos) -> Fake {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let store = Arc::new(Mutex::new(Store::default()));
        let ctx = Arc::new(Ctx {
            chaos,
            store: store.clone(),
            bulk_n: AtomicUsize::new(0),
            first_bulk: Mutex::new(None),
            seen_paths: Mutex::new(BTreeSet::new()),
            garbage_rejects: AtomicU64::new(0),
        });
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { continue };
                let ctx = ctx.clone();
                std::thread::spawn(move || serve(s, &ctx));
            }
        });
        Fake { url, store }
    }
}

struct Req {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_req(r: &mut BufReader<TcpStream>) -> Option<Req> {
    let mut line = String::new();
    if r.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut it = line.split_whitespace();
    let method = it.next()?.to_string();
    let path = it.next()?.to_string();
    let (mut len, mut gzip) = (0usize, false);
    loop {
        let mut hl = String::new();
        if r.read_line(&mut hl).ok()? == 0 {
            return None;
        }
        let hl = hl.trim_end();
        if hl.is_empty() {
            break;
        }
        if let Some((k, v)) = hl.split_once(':') {
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().ok()?,
                "content-encoding" => gzip = v.trim() == "gzip",
                _ => {}
            }
        }
    }
    let mut raw = vec![0u8; len];
    r.read_exact(&mut raw).ok()?;
    let body = if gzip {
        let mut out = Vec::new();
        GzDecoder::new(&raw[..]).read_to_end(&mut out).ok()?;
        out
    } else {
        raw
    };
    Some(Req { method, path, body })
}

enum Out {
    Reply(u16, String),
    /// close the connection without a reply
    Close,
    /// sleep past the client's request timeout, then close
    Hang,
}

fn serve(s: TcpStream, ctx: &Ctx) {
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut w = s;
    while let Some(req) = read_req(&mut r) {
        match handle(ctx, &req) {
            Out::Close => return,
            Out::Hang => {
                std::thread::sleep(Duration::from_secs(REQUEST_TIMEOUT_S + 2));
                return;
            }
            Out::Reply(status, text) => {
                let head = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", text.len());
                if w.write_all(head.as_bytes()).and_then(|_| w.write_all(text.as_bytes())).is_err() {
                    return;
                }
            }
        }
    }
}

fn fault(ctx: &Ctx, what: &'static str) {
    *ctx.store.lock().unwrap().faults.entry(what).or_default() += 1;
}

fn handle(ctx: &Ctx, req: &Req) -> Out {
    let (path, query) = req.path.split_once('?').unwrap_or((&req.path, ""));
    if path == "/_bulk" && req.body.windows(10).any(|w| w == b"sessions3-") {
        return session_bulk(ctx, &req.body);
    }
    // every other endpoint answers 503 the first time it is called (cluster not ready)
    if ctx.chaos != Chaos::None && ctx.seen_paths.lock().unwrap().insert(format!("{} {path}", req.method)) {
        fault(ctx, "other 503 once");
        return Out::Reply(503, r#"{"error":"not ready","status":503}"#.into());
    }
    let mut st = ctx.store.lock().unwrap();
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (req.method.as_str(), parts.as_slice()) {
        ("GET", ["_template", name]) => Out::Reply(200, json!({ *name: {"mappings": {"_meta": {"molochDbVersion": 90}}}}).to_string()),
        (_, [_, "_search"]) => Out::Reply(200, r#"{"hits":{"total":0,"hits":[]}}"#.into()),
        ("POST", ["_bulk"]) => Out::Reply(200, r#"{"errors":false}"#.into()),
        ("GET", [idx, "_doc", id]) if idx.ends_with("sequence") => {
            Out::Reply(if st.seq.contains_key(*id) { 200 } else { 404 }, json!({"found": st.seq.contains_key(*id)}).to_string())
        }
        ("POST", [idx, "_doc", id]) if idx.ends_with("sequence") => {
            let v = st.seq.entry(id.to_string()).or_insert(0);
            *v = if query.contains("version=100") { 100 } else { *v + 1 };
            Out::Reply(201, json!({"_version": *v}).to_string())
        }
        (_, [idx, "_doc" | "_update" | "_create", id]) => {
            let body = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            st.other.insert(format!("{idx}/{id}"), body);
            Out::Reply(200, r#"{"result":"updated"}"#.into())
        }
        (_, [_, "_refresh"]) => Out::Reply(200, "{}".into()),
        _ => {
            st.unknown.insert(format!("{} {}", req.method, req.path));
            Out::Reply(200, r#"{"acknowledged":true}"#.into())
        }
    }
}

struct Item {
    index: String,
    id: String,
    action: String,
    port: u64,
}

fn parse_bulk(body: &[u8]) -> Vec<Item> {
    let text = std::str::from_utf8(body).unwrap();
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    lines
        .chunks(2)
        .map(|c| {
            let a: Value = serde_json::from_str(c[0]).unwrap();
            let (action, m) = a.as_object().unwrap().iter().next().unwrap();
            let d: Value = serde_json::from_str(c[1]).unwrap();
            Item {
                index: m["_index"].as_str().unwrap().to_string(),
                id: m["_id"].as_str().unwrap_or_default().to_string(),
                action: action.clone(),
                port: d.pointer("/destination/port").and_then(Value::as_u64).unwrap_or(0),
            }
        })
        .collect()
}

/// Apply creates to the store; returns per-item (status, error).
fn apply(ctx: &Ctx, items: &[Item], item_fault: impl Fn(usize, &Item) -> Option<(u16, Value)>) -> Vec<(u16, Option<Value>)> {
    let mut st = ctx.store.lock().unwrap();
    items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            if it.action != "create" || it.id.is_empty() {
                return (400, Some(json!({"type": "illegal_argument_exception", "reason": "test expects create with _id"})));
            }
            if ctx.chaos == Chaos::Mapping && it.port % 97 == 0 {
                return (
                    400,
                    Some(json!({"type": "document_parsing_exception", "reason": "failed to parse field [destination.port] of type [byte]",
                        "caused_by": {"type": "input_coercion_exception"}})),
                );
            }
            if let Some((s, e)) = item_fault(i, it) {
                return (s, Some(e));
            }
            match st.docs.get_mut(&it.id) {
                Some(_) => (
                    409,
                    Some(json!({"type": "version_conflict_engine_exception", "reason": format!("[{}]: version conflict, document already exists", it.id)})),
                ),
                None => {
                    st.docs.insert(it.id.clone(), (it.index.clone(), 1));
                    (201, None)
                }
            }
        })
        .collect()
}

fn bulk_reply(res: &[(u16, Option<Value>)]) -> String {
    let errors = res.iter().any(|(s, _)| !(200..300).contains(s));
    let items: Vec<Value> = res
        .iter()
        .map(|(s, e)| match e {
            Some(e) => json!({"create": {"status": s, "error": e}}),
            None => json!({"create": {"status": s}}),
        })
        .collect();
    json!({"errors": errors, "items": items}).to_string()
}

fn session_bulk(ctx: &Ctx, body: &[u8]) -> Out {
    let items = parse_bulk(body);
    if ctx.chaos == Chaos::None {
        return Out::Reply(200, bulk_reply(&apply(ctx, &items, |_, _| None)));
    }
    let n = ctx.bulk_n.fetch_add(1, Ordering::SeqCst);
    let since = {
        let mut f = ctx.first_bulk.lock().unwrap();
        f.get_or_insert_with(Instant::now).elapsed()
    };
    // read-only windows: ES 8 flood stage (item 429) for 2 s, then ES 7 / OpenSearch (item 403) for 2 s
    let secs = since.as_secs_f64();
    if (1.0..3.0).contains(&secs) {
        fault(ctx, "read-only block 429 (ES 8)");
        let e = json!({"type": "cluster_block_exception",
            "reason": "index [x] blocked by: [TOO_MANY_REQUESTS/12/disk usage exceeded flood-stage watermark, index has read-only-allow-delete block];"});
        return Out::Reply(200, bulk_reply(&apply(ctx, &items, |_, _| Some((429, e.clone())))));
    }
    if (3.0..5.0).contains(&secs) {
        fault(ctx, "read-only block 403 (ES 7 / OpenSearch)");
        let e = json!({"type": "cluster_block_exception", "reason": "index [x] blocked by: [FORBIDDEN/12/index read-only / allow delete (api)];"});
        return Out::Reply(200, bulk_reply(&apply(ctx, &items, |_, _| Some((403, e.clone())))));
    }
    // every other request is answered normally, so a bulk rarely fails many rounds in a row (keeps backoffs short)
    if n.is_multiple_of(2) {
        return Out::Reply(200, bulk_reply(&apply(ctx, &items, |_, _| None)));
    }
    match (n / 2) % 9 {
        0 => {
            fault(ctx, "whole 429");
            Out::Reply(429, r#"{"error":{"type":"es_rejected_execution_exception","reason":"rejected execution"},"status":429}"#.into())
        }
        1 => {
            fault(ctx, "whole 503");
            Out::Reply(503, r#"{"error":{"type":"unavailable_shards_exception"},"status":503}"#.into())
        }
        2 if n < 40 => {
            fault(ctx, "applied, then request timeout");
            apply(ctx, &items, |_, _| None);
            Out::Hang
        }
        3 => {
            fault(ctx, "connection closed before reply (not applied)");
            Out::Close
        }
        4 => {
            fault(ctx, "applied, connection closed before reply");
            apply(ctx, &items, |_, _| None);
            Out::Close
        }
        5 => {
            fault(ctx, "partial item failures");
            let res = apply(ctx, &items, |i, _| match i % 7 {
                1 => Some((429, json!({"type": "es_rejected_execution_exception", "reason": "rejected execution of coordinating operation"}))),
                3 => Some((503, json!({"type": "unavailable_shards_exception", "reason": "primary shard is not active"}))),
                5 => Some((500, json!({"type": "circuit_breaking_exception", "reason": "[parent] Data too large"}))),
                _ => None,
            });
            Out::Reply(200, bulk_reply(&res))
        }
        6 => {
            fault(ctx, "502 from a proxy");
            Out::Reply(502, "<html><body>502 Bad Gateway</body></html>".into())
        }
        7 => {
            fault(ctx, "applied, garbage 200 reply");
            apply(ctx, &items, |_, _| None);
            ctx.garbage_rejects.fetch_add(1, Ordering::Relaxed);
            Out::Reply(200, r#"{"took":3,"errors":fal"#.into())
        }
        _ => Out::Reply(200, bulk_reply(&apply(ctx, &items, |_, _| None))),
    }
}

// ------------------------------------------------------------------------------------------- driver

struct Run {
    rc: i32,
    stats: Value,
    stderr: String,
    dead: Vec<Value>,
    docs: HashMap<String, (String, u32)>,
    faults: BTreeMap<&'static str, u64>,
    unknown: BTreeSet<String>,
}

fn run(dir: &Path, pcap: &Path, chaos: Chaos) -> Run {
    let fake = Fake::start(chaos);
    let name = format!("{chaos:?}").to_lowercase();
    let dl = dir.join(format!("dead-{name}"));
    let _ = std::fs::remove_dir_all(&dl);
    let cfg = dir.join(format!("{name}.ini"));
    std::fs::write(
        &cfg,
        format!(
            "[default]\nelasticsearch={}\nprefix=chaos\npcapDir={}\nrotateIndex=monthly\ndbBulkSize=500000\nesRequestTimeout={REQUEST_TIMEOUT_S}\ndeadLetterDir={}\n",
            fake.url,
            dir.display(),
            dl.display()
        ),
    )
    .unwrap();
    let stats = dir.join(format!("{name}.json"));
    let _ = std::fs::remove_file(&stats);
    let out = Command::new(env!("CARGO_BIN_EXE_ark-ingest"))
        .args(["-c", cfg.to_str().unwrap(), "-n", "chaos", "--stats-json", stats.to_str().unwrap(), "-r", pcap.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    let stats: Value = serde_json::from_str(&std::fs::read_to_string(&stats).unwrap_or_else(|e| panic!("no stats json ({e}): {stderr}"))).unwrap();
    let mut dead = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dl) {
        for f in rd {
            for l in std::fs::read_to_string(f.unwrap().path()).unwrap().lines() {
                dead.push(serde_json::from_str(l).unwrap());
            }
        }
    }
    let st = fake.store.lock().unwrap();
    Run { rc: out.status.code().unwrap_or(-1), stats, stderr, dead, docs: st.docs.clone(), faults: st.faults.clone(), unknown: st.unknown.clone() }
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ark-es-chaos-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ids(r: &Run) -> BTreeSet<String> {
    r.docs.keys().cloned().collect()
}

#[test]
fn es_chaos_exactly_once() {
    let dir = tmpdir("transient");
    let pcap = dir.join("syn.pcap");
    write_pcap(&pcap, SESSIONS);

    let clean = run(&dir, &pcap, Chaos::None);
    assert_eq!(clean.rc, 0, "{}", clean.stderr);
    assert_eq!(clean.stats["docs_built"], json!(SESSIONS), "{}", clean.stderr);
    assert_eq!(clean.docs.len(), SESSIONS as usize);
    assert!(clean.stats["bulks"].as_u64().unwrap() >= 8, "want several bulks: {}", clean.stats);

    let t0 = Instant::now();
    let chaos = run(&dir, &pcap, Chaos::Transient);
    eprintln!("chaos run {:.1}s faults {:?} unknown endpoints {:?}", t0.elapsed().as_secs_f64(), chaos.faults, chaos.unknown);
    assert_eq!(chaos.rc, 0, "exit code; faults {:?}\n{}", chaos.faults, chaos.stderr);
    assert!(chaos.dead.is_empty(), "dead letters: {:?}", &chaos.dead[..chaos.dead.len().min(3)]);
    // every doc exactly once: same id set as the clean run, each created once
    assert_eq!(ids(&chaos), ids(&clean), "doc set differs from the clean run");
    assert!(chaos.docs.values().all(|(_, n)| *n == 1));
    assert_eq!(chaos.docs, clean.docs, "a doc landed in a different index");
    let s = &chaos.stats;
    assert_eq!(s["docs_built"], json!(SESSIONS));
    assert_eq!(s["docs_dead_lettered"], json!(0));
    assert_eq!(s["docs_ok"].as_u64().unwrap() + s["docs_dup"].as_u64().unwrap(), u64::from(SESSIONS), "{s}");
    assert!(s["docs_dup"].as_u64().unwrap() > 0, "applied-then-lost replies must come back as 409 duplicates: {s}");
    assert!(s["retries"].as_u64().unwrap() > 0);
    for f in [
        "whole 429",
        "whole 503",
        "applied, then request timeout",
        "connection closed before reply (not applied)",
        "applied, connection closed before reply",
        "partial item failures",
        "502 from a proxy",
        "applied, garbage 200 reply",
        "read-only block 429 (ES 8)",
        "read-only block 403 (ES 7 / OpenSearch)",
        "other 503 once",
    ] {
        assert!(chaos.faults.get(f).copied().unwrap_or(0) > 0, "fault {f:?} was never injected: {:?}", chaos.faults);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn es_chaos_mapping_errors_dead_lettered() {
    let dir = tmpdir("mapping");
    let pcap = dir.join("syn.pcap");
    write_pcap(&pcap, SESSIONS);
    let clean = run(&dir, &pcap, Chaos::None);
    assert_eq!(clean.rc, 0, "{}", clean.stderr);

    let r = run(&dir, &pcap, Chaos::Mapping);
    // permanent mapping errors: exit 4, nothing silent
    assert_eq!(r.rc, 4, "exit code; faults {:?}\n{}", r.faults, r.stderr);
    assert!(r.stderr.contains("documents were dead-lettered"), "{}", r.stderr);
    let rejected = (0..SESSIONS).filter(|i| (1 + i % 1000) % 97 == 0).count();
    assert!(rejected > 0);
    assert_eq!(r.dead.len(), rejected, "dead-letter lines");
    assert_eq!(r.stats["docs_dead_lettered"], json!(rejected));
    let dead_ids: BTreeSet<String> = r.dead.iter().map(|d| d["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(dead_ids.len(), rejected, "a doc was dead-lettered twice");
    for d in &r.dead {
        assert_eq!(d["status"], json!(400), "{d}");
        assert_eq!(d["action"], json!("create"));
        assert_eq!(d["error"]["type"], json!("document_parsing_exception"));
        assert!(d["index"].as_str().unwrap().starts_with("chaos_sessions3-"));
        assert_eq!(d["body"]["destination"]["port"].as_u64().unwrap() % 97, 0, "full doc kept: {d}");
    }
    // everything else landed exactly once, and landed + dead-lettered is the clean set
    assert!(dead_ids.is_disjoint(&ids(&r)));
    let mut union = ids(&r);
    union.extend(dead_ids);
    assert_eq!(union, ids(&clean));
    assert!(r.docs.values().all(|(_, n)| *n == 1));
    let s = &r.stats;
    assert_eq!(s["docs_ok"].as_u64().unwrap() + s["docs_dup"].as_u64().unwrap() + s["docs_dead_lettered"].as_u64().unwrap(), u64::from(SESSIONS));
    let _ = std::fs::remove_dir_all(&dir);
}
