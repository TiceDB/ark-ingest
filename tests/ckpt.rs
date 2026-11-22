//! Stream checkpoints (PLAN §4.6.4): exporting the whole engine state after any file and restoring it
//! into a fresh engine (also with a different shard count) must not change any document.

use ark_ingest::config::Config;
use ark_ingest::db::{DocCtx, IdMode};
use ark_ingest::engine::{Engine, EngineState, VecSink};
use ark_ingest::reader::PcapReader;
use ark_ingest::shard::SesRec;
use std::sync::{Arc, Mutex};

/// Records of a classic pcap: (header, records).
fn records(path: &str, max_bytes: usize) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let data = std::fs::read(path).ok()?;
    let hdr = data[..24].to_vec();
    let mut recs = Vec::new();
    let mut o = 24;
    while o + 16 <= data.len() && o < max_bytes {
        let cl = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap()) as usize;
        if o + 16 + cl > data.len() {
            break;
        }
        recs.push(data[o..o + 16 + cl].to_vec());
        o += 16 + cl;
    }
    Some((hdr, recs))
}

fn chunks(hdr: &[u8], recs: &[Vec<u8>], cuts: &[usize]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut prev = 0;
    for &c in cuts.iter().chain(std::iter::once(&recs.len())) {
        let mut b = hdr.to_vec();
        for r in &recs[prev..c] {
            b.extend_from_slice(r);
        }
        out.push(b);
        prev = c;
    }
    out
}

fn mask(s: &str) -> String {
    match s.find("\"@timestamp\":") {
        Some(i) => {
            let j = i + "\"@timestamp\":".len();
            let k = s[j..].find(|c: char| !c.is_ascii_digit()).map_or(s.len(), |x| j + x);
            format!("{}0{}", &s[..j], &s[k..])
        }
        None => s.to_string(),
    }
}

fn engine(extra: &str) -> Engine {
    let base = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
    let dir = std::env::temp_dir().join("ark-ingest-test-ckpt");
    let text = format!("{base}\n[test]\n{extra}\nspillDir={}\n", dir.display());
    let mut e = Engine::new(Config::from_text(&text, "test").unwrap()).unwrap();
    e.set_output(None, DocCtx::new(IdMode::Deterministic, "test", false));
    e
}

fn feed(e: &mut Engine, b: &[u8], idx: u32, sink: &mut VecSink) {
    e.add_provenance(*blake3::hash(b).as_bytes());
    let mut r = PcapReader::new(Box::new(std::io::Cursor::new(b.to_vec())));
    e.stream(&mut r, idx, sink);
}

/// Process `files` with a checkpoint/restore cycle into a new engine after every file in `ck_after`.
fn run(files: &[Vec<u8>], ck_after: &[usize], extras: &[&str]) -> Vec<String> {
    let mut k = 0;
    let mut e = engine(extras[0]);
    let mut sink = VecSink::default();
    for (i, f) in files.iter().enumerate() {
        feed(&mut e, f, i as u32, &mut sink);
        if ck_after.contains(&i) {
            let parts: Arc<Mutex<Vec<SesRec>>> = Arc::default();
            let p2 = parts.clone();
            let (st, _info) = e
                .ckpt_export(&mut sink, move |_k| {
                    let p = p2.clone();
                    Box::new(move |r| {
                        p.lock().unwrap().push(r);
                        Ok(())
                    })
                })
                .unwrap();
            // round trip through serialisation like the worker does
            let st: EngineState = postcard::from_bytes(&postcard::to_stdvec(&st).unwrap()).unwrap();
            drop(e);
            k += 1;
            e = engine(extras[k % extras.len()]);
            e.ckpt_restore(&mut sink, &st);
            let recs = std::mem::take(&mut *parts.lock().unwrap());
            let mut it = recs.into_iter().map(Ok);
            e.ckpt_import_sessions(&mut sink, &mut it).unwrap();
        }
    }
    e.finish(&mut sink);
    let mut v: Vec<String> = sink.0.iter().map(|d| mask(&String::from_utf8_lossy(&d.body))).collect();
    v.sort();
    v
}

fn inputs() -> Vec<(String, Vec<Vec<u8>>)> {
    let mut out = vec![];
    if let Some((h, r)) = records("/home/ubuntu/bench-data/mixed.pcap", 12 << 20) {
        let n = r.len();
        out.push(("mixed12M".into(), chunks(&h, &r, &[n / 5, n / 3, n / 2 + 7, (n * 4) / 5])));
    }
    for name in ["long-session", "http-content-gzip", "smtp-starttls", "bt-tcp", "dns-tcp", "sctp-www"] {
        if let Some((h, r)) = records(&format!("/home/ubuntu/arkime/tests/pcap/{name}.pcap"), usize::MAX) {
            let n = r.len();
            if n >= 4 {
                out.push((name.into(), chunks(&h, &r, &[n / 3, n / 2, (2 * n) / 3])));
            }
        }
    }
    out
}

#[test]
fn checkpoint_restore_is_transparent() {
    let only = std::env::var("CKPT_ONLY").ok();
    let modes: Vec<Vec<&str>> = match std::env::var("CKPT_MODES") {
        Ok(m) => vec![m.split(',').map(|x| &*x.to_string().leak()).collect()],
        Err(_) => vec![
            vec!["packetThreads=1"],
            // maxStreams counts per shard: keep it out of reach when the shard count changes
            vec![
                "timeoutMode=exact\npacketThreads=1\nmaxStreams=10000000",
                "timeoutMode=exact\npacketThreads=2\nmaxStreams=10000000",
                "timeoutMode=exact\npacketThreads=3\nmaxStreams=10000000",
            ],
            // arkime-strict == one packet thread, so checkpoints may move between them
            vec![
                "timeoutMode=arkime-strict\npacketThreads=2\nspillForce=true",
                "packetThreads=1",
                "timeoutMode=arkime-strict\npacketThreads=3",
                "timeoutMode=arkime-strict\npacketThreads=2\nspillForce=true",
            ],
        ],
    };
    for (name, files) in inputs() {
        if only.as_ref().is_some_and(|o| *o != name) {
            continue;
        }
        let all: Vec<usize> = (0..files.len() - 1).collect();
        for extras in modes.iter() {
            let extras: Vec<String> = extras.iter().map(|x| x.replace("\\n", "\n")).collect();
            let extras: Vec<&str> = extras.iter().map(|x| x.as_str()).collect();
            let base = run(&files, &[], &extras);
            assert!(!base.is_empty());
            let ck = run(&files, &all, &extras);
            if base != ck {
                let a: std::collections::BTreeSet<_> = base.iter().collect();
                let b: std::collections::BTreeSet<_> = ck.iter().collect();
                for x in a.difference(&b).take(3) {
                    eprintln!("ONLY BASE: {x}");
                }
                for x in b.difference(&a).take(3) {
                    eprintln!("ONLY CK: {x}");
                }
            }
            assert_eq!(base.len(), ck.len(), "{name} {extras:?}: doc count");
            assert!(base == ck, "{name} {extras:?}: documents differ after checkpoint/restore");
        }
    }
}
