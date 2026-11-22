//! Python per-session state (set_attr values, register_parser / register_parser_buf callables) survives
//! spilling and checkpoint/restore: pickled into the session record. Splitting a stream at every
//! checkpoint must give exactly the documents of the unsplit run. Unpicklable state (a lambda attribute)
//! falls back to pinning (spill) and to saving the session at the checkpoint.
#![cfg(feature = "python")]

use ark_ingest::config::Config;
use ark_ingest::db::{DocCtx, IdMode};
use ark_ingest::engine::{Engine, EngineState, VecSink};
use ark_ingest::reader::PcapReader;
use ark_ingest::shard::SesRec;
use std::sync::{Arc, Mutex};

const CORPUS: &str = "/home/ubuntu/arkime/tests/pcap";
const PLUGINS: &str = "pythontest.py;pylineproto.py;pyudpstate.py;pypresave.py;pyrobust.py;pyckpt.py";

fn records(path: &str) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let data = std::fs::read(path).ok()?;
    let mut recs = Vec::new();
    let mut o = 24;
    while o + 16 <= data.len() {
        let cl = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap()) as usize;
        if o + 16 + cl > data.len() {
            break;
        }
        recs.push(data[o..o + 16 + cl].to_vec());
        o += 16 + cl;
    }
    Some((data[..24].to_vec(), recs))
}

/// The records split into `n` pcaps of about equal record count.
fn split(hdr: &[u8], recs: &[Vec<u8>], n: usize) -> Vec<Vec<u8>> {
    let per = recs.len().div_ceil(n).max(1);
    recs.chunks(per)
        .map(|c| {
            let mut b = hdr.to_vec();
            c.iter().for_each(|r| b.extend_from_slice(r));
            b
        })
        .collect()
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
    let root = env!("CARGO_MANIFEST_DIR");
    let base = std::fs::read_to_string(format!("{root}/oracle/python/python.ini")).unwrap();
    let dir = std::env::temp_dir().join("ark-ingest-test-ckpt-python");
    let text = format!(
        "{base}\n[test]\ndisablePython=false\nplugins={PLUGINS}\npluginsDir=/home/ubuntu/arkime/tests/plugins;{root}/oracle/python/plugins;{root}/tests/python\nspillDir={}\n{extra}\n",
        dir.display()
    );
    let mut e = Engine::new(Config::from_text(&text, "test").unwrap()).unwrap();
    e.set_output(None, DocCtx::new(IdMode::Deterministic, "test", false));
    e
}

/// Process the pieces as one stream, with a checkpoint/restore into a fresh engine after each piece
/// when `ck`. Returns sorted documents and the number of sessions closed at checkpoints.
fn run(files: &[Vec<u8>], ck: bool, extra: &str) -> (Vec<String>, u64) {
    let mut e = engine(extra);
    let mut sink = VecSink::default();
    let mut closed = 0;
    for (i, f) in files.iter().enumerate() {
        e.add_provenance(*blake3::hash(f).as_bytes());
        let mut r = PcapReader::new(Box::new(std::io::Cursor::new(f.clone())));
        e.stream(&mut r, i as u32, &mut sink);
        if ck && i + 1 < files.len() {
            let parts: Arc<Mutex<Vec<SesRec>>> = Arc::default();
            let p2 = parts.clone();
            let (st, info) = e
                .ckpt_export(&mut sink, move |_k| {
                    let p = p2.clone();
                    Box::new(move |r| {
                        p.lock().unwrap().push(r);
                        Ok(())
                    })
                })
                .unwrap();
            closed += info.closed_unspillable;
            let st: EngineState = postcard::from_bytes(&postcard::to_stdvec(&st).unwrap()).unwrap();
            let recs = std::mem::take(&mut *parts.lock().unwrap());
            // records go through bytes, as in a checkpoint file
            let recs: Vec<SesRec> = recs.iter().map(|r| postcard::from_bytes(&postcard::to_stdvec(r).unwrap()).unwrap()).collect();
            drop(e);
            e = engine(extra);
            e.ckpt_restore(&mut sink, &st);
            let mut it = recs.into_iter().map(Ok);
            e.ckpt_import_sessions(&mut sink, &mut it).unwrap();
        }
    }
    e.finish(&mut sink);
    let mut v: Vec<String> = sink.0.iter().map(|d| mask(&String::from_utf8_lossy(&d.body))).collect();
    v.sort();
    (v, closed)
}

#[test]
fn python_state_survives_checkpoints_and_spill() {
    let pcaps = [
        "dns-udp",
        "nbns",
        "SNMPv2c_get_requests",
        "wireshark-dhcpv6",
        "http-301-get",
        "http-content-gzip",
        "smtp-data-250",
        "pop3-tag",
        "ftp",
        "aerospike",
        "v6-http",
    ];
    let mut carried = 0;
    for name in pcaps {
        let Some((h, recs)) = records(&format!("{CORPUS}/{name}.pcap")) else {
            eprintln!("skipping {name}: not found");
            continue;
        };
        let files = split(&h, &recs, 4.min(recs.len()));
        let (base, _) = run(&files, false, "");
        assert!(!base.is_empty(), "{name}");
        let (ck, closed) = run(&files, true, "");
        assert_eq!(closed, 0, "{name}: Python sessions closed at a checkpoint");
        assert_eq!(base, ck, "{name}: documents differ after checkpoint/restore");
        let (sp, _) = run(&files, true, "spillForce=true");
        assert_eq!(base, sp, "{name}: documents differ with spillForce + checkpoints");
        carried += base.iter().filter(|d| d.contains("\"pyudp\"") || d.contains("\"pyline\"") || d.contains("\"python\"")).count();
    }
    assert!(carried > 0, "no Python-annotated documents");

    // unpicklable attribute: pinned while spilling, saved (closed) at the checkpoint
    let Some((h, recs)) = records(&format!("{CORPUS}/dns-tcp.pcap")) else { return };
    let files = split(&h, &recs, 3);
    let (_, closed) = run(&files, true, "");
    assert!(closed > 0, "the lambda attribute must force a close at the checkpoint");
    let mut e = engine("spillForce=true");
    let mut sink = VecSink::default();
    let mut r = PcapReader::new(Box::new(std::io::Cursor::new(std::fs::read(format!("{CORPUS}/dns-tcp.pcap")).unwrap())));
    e.stream(&mut r, 0, &mut sink);
    assert!(e.shard_totals().unspillable_total > 0, "unpicklable session must be counted as unspillable");
    e.finish(&mut sink);
    assert!(sink.0.iter().any(|d| String::from_utf8_lossy(&d.body).contains("pyckpt-unpicklable")));
}
