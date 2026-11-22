//! Rewrite pcap storage (src/writer.rs): packets read back from the rewritten files by the
//! session's packetPos/fileId equal the input records; caplen > 65535 is cut and tagged;
//! pcapng with two linktypes gives two files; auto keeps classic pcap in place; localPcapIndex +
//! simpleShortHeader over two round-robin pcapDirs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ark_ingest::config::Config;
use ark_ingest::db::{DocCtx, IdMode};
use ark_ingest::engine::{Engine, VecSink};
use ark_ingest::esout::FilesTable;
use ark_ingest::writer::{ClosedFile, Storage, sniff_input};
use arkime_pcap::{FileMeta, PcapReader as PosReader};

const PCAPS: &str = "/home/ubuntu/arkime/tests/pcap";

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// Classic pcap from (ts, data, orig_len) records.
fn pcap(lt: u32, recs: &[(u32, Vec<u8>, u32)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&le32(0xa1b2c3d4));
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&le32(262144));
    b.extend_from_slice(&le32(lt));
    for (ts, d, ol) in recs {
        for v in [*ts, 0, d.len() as u32, *ol] {
            b.extend_from_slice(&le32(v));
        }
        b.extend_from_slice(d);
    }
    b
}

/// Ethernet/IPv4/UDP 10.0.0.1:1000 -> 10.0.0.2:2000 with `n` payload bytes.
fn udp(n: usize) -> Vec<u8> {
    let mut p = vec![0u8; 42 + n];
    p[0..6].copy_from_slice(&[0, 1, 2, 3, 4, 5]);
    p[6..12].copy_from_slice(&[0, 1, 2, 3, 4, 6]);
    p[12] = 8;
    p[14] = 0x45;
    // > 64 KiB records (TSO/GRO captures) carry an IP length that does not cover the capture
    let ipn = if n > 0xffff { 100 } else { n };
    let tl = (28 + ipn) as u16;
    p[16..18].copy_from_slice(&tl.to_be_bytes());
    p[22] = 64;
    p[23] = 17;
    p[26..30].copy_from_slice(&[10, 0, 0, 1]);
    p[30..34].copy_from_slice(&[10, 0, 0, 2]);
    p[34..36].copy_from_slice(&1000u16.to_be_bytes());
    p[36..38].copy_from_slice(&2000u16.to_be_bytes());
    let ul = (8 + ipn) as u16;
    p[38..40].copy_from_slice(&ul.to_be_bytes());
    for (i, b) in p[42..].iter_mut().enumerate() {
        *b = (i * 7) as u8;
    }
    p
}

/// Every record (raw 16 byte header + data) of a classic pcap / the EPBs of a pcapng, as
/// (ts_sec, data, orig_len).
fn records(path: &str) -> Vec<(u32, Vec<u8>, u32)> {
    let mut r = ark_ingest::reader::PcapReader::open(path).unwrap();
    r.keep_oversize = true;
    let mut v = Vec::new();
    while let Some(x) = r.next_record() {
        v.push((x.ts_sec as u32, x.data, x.orig_len));
    }
    v
}

struct Run {
    docs: Vec<serde_json::Value>,
    closed: Vec<ClosedFile>,
    metas: HashMap<u32, FileMeta>,
}

fn run(dir: &std::path::Path, method: &str, extra: &str, inputs: &[String]) -> Run {
    let base = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
    let text = format!("{base}\npcapDir={}\npcapWriteMethod={method}\n{extra}\n", dir.display());
    let cfg = Config::from_text(&text, "rw").unwrap();
    let table = Arc::new(Mutex::new(FilesTable::default()));
    let st = Storage::new(&cfg, table.clone(), None).unwrap();
    st.set_write_files(true);
    let mut e = Engine::new(cfg).unwrap();
    e.keep_oversize = st.keeps_oversize();
    let st2 = st.clone();
    let wf: ark_ingest::engine::WriterFactory = Arc::new(move || Box::new(st2.clone()));
    let mut ctx = DocCtx::new(IdMode::Deterministic, "rw", true);
    ctx.packet_pos_hook = st.packet_pos_hook();
    e.set_output(Some(wf), ctx);
    for _ in inputs {
        e.add_provenance([7u8; 32]);
    }
    let mut sink = VecSink::default();
    for (i, f) in inputs.iter().enumerate() {
        {
            let mut t = table.lock().unwrap();
            t.files.resize(i + 1, Default::default());
            t.files[i].name = f.clone();
        }
        st.set_input(i as u32, sniff_input(f));
        e.file(f, i as u32, &mut sink).unwrap();
        e.sync(&mut sink);
        st.finish_input(i as u32).unwrap();
    }
    e.finish(&mut sink);
    st.finish().unwrap();
    let docs = sink.0.iter().map(|d| serde_json::from_slice(&d.body).unwrap()).collect();
    let closed = st.closed();
    let mut metas = HashMap::new();
    for c in &closed {
        metas.insert(c.num, meta_of(&c.name, &text));
    }
    Run { docs, closed, metas }
}

fn meta_of(name: &str, _cfg: &str) -> FileMeta {
    let compression = if name.ends_with(".zst") {
        Some("zstd")
    } else if name.ends_with(".gz") {
        Some("gzip")
    } else {
        None
    };
    FileMeta { compression, uncompressed_bits: compression.map(|_| 16), encryption: None, short_header: name.ends_with(".arkime") }
}

/// (fileNum, pos) for every packet of a session doc (gapPacketPos=false in compare.ini).
fn positions(d: &serde_json::Value) -> Vec<(u32, u64)> {
    let mut cur = 0u32;
    let mut v = Vec::new();
    for p in d["packetPos"].as_array().unwrap() {
        let p = p.as_i64().unwrap();
        if p < 0 {
            cur = (-p) as u32;
        } else {
            v.push((cur, p as u64));
        }
    }
    v
}

fn read_back(r: &Run, num: u32, pos: u64) -> Vec<u8> {
    let c = r.closed.iter().find(|c| c.num == num).expect("closed file");
    let rd = PosReader::new(std::fs::read(&c.name).unwrap(), &r.metas[&num], None).unwrap();
    rd.read_packet(pos).unwrap()
}

#[test]
fn oversize_truncated_and_tagged() {
    let dir = std::env::temp_dir().join(format!("ark-rw-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let recs = vec![(100, udp(100), 142), (101, udp(70000), 70042), (102, udp(200), 242)];
    let input = dir.join("big.pcap");
    std::fs::write(&input, pcap(1, &recs)).unwrap();
    let inputs = vec![input.to_string_lossy().into_owned()];

    for method in ["auto", "rewrite"] {
        let out = dir.join(method);
        let r = run(&out, method, "", &inputs);
        assert_eq!(r.docs.len(), 1, "{method}");
        let d = &r.docs[0];
        assert_eq!(d["network"]["packets"], 3);
        let tags: Vec<_> = d["tags"].as_array().map(|a| a.iter().filter_map(|t| t.as_str()).collect()).unwrap_or_default();
        assert!(tags.contains(&"pcap-truncated-for-viewer"), "{method} {tags:?}");
        let pos = positions(d);
        assert_eq!(pos.len(), 3);
        for (i, (num, p)) in pos.iter().enumerate() {
            let rec = if method == "auto" && i == 0 {
                // auto: before the oversize record the input stays in place
                assert!(!r.closed.iter().any(|c| c.num == *num));
                assert_eq!(*p, 24);
                continue;
            } else {
                read_back(&r, *num, *p)
            };
            let data = &recs[i].1[..recs[i].1.len().min(65535)];
            assert_eq!(&rec[16..], data, "{method} packet {i}");
            assert_eq!(u32::from_ne_bytes(rec[8..12].try_into().unwrap()), data.len() as u32);
            assert_eq!(u32::from_ne_bytes(rec[12..16].try_into().unwrap()), recs[i].2);
        }
        assert_eq!(r.closed.len(), 1);
        assert!(r.closed[0].name.contains("/rw/rw-") && r.closed[0].name.ends_with(".pcap.zst"), "{}", r.closed[0].name);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pcapng_two_linktypes_and_zst_input() {
    let (adb, nflog, http) = (format!("{PCAPS}/adb.pcap"), format!("{PCAPS}/nflog.pcap"), format!("{PCAPS}/http-no-length.pcap"));
    if !std::path::Path::new(&adb).exists() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("ark-rw-ng-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ng = dir.join("adb-nflog.pcapng");
    let st = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/e2e/mkpcapng.py"))
        .args([ng.to_str().unwrap(), &adb, &nflog])
        .status()
        .unwrap();
    assert!(st.success());
    let zst = dir.join("http.pcap.zst");
    std::fs::write(&zst, zstd::encode_all(&std::fs::read(&http).unwrap()[..], 3).unwrap()).unwrap();
    let inputs = vec![ng.to_string_lossy().into_owned(), zst.to_string_lossy().into_owned(), http.clone()];

    let r = run(&dir.join("out"), "auto", "simpleCompression=gzip", &inputs);
    // pcapng -> 2 files (one per linktype), zst -> 1 file, classic pcap in place.
    let per_input: Vec<usize> = (0..3).map(|i| r.closed.iter().filter(|c| c.input_idx == i).count()).collect();
    assert_eq!(per_input, [2, 1, 0]);
    let mut all = records(&adb);
    all.extend(records(&nflog));
    all.extend(records(&http));
    let mut checked = 0;
    for d in &r.docs {
        for (num, p) in positions(d) {
            if !r.closed.iter().any(|c| c.num == num) {
                continue; // in-place input
            }
            let rec = read_back(&r, num, p);
            assert!(all.iter().any(|(ts, data, ol)| rec[16..] == data[..]
                && u32::from_ne_bytes(rec[0..4].try_into().unwrap()) == *ts
                && u32::from_ne_bytes(rec[12..16].try_into().unwrap()) == *ol));
            checked += 1;
        }
    }
    assert!(checked > 10, "{checked}");
    // Linktype header of the two pcapng outputs.
    let mut lts: Vec<u32> = r
        .closed
        .iter()
        .filter(|c| c.input_idx == 0)
        .map(|c| {
            let rd = PosReader::new(std::fs::read(&c.name).unwrap(), &r.metas[&c.num], None).unwrap();
            u32::from_ne_bytes(rd.header().unwrap()[20..24].try_into().unwrap())
        })
        .collect();
    lts.sort();
    assert_eq!(lts, [228, 239]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_index_short_header_round_robin() {
    let dir = std::env::temp_dir().join(format!("ark-rw-li-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut inputs = Vec::new();
    let mut all = Vec::new();
    for k in 0..3u32 {
        let recs: Vec<_> = (0..40u32).map(|i| (1_700_000_000 + k * 100_000 + i, udp(50 + (i as usize * 37) % 900), 0)).collect();
        let recs: Vec<_> = recs.into_iter().map(|(t, d, _)| (t, d.clone(), d.len() as u32)).collect();
        let f = dir.join(format!("in{k}.pcap"));
        std::fs::write(&f, pcap(1, &recs)).unwrap();
        inputs.push(f.to_string_lossy().into_owned());
        all.extend(recs);
    }
    let dirs = format!("{};{}", dir.join("a").display(), dir.join("b").display());
    let r = run(std::path::Path::new(&dirs), "rewrite", "localPcapIndex=true\nsimpleShortHeader=true\nsimpleCompression=none", &inputs);
    let names: Vec<&str> = r.closed.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names.len(), 3);
    assert!(names[0].contains("/a/rw/") && names[1].contains("/b/rw/") && names[2].contains("/a/rw/"), "{names:?}");
    assert!(names.iter().all(|n| n.ends_with(".arkime")));
    let mut checked = 0;
    for d in &r.docs {
        let pp: Vec<i64> = d["packetPos"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
        assert_eq!(pp.len() % 3, 0, "{pp:?}");
        let mut n = 0;
        for t in pp.chunks(3) {
            let num = (-t[0]) as u32;
            let idx = std::fs::read(dir.join("a/rw").join(format!("rw-{num}.index"))).unwrap();
            for pos in arkime_pcap::decode_local_index(&idx[t[1] as usize..(t[1] + t[2]) as usize]) {
                let rec = read_back(&r, num, pos);
                let ts = u32::from_ne_bytes(rec[0..4].try_into().unwrap());
                assert!(all.iter().any(|(t, data, _)| *t == ts && rec[16..] == data[..]));
                n += 1;
            }
        }
        assert_eq!(n, d["network"]["packets"].as_u64().unwrap());
        checked += n;
    }
    assert_eq!(checked, 120);
    let _ = std::fs::remove_dir_all(&dir);
}
