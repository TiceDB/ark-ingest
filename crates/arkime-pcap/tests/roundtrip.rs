use arkime_pcap::*;
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const KEK_ID: &str = "kek1";
const KEK: &str = "test kek passphrase";

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// (ts_sec, ts_usec, data, orig_len) - mix of tiny/medium/max sized,
/// compressible and random packets, plus one oversized (truncated) one.
fn corpus(n: usize, seed: u64) -> Vec<(u32, u32, Vec<u8>, u32)> {
    let mut r = Rng(seed);
    let mut v = Vec::new();
    for i in 0..n {
        let len = match r.next() % 10 {
            0 => 65535,
            1 => 20000 + (r.next() % 45000) as usize,
            2..=4 => 1500,
            _ => 40 + (r.next() % 400) as usize,
        };
        let len = if i == 7 { 70000 } else { len };
        let random = r.next() & 1 == 0;
        let data: Vec<u8> = (0..len).map(|j| if random { r.next() as u8 } else { (j % 7) as u8 }).collect();
        v.push((1_700_000_000 + i as u32, (i as u32 * 37) % 1_000_000, data, len as u32 + 4));
    }
    v
}

fn expected_record(p: &(u32, u32, Vec<u8>, u32)) -> Vec<u8> {
    let data = &p.2[..p.2.len().min(65535)];
    let mut r = Vec::new();
    r.extend_from_slice(&p.0.to_ne_bytes());
    r.extend_from_slice(&p.1.to_ne_bytes());
    r.extend_from_slice(&(data.len() as u32).to_ne_bytes());
    r.extend_from_slice(&p.3.to_ne_bytes());
    r.extend_from_slice(data);
    r
}

fn modes() -> Vec<(&'static str, Compression, Option<DekEncoding>)> {
    let gcm = Some(DekEncoding::Aes256Gcm);
    vec![
        ("none", Compression::None, None),
        ("zstd", Compression::ZSTD, None),
        ("gzip", Compression::GZIP, None),
        ("aes-none", Compression::None, gcm),
        ("aes-zstd", Compression::ZSTD, gcm),
        ("aes-gzip", Compression::GZIP, gcm),
        // Arkime's default simpleDEKEncoding
        ("aes-zstd-cbcdek", Compression::ZSTD, Some(DekEncoding::Aes192Cbc)),
    ]
}

fn write_file(c: Compression, enc: Option<DekEncoding>, pkts: &[(u32, u32, Vec<u8>, u32)]) -> (Vec<u8>, FileMeta, FileStats, Vec<PacketWrite>) {
    let mut o = WriterOptions::new(1, 65535);
    o.compression = c;
    if let Some(dek_encoding) = enc {
        o.encryption = Some(Encryption { kek: Kek { id: KEK_ID.into(), passphrase: KEK.into() }, dek_encoding, material: None });
    }
    let mut w = PcapWriter::new(Vec::new(), o).unwrap();
    let writes: Vec<_> = pkts.iter().map(|p| w.write_packet(p.0, p.1, &p.2, p.3).unwrap()).collect();
    let meta = w.meta().clone();
    let (buf, stats) = w.finish().unwrap();
    (buf, meta, stats, writes)
}

fn parse_pcap(b: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut off = 24;
    while off < b.len() {
        let cl = u32::from_ne_bytes(b[off + 8..off + 12].try_into().unwrap()) as usize;
        v.push(b[off..off + 16 + cl].to_vec());
        off += 16 + cl;
    }
    v
}

#[test]
fn roundtrip_all_modes() {
    let pkts = corpus(600, 0x1234_5678_9abc_def1);
    let expected: Vec<_> = pkts.iter().map(expected_record).collect();
    for (name, c, dek) in modes() {
        let enc = dek.is_some();
        let (buf, meta, stats, writes) = write_file(c, dek, &pkts);
        assert_eq!(stats.filesize, buf.len() as u64, "{name}");
        assert_eq!(stats.packets, pkts.len() as u32);
        assert_eq!(stats.packets_size, 24 + expected.iter().map(|e| e.len() as u64).sum::<u64>());
        assert!(writes[7].truncated && writes[7].caplen == 65535);
        assert_eq!(writes.iter().filter(|w| w.truncated).count(), 1);

        let r = PcapReader::new(buf.clone(), &meta, enc.then_some(KEK)).unwrap();
        let h = r.header().unwrap();
        assert_eq!(&h[0..4], &0xa1b2c3d4u32.to_ne_bytes());
        assert_eq!(u32::from_ne_bytes(h[20..24].try_into().unwrap()), 1);
        for (w, e) in writes.iter().zip(&expected) {
            assert_eq!(&r.read_packet(w.pos).unwrap(), e, "{name} pos {}", w.pos);
        }

        // Whole-file decode yields an ordinary pcap with the same records.
        let mut plain = buf.clone();
        if enc {
            plain = decrypt(&meta, &plain);
        }
        let whole = match c {
            Compression::None => plain,
            Compression::Zstd { .. } => zstd::decode_all(&plain[..]).unwrap(),
            Compression::Gzip { .. } => {
                let mut o = Vec::new();
                flate2::read::GzDecoder::new(&plain[..]).read_to_end(&mut o).unwrap();
                o
            }
        };
        assert_eq!(parse_pcap(&whole), expected, "{name} whole file");

        if let Some(bits) = meta.uncompressed_bits {
            assert_eq!(bits, 16);
            // Block layout: records start below the block size inside a block,
            // block starts only increase.
            let mut last_block = 0;
            for w in &writes {
                let (b, inb) = (w.pos >> bits, w.pos & 0xffff);
                assert!(inb < 64000 && b >= last_block);
                last_block = b;
            }
            assert!(writes.iter().map(|w| w.pos >> bits).collect::<std::collections::HashSet<_>>().len() > 10);
        }
    }
}

fn decrypt(meta: &FileMeta, data: &[u8]) -> Vec<u8> {
    use aes::cipher::{KeyIvInit, StreamCipher};
    let e = meta.encryption.as_ref().unwrap();
    let dek = arkime_pcap::crypto::unwrap_dek(KEK, e).unwrap();
    let mut iv = [0u8; 16];
    iv[..12].copy_from_slice(&hex::decode(&e.iv).unwrap());
    let mut out = data.to_vec();
    ctr::Ctr128BE::<aes::Aes256>::new(dek[..].into(), &iv.into()).apply_keystream(&mut out);
    out
}

#[test]
fn files_doc_fields() {
    let pkts = corpus(5, 7);
    let (_, meta, stats, _) = write_file(Compression::ZSTD, Some(DekEncoding::Aes256Gcm), &pkts);
    let p = FileDocParams {
        num: 42,
        name: "/data/n1-231114-00000042.arkime",
        node: "n1",
        first_sec: pkts[0].0 as u64,
        first_usec: pkts[0].1,
        locked: false,
        filesize: None,
        packet_pos_encoding: Some("gap0"),
        start_timestamp_ms: Some(1),
    };
    let d = files_doc(&p, &meta);
    let keys: Vec<_> = d.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "num",
            "name",
            "first",
            "node",
            "locked",
            "encoding",
            "iv",
            "dek",
            "kekId",
            "dekEncoding",
            "dekSalt",
            "dekIv",
            "dekTag",
            "packetPosEncoding",
            "uncompressedBits",
            "compression",
            "startTimestamp",
            "firstTimestamp"
        ]
    );
    assert_eq!(d["locked"], json!(0));
    assert_eq!(d["uncompressedBits"], json!(16));
    assert_eq!(d["encoding"], "aes-256-ctr");
    assert_eq!(d["iv"].as_str().unwrap().len(), 24);
    assert_eq!(d["dek"].as_str().unwrap().len(), 64);
    assert_eq!(d["firstTimestamp"], json!(pkts[0].0 as u64 * 1000));
    assert_eq!(meta.extension(), ".arkime");
    let u = files_close_update(&stats, 3, 4, Some(5));
    assert_eq!(
        u,
        json!({"doc": {"filesize": stats.filesize, "packetsSize": stats.packets_size, "packets": 5,
            "finishTimestamp": 5, "lastTimestamp": pkts[4].0 as u64 * 1000, "sessionsStarted": 3, "sessionsPresent": 4}})
    );
    assert_eq!(files_doc_id("n1", 42), "n1-42");

    // aes-192-cbc DEK (Arkime default): only `dek`, no dekEncoding/salt/iv/tag.
    let (_, meta, _, _) = write_file(Compression::ZSTD, Some(DekEncoding::Aes192Cbc), &pkts);
    let d = files_doc(&p, &meta);
    let o = d.as_object().unwrap();
    assert!(!o.contains_key("dekEncoding") && !o.contains_key("dekSalt") && !o.contains_key("dekTag"));
    assert_eq!(d["dek"].as_str().unwrap().len(), 96);
}

// ---------------------------------------------------------------------------
// Viewer compatibility: run the unmodified viewer/pcap.js (and db.js
// fixPacketPos) under node against files this crate wrote.

fn arkime_dir() -> PathBuf {
    std::env::var_os("ARKIME_DIR").map(PathBuf::from).unwrap_or_else(|| "/home/ubuntu/arkime".into())
}

fn node_bin() -> PathBuf {
    if let Some(n) = std::env::var_os("NODE") {
        return n.into();
    }
    let local = Path::new("/home/ubuntu/node22/bin/node");
    if local.exists() { local.into() } else { "node".into() }
}

#[test]
#[ignore = "needs node + an Arkime checkout; run with `cargo test -- --ignored viewer`"]
fn viewer_compat() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("viewer_compat");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut files = Vec::new();
    let mut session = PacketPosEncoder::new(PacketPosMode::Gap0);
    let mut session_expect: Vec<(u32, u64, String)> = Vec::new();
    for (i, (name, c, dek)) in modes().into_iter().enumerate() {
        let enc = dek.is_some();
        let num = 100 + i as u32;
        let pkts = corpus(400, 0xfeed + i as u64);
        let (buf, meta, _, writes) = write_file(c, dek, &pkts);
        let path = dir.join(format!("{name}{}", meta.extension()));
        std::fs::write(&path, &buf).unwrap();
        let mut doc = files_doc(
            &FileDocParams {
                num,
                name: path.to_str().unwrap(),
                node: "test",
                first_sec: pkts[0].0 as u64,
                first_usec: pkts[0].1,
                locked: false,
                filesize: None,
                packet_pos_encoding: Some("gap0"),
                start_timestamp_ms: None,
            },
            &meta,
        );
        if enc {
            // apiSessions.js: file.kek = Config.sectionGet('keks', file.kekId)
            doc["kek"] = json!(KEK);
        }
        let packets: Vec<Value> = writes.iter().zip(&pkts).map(|(w, p)| json!({"pos": w.pos, "hex": hex::encode(expected_record(p))})).collect();
        // One "session" spanning every file, every 3rd packet.
        for (w, p) in writes.iter().zip(&pkts).step_by(3) {
            session.push(num, w.pos).unwrap();
            session_expect.push((num, w.pos, hex::encode(expected_record(p))));
        }
        files.push(json!({"mode": name, "info": doc, "packets": packets}));
    }
    let mut expect_pos = Vec::new();
    let mut cur = 0;
    for (f, p, _) in &session_expect {
        if *f != cur {
            expect_pos.push(-(*f as i64));
            cur = *f;
        }
        expect_pos.push(*p as i64);
    }
    let packet_pos = session.finish();
    assert_eq!(decode_packet_pos(PacketPosMode::Gap0, &packet_pos), expect_pos);
    let manifest = json!({
        "arkimeDir": arkime_dir(),
        "files": files,
        "session": {"packetPos": packet_pos, "expected": expect_pos,
                    "records": session_expect.iter().map(|(f, p, h)| json!([f, p, h])).collect::<Vec<_>>()},
    });
    let mpath = dir.join("manifest.json");
    std::fs::write(&mpath, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/viewer_compat.js");
    let out = Command::new(node_bin()).arg(&script).arg(&mpath).current_dir(arkime_dir().join("viewer")).output().expect("run node");
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("{stdout}{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "viewer compat failed");
    assert!(stdout.contains("ALL OK"));
}
