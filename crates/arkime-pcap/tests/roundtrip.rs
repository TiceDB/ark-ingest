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

/// The record as read back (short header: orig_len = caplen, like the viewer reconstructs it).
fn expected_record_m(p: &(u32, u32, Vec<u8>, u32), short: bool) -> Vec<u8> {
    let data = &p.2[..p.2.len().min(65535)];
    let mut r = Vec::new();
    r.extend_from_slice(&p.0.to_ne_bytes());
    r.extend_from_slice(&p.1.to_ne_bytes());
    r.extend_from_slice(&(data.len() as u32).to_ne_bytes());
    r.extend_from_slice(&(if short { data.len() as u32 } else { p.3 }).to_ne_bytes());
    r.extend_from_slice(data);
    r
}

#[derive(Clone, Copy)]
struct Mode {
    name: &'static str,
    c: Compression,
    dek: Option<DekEncoding>,
    cipher: DataCipher,
    short: bool,
    /// Interrupt the writer at several points (snapshot, truncate, resume).
    resume: bool,
}

fn modes() -> Vec<Mode> {
    let gcm = Some(DekEncoding::Aes256Gcm);
    let cbc = Some(DekEncoding::Aes192Cbc);
    let m = |name, c, dek, cipher, short| Mode { name, c, dek, cipher, short, resume: false };
    let r = |name, c, dek, cipher, short| Mode { name, c, dek, cipher, short, resume: true };
    let (aes, xor) = (DataCipher::Aes256Ctr, DataCipher::Xor2048);
    vec![
        m("none", Compression::None, None, aes, false),
        m("zstd", Compression::ZSTD, None, aes, false),
        m("gzip", Compression::GZIP, None, aes, false),
        m("aes-none", Compression::None, gcm, aes, false),
        m("aes-zstd", Compression::ZSTD, gcm, aes, false),
        m("aes-gzip", Compression::GZIP, gcm, aes, false),
        // Arkime's default simpleDEKEncoding
        m("aes-zstd-cbcdek", Compression::ZSTD, cbc, aes, false),
        m("xor-none", Compression::None, cbc, xor, false),
        m("xor-zstd", Compression::ZSTD, gcm, xor, false),
        m("short-none", Compression::None, None, aes, true),
        m("short-zstd", Compression::ZSTD, None, aes, true),
        m("short-xor-gzip", Compression::GZIP, cbc, xor, true),
        m("short-aes-none", Compression::None, gcm, aes, true),
        // files continued from mid-file checkpoints
        r("gzip-resumed", Compression::GZIP, None, aes, false),
        r("aes-gzip-resumed", Compression::Gzip { level: 6 }, gcm, aes, false),
        r("short-xor-gzip-resumed", Compression::GZIP, cbc, xor, true),
        r("zstd-resumed", Compression::ZSTD, None, aes, false),
    ]
}

fn write_file(c: Compression, enc: Option<DekEncoding>, pkts: &[(u32, u32, Vec<u8>, u32)]) -> (Vec<u8>, FileMeta, FileStats, Vec<PacketWrite>) {
    write_file_m(Mode { name: "", c, dek: enc, cipher: DataCipher::Aes256Ctr, short: false, resume: false }, pkts)
}

fn write_file_m(md: Mode, pkts: &[(u32, u32, Vec<u8>, u32)]) -> (Vec<u8>, FileMeta, FileStats, Vec<PacketWrite>) {
    let o = mode_options(md, pkts, None);
    if md.resume {
        // checkpoint after packet 0 (open block: header block closed), then every 37 packets
        let at: Vec<usize> = (0..pkts.len()).filter(|i| i % 37 == 0).collect();
        return write_resumed(o, pkts, &at);
    }
    let mut w = PcapWriter::new(Vec::new(), o).unwrap();
    let writes: Vec<_> = pkts.iter().map(|p| w.write_packet(p.0, p.1, &p.2, p.3).unwrap()).collect();
    let meta = w.meta().clone();
    let (buf, stats) = w.finish().unwrap();
    (buf, meta, stats, writes)
}

/// Write `pkts`, and before each packet index in `at` snapshot the writer, throw it away (crash),
/// truncate the output to the durable length (bytes after it: garbage) and resume.
fn write_resumed(o: WriterOptions, pkts: &[(u32, u32, Vec<u8>, u32)], at: &[usize]) -> (Vec<u8>, FileMeta, FileStats, Vec<PacketWrite>) {
    let mut w = PcapWriter::new(Vec::new(), o.clone()).unwrap();
    w.set_resumable(true);
    let mut writes = Vec::new();
    for (i, p) in pkts.iter().enumerate() {
        if at.contains(&i) {
            let st = w.snapshot().unwrap();
            let mut buf = std::mem::take(w.get_mut());
            drop(w);
            assert!(buf.len() as u64 >= st.durable);
            buf.truncate(st.durable as usize);
            w = PcapWriter::resume(buf, o.clone(), &st).unwrap();
        }
        writes.push(w.write_packet(p.0, p.1, &p.2, p.3).unwrap());
    }
    let meta = w.meta().clone();
    let (buf, stats) = w.finish().unwrap();
    (buf, meta, stats, writes)
}

fn mode_options(md: Mode, pkts: &[(u32, u32, Vec<u8>, u32)], material: Option<KeyMaterial>) -> WriterOptions {
    let mut o = WriterOptions::new(1, 65535);
    o.compression = md.c;
    if md.short {
        o.short_header = Some(pkts[0].0);
    }
    if let Some(dek_encoding) = md.dek {
        o.encryption = Some(Encryption { kek: Kek { id: KEK_ID.into(), passphrase: KEK.into() }, dek_encoding, cipher: md.cipher, material });
    }
    o
}

/// A writer continued from snapshots (taken anywhere between packets, any number of times) writes
/// the same bytes as an uninterrupted one: every compression, gzip levels, encryption, short header.
#[test]
fn resume_byte_identical() {
    let pkts = corpus(160, 0xabcd_ef01);
    let fixed = KeyMaterial { dek: [7; 32], iv: [3; 12], dek_salt: [5; 16], dek_iv: [9; 12], xor_dek: (0..=255).collect() };
    let gcm = Some(DekEncoding::Aes256Gcm);
    let (aes, xor) = (DataCipher::Aes256Ctr, DataCipher::Xor2048);
    let m = |c, dek, cipher, short| Mode { name: "", c, dek, cipher, short, resume: false };
    let mut cases = vec![];
    for level in [1, 3, 4, 6, 9] {
        cases.push(m(Compression::Gzip { level }, None, aes, false));
    }
    cases.extend([
        m(Compression::GZIP, gcm, aes, false),
        m(Compression::GZIP, gcm, xor, true),
        m(Compression::ZSTD, None, aes, false),
        m(Compression::ZSTD, gcm, aes, true),
        m(Compression::None, gcm, xor, false),
    ]);
    for md in cases {
        for block_size in [8191, 64000] {
            let mut o = mode_options(md, &pkts, md.dek.map(|_| fixed.clone()));
            o.block_size = block_size;
            let mut w = PcapWriter::new(Vec::new(), o.clone()).unwrap();
            let want_writes: Vec<_> = pkts.iter().map(|p| w.write_packet(p.0, p.1, &p.2, p.3).unwrap()).collect();
            let (want, want_stats) = w.finish().unwrap();
            // crashes before every 4th packet (two phases), and a few sparse ones (several per block)
            // (encrypted: sparse only, every resume unwraps the DEK with PBKDF2)
            let mut ats = vec![vec![0, 1, 2, 50, 51, 117, 159]];
            if md.dek.is_none() {
                ats.push((0..pkts.len()).step_by(4).collect());
                ats.push((3..pkts.len()).step_by(4).collect());
            }
            for at in ats {
                let (got, _, stats, writes) = write_resumed(o.clone(), &pkts, &at);
                assert_eq!(stats, want_stats, "{:?} bs {block_size}", md.c);
                assert_eq!(writes, want_writes, "{:?} bs {block_size}", md.c);
                assert!(got == want, "{:?} bs {block_size}: resumed file differs ({} vs {} bytes)", md.c, got.len(), want.len());
            }
        }
    }
}

fn parse_pcap(b: &[u8]) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    let mut off = 24;
    let short = b[0..4] == 0xa1b2c3d5u32.to_le_bytes();
    let base = u32::from_le_bytes(b[8..12].try_into().unwrap());
    while off < b.len() {
        if short {
            let cl = u16::from_le_bytes(b[off..off + 2].try_into().unwrap()) as usize;
            let t = u32::from_le_bytes(b[off + 2..off + 6].try_into().unwrap());
            let mut r = Vec::new();
            for x in [(t >> 20) + base, t & 0xfffff, cl as u32, cl as u32] {
                r.extend_from_slice(&x.to_le_bytes());
            }
            r.extend_from_slice(&b[off + 6..off + 6 + cl]);
            v.push(r);
            off += 6 + cl;
            continue;
        }
        let cl = u32::from_ne_bytes(b[off + 8..off + 12].try_into().unwrap()) as usize;
        v.push(b[off..off + 16 + cl].to_vec());
        off += 16 + cl;
    }
    v
}

#[test]
fn roundtrip_all_modes() {
    let pkts = corpus(600, 0x1234_5678_9abc_def1);
    for md in modes() {
        let (name, c) = (md.name, md.c);
        let expected: Vec<_> = pkts.iter().map(|p| expected_record_m(p, md.short)).collect();
        let enc = md.dek.is_some();
        let (buf, meta, stats, writes) = write_file_m(md, &pkts);
        assert_eq!(stats.filesize, buf.len() as u64, "{name}");
        assert_eq!(stats.packets, pkts.len() as u32);
        let hdr_shrink = if md.short { 10 } else { 0 };
        assert_eq!(stats.packets_size, 24 + expected.iter().map(|e| e.len() as u64 - hdr_shrink).sum::<u64>());
        assert_eq!(meta.short_header, md.short);
        if md.short || enc {
            assert_eq!(meta.extension(), ".arkime");
        }
        assert!(writes[7].truncated && writes[7].caplen == 65535);
        assert_eq!(writes.iter().filter(|w| w.truncated).count(), 1);

        let r = PcapReader::new(buf.clone(), &meta, enc.then_some(KEK)).unwrap();
        let h = r.header().unwrap();
        assert_eq!(&h[0..4], &(if md.short { 0xa1b2c3d5u32 } else { 0xa1b2c3d4u32 }).to_ne_bytes());
        if md.short {
            assert_eq!(u32::from_ne_bytes(h[8..12].try_into().unwrap()), pkts[0].0 - 60);
        }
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
    if e.encoding == "xor-2048" {
        assert_eq!(dek.len(), 256);
        return data.iter().enumerate().map(|(i, b)| b ^ dek[i % 256]).collect();
    }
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
        index_filename: None,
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

    // xor-2048 (writer-simple order: encoding, dek, kekId, dek*, packetPosEncoding, uncompressedBits,
    // compression, indexFilename) with localPcapIndex; no `iv`.
    let md = Mode { name: "x", c: Compression::GZIP, dek: Some(DekEncoding::Aes256Gcm), cipher: DataCipher::Xor2048, short: false, resume: false };
    let (_, meta, _, _) = write_file_m(md, &pkts);
    let p2 = FileDocParams { packet_pos_encoding: Some("localIndex"), index_filename: Some("/data/n1-42.index"), ..p.clone() };
    let d = files_doc(&p2, &meta);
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
            "dek",
            "kekId",
            "dekEncoding",
            "dekSalt",
            "dekIv",
            "dekTag",
            "packetPosEncoding",
            "uncompressedBits",
            "compression",
            "indexFilename",
            "startTimestamp",
            "firstTimestamp"
        ]
    );
    assert_eq!(d["encoding"], "xor-2048");
    assert_eq!(d["dek"].as_str().unwrap().len(), 512);
    let md = Mode { dek: Some(DekEncoding::Aes192Cbc), ..md };
    let (_, meta, _, _) = write_file_m(md, &pkts);
    assert_eq!(files_doc(&p, &meta)["dek"].as_str().unwrap().len(), 544);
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
    // localIndex sessions: (file, pos, record hex) per session
    let mut idx_sessions: Vec<Vec<(u32, u64, String)>> = vec![Vec::new(), Vec::new()];
    for (i, md) in modes().into_iter().enumerate() {
        let (name, enc) = (md.name, md.dek.is_some());
        let num = 100 + i as u32;
        let mut pkts = corpus(400, 0xfeed + i as u64);
        if md.cipher == DataCipher::Xor2048 && md.c != Compression::None {
            // viewer/pcap.js caches decompressed blocks by their 256-aligned (xor) start offset, so
            // two compressed blocks starting within the same 256 bytes collide and the second one is
            // read from the first one's data (Arkime's own files too). Highly compressible blocks are
            // that small; keep every payload incompressible so blocks are >= 64000 bytes on disk.
            let mut r = 0x9e37_79b9_7f4a_7c15u64 ^ i as u64;
            for p in &mut pkts {
                for b in p.2.iter_mut() {
                    r ^= r << 13;
                    r ^= r >> 7;
                    r ^= r << 17;
                    *b = r as u8;
                }
            }
        }
        let (buf, meta, _, writes) = write_file_m(md, &pkts);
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
                index_filename: None,
            },
            &meta,
        );
        if enc {
            // apiSessions.js: file.kek = Config.sectionGet('keks', file.kekId)
            doc["kek"] = json!(KEK);
        }
        let rec = |p| hex::encode(expected_record_m(p, md.short));
        let packets: Vec<Value> = writes.iter().zip(&pkts).map(|(w, p)| json!({"pos": w.pos, "hex": rec(p)})).collect();
        // One "session" spanning every file, every 3rd packet.
        for (w, p) in writes.iter().zip(&pkts).step_by(3) {
            session.push(num, w.pos).unwrap();
            session_expect.push((num, w.pos, rec(p)));
        }
        // Two localIndex sessions interleaving their appends to the same index files.
        for (w, p) in writes.iter().zip(&pkts).skip(1).step_by(5) {
            idx_sessions[0].push((num, w.pos, rec(p)));
        }
        for (w, p) in writes.iter().zip(&pkts).skip(2).step_by(7) {
            idx_sessions[1].push((num, w.pos, rec(p)));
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
    // localPcapIndex: append each session's runs to <dir>/test-<num>.index, store triples.
    let mut index_len: std::collections::HashMap<u32, u64> = Default::default();
    let mut index_files = serde_json::Map::new();
    let mut idx_out = Vec::new();
    for sess in &idx_sessions {
        let mut raw = Vec::new();
        let mut cur = 0;
        for (f, p, _) in sess {
            if *f != cur {
                raw.push(-(*f as i64));
                cur = *f;
            }
            raw.push(*p as i64);
        }
        let mut triples = Vec::new();
        for (f, bytes) in local_index_runs(&raw) {
            let path = dir.join(format!("test-{f}.index"));
            let mut fh = std::fs::OpenOptions::new().create(true).append(true).open(&path).unwrap();
            std::io::Write::write_all(&mut fh, &bytes).unwrap();
            let off = index_len.entry(f).or_default();
            triples.extend([-(f as i64), *off as i64, bytes.len() as i64]);
            *off += bytes.len() as u64;
            index_files.insert(f.to_string(), json!(path));
        }
        idx_out.push(json!({"packetPos": triples, "expected": raw,
            "records": sess.iter().map(|(f, p, h)| json!([f, p, h])).collect::<Vec<_>>()}));
    }
    let manifest = json!({
        "arkimeDir": arkime_dir(),
        "files": files,
        "indexFiles": index_files,
        "indexSessions": idx_out,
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
