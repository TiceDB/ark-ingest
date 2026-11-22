//! Compare a pcap written by Arkime capture (writer-simple) with what this crate writes for the
//! same records.
//!
//! Usage: compare_arkime <arkime-file> <zstd|gzip|none> [sessions.json] [fileNum]
//!          [--files-doc doc.json] [--kek passphrase]
//! sessions.json: an ES `_search` response with `_source.packetPos` (gap0 / raw, or localIndex triples
//! when the files doc says `packetPosEncoding: localIndex`; the index file is then read from the
//! doc's `indexFilename`). `--files-doc` (the `_source` of the `<prefix>files` doc) is needed for
//! encrypted files (`--kek` = the `[keks]` passphrase): the DEK is unwrapped and reused, so the
//! encrypted bytes must match too. `simpleShortHeader` files are recognised by their magic.
//!
//! Reference files were produced with (ES prefix pcapw, cwd arkime/tests):
//!   capture -c cfg.ini -n pcapwnode -r pcap/arkime_synthetic.pcap --copy
//! with pcapWriteMethod=simple, simpleCompression=zstd|gzip|none,
//! packetThreads=1. Result (2026-11-21): all three files byte-identical,
//! all 1761 session packetPos values match, gap0 re-encoding identical.
//! xor-2048 / simpleShortHeader / localPcapIndex results: see PROGRESS.md.

use arkime_pcap::*;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Read;

/// (ts_sec, ts_usec, data, orig_len) of every record of a decompressed file.
fn records(plain: &[u8]) -> Vec<(u32, u32, Vec<u8>, u32)> {
    let mut v = Vec::new();
    let u = |o: usize| u32::from_ne_bytes(plain[o..o + 4].try_into().unwrap());
    let short = u(0) == 0xa1b2c3d5;
    let base = u(8);
    let mut off = 24;
    if short {
        while off + 6 <= plain.len() {
            let cl = u16::from_ne_bytes(plain[off..off + 2].try_into().unwrap()) as usize;
            let t = u(off + 2);
            v.push(((t >> 20) + base, t & 0xfffff, plain[off + 6..off + 6 + cl].to_vec(), cl as u32));
            off += 6 + cl;
        }
        return v;
    }
    while off + 16 <= plain.len() {
        let cl = u(off + 8) as usize;
        v.push((u(off), u(off + 4), plain[off + 16..off + 16 + cl].to_vec(), u(off + 12)));
        off += 16 + cl;
    }
    v
}

fn zstd_frames(b: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut off = 0;
    while off < b.len() {
        starts.push(off);
        off += zstd::zstd_safe::find_frame_compressed_size(&b[off..]).expect("frame");
    }
    starts
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn main() {
    let mut args: Vec<String> = Vec::new();
    let (mut doc, mut kek): (Option<Value>, Option<String>) = (None, None);
    let mut it = std::env::args();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--files-doc" => doc = Some(serde_json::from_slice(&std::fs::read(it.next().unwrap()).unwrap()).unwrap()),
            "--kek" => kek = it.next(),
            _ => args.push(a),
        }
    }
    let theirs = std::fs::read(&args[1]).unwrap();
    let mode = args[2].as_str();

    // Encrypted: unwrap their DEK, decrypt, and encrypt ours with the same key.
    let mut enc: Option<Encryption> = None;
    let mut cdata = theirs.clone();
    if let Some(d) = doc.as_ref().filter(|d| d.get("encoding").is_some()) {
        let info = EncryptionInfo {
            encoding: if s(d, "encoding") == "xor-2048" { "xor-2048" } else { "aes-256-ctr" },
            iv: s(d, "iv"),
            dek: s(d, "dek"),
            kek_id: s(d, "kekId"),
            dek_encoding: (s(d, "dekEncoding") == "aes-256-gcm").then_some("aes-256-gcm"),
            dek_salt: s(d, "dekSalt"),
            dek_iv: s(d, "dekIv"),
            dek_tag: s(d, "dekTag"),
        };
        let pass = kek.clone().expect("--kek needed for an encrypted file");
        let dek = crypto::unwrap_dek(&pass, &info).unwrap();
        let cipher = DataCipher::parse(info.encoding).unwrap();
        let mut m = KeyMaterial::random().unwrap();
        if cipher == DataCipher::Xor2048 {
            m.xor_dek = dek.clone();
            for (i, b) in cdata.iter_mut().enumerate() {
                *b ^= dek[i % 256];
            }
        } else {
            use aes::cipher::{KeyIvInit, StreamCipher};
            m.dek.copy_from_slice(&dek);
            m.iv.copy_from_slice(&hex::decode(&info.iv).unwrap());
            let mut iv16 = [0u8; 16];
            iv16[..12].copy_from_slice(&m.iv);
            ctr::Ctr128BE::<aes::Aes256>::new(dek[..].into(), &iv16.into()).apply_keystream(&mut cdata);
        }
        let dek_encoding = if info.dek_encoding.is_some() { DekEncoding::Aes256Gcm } else { DekEncoding::Aes192Cbc };
        println!("encrypted: {} (DEK {} bytes, {:?})", info.encoding, dek.len(), dek_encoding);
        enc = Some(Encryption { kek: Kek { id: info.kek_id.clone(), passphrase: pass }, dek_encoding, cipher, material: Some(m) });
    }

    let plain = match mode {
        "zstd" => zstd::decode_all(&cdata[..]).unwrap(),
        "gzip" => {
            let mut o = Vec::new();
            flate2::read::GzDecoder::new(&cdata[..]).read_to_end(&mut o).unwrap();
            o
        }
        _ => cdata.clone(),
    };
    let u = |o: usize| u32::from_ne_bytes(plain[o..o + 4].try_into().unwrap());
    let (snaplen, linktype, short) = (u(16), u(20), u(0) == 0xa1b2c3d5);
    let recs = records(&plain);
    println!("arkime file: {} bytes, {} records, snaplen {snaplen}, linktype {linktype}, short header {short}", theirs.len(), recs.len());

    let mut o = WriterOptions::new(linktype, snaplen);
    o.compression = match mode {
        "zstd" => Compression::ZSTD,
        "gzip" => Compression::GZIP,
        _ => Compression::None,
    };
    o.encryption = enc;
    if short {
        o.short_header = Some(u(8).wrapping_add(60));
    }
    let mut w = PcapWriter::new(Vec::new(), o).unwrap();
    let pos: Vec<u64> = recs.iter().map(|r| w.write_packet(r.0, r.1, &r.2, r.3).unwrap().pos).collect();
    let (ours, stats) = w.finish().unwrap();
    println!("ours:        {} bytes, packetsSize {}", ours.len(), stats.packets_size);
    println!("byte-identical: {}", ours == theirs);
    if mode == "zstd" && doc.as_ref().is_none_or(|d| d.get("encoding").is_none()) {
        let (a, b) = (zstd_frames(&theirs), zstd_frames(&ours));
        println!("zstd frames: arkime {} ours {} starts identical: {}", a.len(), b.len(), a == b);
    }
    if ours != theirs {
        let first = ours.iter().zip(&theirs).position(|(x, y)| x != y);
        println!("first differing byte: {first:?}");
    }

    let Some(sp) = args.get(3) else { return };
    let num: i64 = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(0);
    let v: Value = serde_json::from_slice(&std::fs::read(sp).unwrap()).unwrap();
    let ourset: BTreeSet<u64> = pos.iter().copied().collect();
    let local = doc.as_ref().is_some_and(|d| s(d, "packetPosEncoding") == "localIndex");
    let index = doc.as_ref().filter(|_| local).map(|d| std::fs::read(s(d, "indexFilename")).unwrap());
    // files doc without packetPosEncoding = raw positions (gapPacketPos=false)
    let pmode = match &doc {
        Some(d) if s(d, "packetPosEncoding") != "gap0" => PacketPosMode::Raw,
        _ => PacketPosMode::Gap0,
    };
    let (mut sessions, mut matched, mut total, mut reenc_same) = (0, 0, 0, 0);
    for h in v["hits"]["hits"].as_array().unwrap() {
        let pp: Vec<i64> = h["_source"]["packetPos"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
        if pp.first() != Some(&-num) {
            continue;
        }
        sessions += 1;
        if let Some(idx) = &index {
            // [-file, offset, len] triples (one rewritten file per test run)
            let (off, len) = (pp[1] as usize, pp[2] as usize);
            let bytes = &idx[off..off + len];
            let dec = decode_local_index(bytes);
            total += dec.len();
            matched += dec.iter().filter(|p| ourset.contains(p)).count();
            let mut raw = vec![-num];
            raw.extend(dec.iter().map(|&p| p as i64));
            let runs = local_index_runs(&raw);
            if pp.len() == 3 && runs.len() == 1 && runs[0].1 == bytes {
                reenc_same += 1;
            }
            continue;
        }
        let dec = decode_packet_pos(pmode, &pp);
        let mut enc = PacketPosEncoder::new(pmode);
        let mut file = 0;
        for &p in &dec {
            if p < 0 {
                file = (-p) as u32;
                enc.start_file(file).unwrap();
                continue;
            }
            total += 1;
            if file as i64 == num && ourset.contains(&(p as u64)) {
                matched += 1;
            }
            enc.push_pos(p as u64).unwrap();
        }
        if enc.finish() == pp {
            reenc_same += 1;
        }
    }
    println!(
        "sessions {sessions}: {matched}/{total} Arkime packetPos values are positions our writer returned; \
         re-encoded {} identical for {reenc_same}/{sessions}",
        if local { "local index bytes" } else { "packetPos" }
    );
}
