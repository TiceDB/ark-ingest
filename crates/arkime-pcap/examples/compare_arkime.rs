//! Compare a zstd/gzip/none pcap written by Arkime capture (writer-simple)
//! with what this crate writes for the same records.
//!
//! Usage: compare_arkime <arkime-file> <zstd|gzip|none> [sessions.json] [fileNum]
//! sessions.json: an ES `_search` response with `_source.packetPos` (gap0).
//!
//! Reference files were produced with (ES prefix pcapw, cwd arkime/tests):
//!   capture -c cfg.ini -n pcapwnode -r pcap/arkime_synthetic.pcap --copy
//! with pcapWriteMethod=simple, simpleCompression=zstd|gzip|none,
//! packetThreads=1. Result (2026-11-21): all three files byte-identical,
//! all 1761 session packetPos values match, gap0 re-encoding identical.

use arkime_pcap::*;
use std::collections::BTreeSet;
use std::io::Read;

fn records(plain: &[u8]) -> Vec<(u32, u32, Vec<u8>, u32)> {
    let mut v = Vec::new();
    let mut off = 24;
    while off + 16 <= plain.len() {
        let u = |o: usize| u32::from_ne_bytes(plain[o..o + 4].try_into().unwrap());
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let theirs = std::fs::read(&args[1]).unwrap();
    let mode = args[2].as_str();
    let plain = match mode {
        "zstd" => zstd::decode_all(&theirs[..]).unwrap(),
        "gzip" => {
            let mut o = Vec::new();
            flate2::read::GzDecoder::new(&theirs[..]).read_to_end(&mut o).unwrap();
            o
        }
        _ => theirs.clone(),
    };
    let u = |o: usize| u32::from_ne_bytes(plain[o..o + 4].try_into().unwrap());
    let (snaplen, linktype) = (u(16), u(20));
    let recs = records(&plain);
    println!("arkime file: {} bytes, {} records, snaplen {snaplen}, linktype {linktype}", theirs.len(), recs.len());

    let mut o = WriterOptions::new(linktype, snaplen);
    o.compression = match mode {
        "zstd" => Compression::ZSTD,
        "gzip" => Compression::GZIP,
        _ => Compression::None,
    };
    let mut w = PcapWriter::new(Vec::new(), o).unwrap();
    let pos: Vec<u64> = recs.iter().map(|r| w.write_packet(r.0, r.1, &r.2, r.3).unwrap().pos).collect();
    let (ours, stats) = w.finish().unwrap();
    println!("ours:        {} bytes, packetsSize {}", ours.len(), stats.packets_size);
    println!("byte-identical: {}", ours == theirs);
    if mode == "zstd" {
        let (a, b) = (zstd_frames(&theirs), zstd_frames(&ours));
        println!("zstd frames: arkime {} ours {} starts identical: {}", a.len(), b.len(), a == b);
        println!("arkime frame starts: {:?}", a);
    }
    if ours != theirs {
        let first = ours.iter().zip(&theirs).position(|(x, y)| x != y);
        println!("first differing byte: {first:?}");
    }
    let blocks: BTreeSet<u64> = pos.iter().map(|p| if mode == "none" { 0 } else { p >> 16 }).collect();
    println!("our block starts used by packets: {:?}", blocks);

    if let Some(sp) = args.get(3) {
        let num: i64 = args.get(4).map(|s| s.parse().unwrap()).unwrap_or(0);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(sp).unwrap()).unwrap();
        let ourset: BTreeSet<u64> = pos.iter().copied().collect();
        let (mut sessions, mut matched, mut total, mut reenc_same) = (0, 0, 0, 0);
        for h in v["hits"]["hits"].as_array().unwrap() {
            let pp: Vec<i64> = h["_source"]["packetPos"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
            if pp.first() != Some(&-num) {
                continue;
            }
            sessions += 1;
            let dec = decode_packet_pos(PacketPosMode::Gap0, &pp);
            let mut enc = PacketPosEncoder::new(PacketPosMode::Gap0);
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
             re-encoded packetPos identical for {reenc_same}/{sessions}"
        );
    }
}
