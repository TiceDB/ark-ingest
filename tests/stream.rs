//! Multiple input files form ONE stream: a flow split across two files stays one session.

use ark_ingest::config::Config;
use ark_ingest::engine::{Engine, VecSink};
use ark_ingest::reader::PcapReader;

fn split(path: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let data = std::fs::read(path).ok()?;
    let hdr = data[..24].to_vec();
    let mut recs = Vec::new();
    let mut o = 24;
    while o + 16 <= data.len() {
        let cl = u32::from_le_bytes(data[o + 8..o + 12].try_into().unwrap()) as usize;
        recs.push(data[o..o + 16 + cl].to_vec());
        o += 16 + cl;
    }
    let mid = recs.len() / 2;
    let mut a = hdr.clone();
    let mut b = hdr;
    for (i, r) in recs.iter().enumerate() {
        if i < mid { a.extend_from_slice(r) } else { b.extend_from_slice(r) }
    }
    Some((a, b))
}

fn summary(bufs: Vec<Vec<u8>>) -> Vec<String> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
    let mut e = Engine::new(Config::from_text(&text, "test").unwrap()).unwrap();
    let mut sink = VecSink::default();
    for (i, b) in bufs.into_iter().enumerate() {
        let mut r = PcapReader::new(Box::new(std::io::Cursor::new(b)));
        e.stream(&mut r, i as u32, &mut sink);
    }
    e.finish(&mut sink);
    let mut v: Vec<String> = sink
        .0
        .iter()
        .map(|d| {
            let j: serde_json::Value = serde_json::from_slice(&d.body).unwrap();
            format!("{} {} {}", j["firstPacket"], j["network"]["packets"], j["protocol"])
        })
        .collect();
    v.sort();
    v
}

#[test]
fn two_files_one_stream() {
    let Some((a, b)) = split("/home/ubuntu/arkime/tests/pcap/aerospike.pcap") else { return };
    let whole = std::fs::read("/home/ubuntu/arkime/tests/pcap/aerospike.pcap").unwrap();
    assert_eq!(summary(vec![a, b]), summary(vec![whole]));
}
