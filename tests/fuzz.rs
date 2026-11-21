//! "Fuzz-ish" robustness test: truncated and garbled copies of corpus pcaps must never panic.

use ark_ingest::config::Config;
use ark_ingest::engine::{Engine, VecSink};
use ark_ingest::reader::PcapReader;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn engine() -> Engine {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
    Engine::new(Config::from_text(&text, "test").unwrap()).unwrap()
}

fn run(bytes: Vec<u8>) -> usize {
    let mut e = engine();
    let mut sink = VecSink::default();
    let mut r = PcapReader::new(Box::new(std::io::Cursor::new(bytes)));
    e.stream(&mut r, 0, &mut sink);
    e.finish(&mut sink);
    sink.0.len()
}

#[test]
fn garbled_corpus_never_panics() {
    let dir = "/home/ubuntu/arkime/tests/pcap";
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut files: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "pcap")).collect();
    files.sort();
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for f in files.iter().take(80) {
        let data = std::fs::read(f).unwrap();
        if data.len() > 2_000_000 {
            continue;
        }
        // truncations
        for _ in 0..3 {
            let cut = (rng.next() as usize) % (data.len() + 1);
            run(data[..cut].to_vec());
        }
        // byte flips (keep the file header so packets get decoded)
        for _ in 0..3 {
            let mut d = data.clone();
            let n = 1 + (rng.next() as usize) % 64;
            for _ in 0..n {
                if d.len() > 24 {
                    let i = 24 + (rng.next() as usize) % (d.len() - 24);
                    d[i] = rng.next() as u8;
                }
            }
            run(d);
        }
    }
}

#[test]
fn random_packets_all_linktypes() {
    let mut rng = Rng(12345);
    for dlt in [0u32, 1, 12, 101, 107, 113, 127, 228, 229, 239, 274, 276, 9999] {
        let mut f = Vec::new();
        f.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        f.extend_from_slice(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(&65535u32.to_le_bytes());
        f.extend_from_slice(&dlt.to_le_bytes());
        for k in 0..300u32 {
            let len = (rng.next() % 200) as usize;
            let mut pkt: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // make many of them look like IP to go deeper
            if len > 40 && k % 2 == 0 {
                let off = if dlt == 1 { 14 } else { 0 };
                if dlt == 1 {
                    pkt[12] = 0x08;
                    pkt[13] = 0x00;
                }
                pkt[off] = 0x45;
                let ip_len = (len - off) as u16;
                pkt[off + 2..off + 4].copy_from_slice(&ip_len.to_be_bytes());
                pkt[off + 6] = 0;
                pkt[off + 7] = 0;
                pkt[off + 9] = [6u8, 17, 1, 47, 132, 50, 51][(k as usize / 2) % 7];
            }
            f.extend_from_slice(&k.to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&(len as u32).to_le_bytes());
            f.extend_from_slice(&(len as u32).to_le_bytes());
            f.extend_from_slice(&pkt);
        }
        run(f);
    }
}
