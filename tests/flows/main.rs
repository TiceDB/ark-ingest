//! Flow input tests on real files (cargo test --test flows):
//! * nfcapd files written by nfdump 1.6.25 (layout 1), nfdump 1.7.6 (layout 2) and nfdump 1.7.6 on a
//!   big-endian host (s390x under qemu), LZO and BZ2 compressed (tests/flows/data, made by
//!   make-nfcapd.sh from the same exports): all decode to the same 1668 records.
//!   (Exact equality with nfdump's own output for every compression: make-nfcapd.sh + verify_nfdump.py.)
//! * Robustness: truncated and bit-flipped copies of those files and of the flow-export fuzz seeds
//!   (NetFlow v1/v7, sFlow enterprise records, IPFIX over TCP/SCTP) never panic.

use ark_ingest::flows::nfcapd;
use ark_ingest::fuzzkit;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/flows/data/");
const SEEDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fuzz-regressions/flow_export/");
const FILES: [&str; 4] = ["nfcapd16.lzo", "nfcapd16.bz2", "nfcapd17.lzo", "nfcapdbe.bz2"];

type Key = ([u8; 16], [u8; 16], u16, u16, u8, i64, i64, u64, u64, u64, u64, Option<u16>);

fn records(name: &str) -> (nfcapd::NfcapdStats, Vec<Key>) {
    let data = std::fs::read(format!("{DATA}{name}")).unwrap();
    let mut v = Vec::new();
    let st = nfcapd::parse(&data, &mut |recs| {
        for r in recs {
            v.push((r.src, r.dst, r.sport, r.dport, r.proto, r.first_ms, r.last_ms, r.packets, r.bytes, r.rev_packets, r.rev_bytes, r.vlan));
        }
    })
    .unwrap_or_else(|e| panic!("{name}: {e}"));
    v.sort();
    (st, v)
}

#[test]
fn nfcapd_layouts_compressions_endianness_agree() {
    let (st0, base) = records(FILES[0]);
    assert_eq!(base.len(), 1668);
    assert_eq!((st0.layout, st0.compression, st0.big_endian), (1, "lzo", false));
    for f in &FILES[1..] {
        let (st, v) = records(f);
        assert_eq!(v, base, "{f} differs from {}", FILES[0]);
        match *f {
            "nfcapd16.bz2" => assert_eq!((st.layout, st.compression, st.big_endian), (1, "bz2", false)),
            "nfcapd17.lzo" => assert_eq!((st.layout, st.compression, st.big_endian), (2, "lzo", false)),
            _ => assert_eq!((st.layout, st.compression, st.big_endian), (2, "bz2", true)),
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn mutate_all(data: &[u8], rng: &mut Rng, rounds: usize) {
    for k in 0..rounds {
        let mut d = data.to_vec();
        if k % 3 == 0 {
            d.truncate((rng.next() % data.len() as u64) as usize);
        } else {
            for _ in 0..1 + rng.next() % 8 {
                let i = (rng.next() % d.len() as u64) as usize;
                d[i] ^= 1 << (rng.next() % 8);
            }
        }
        fuzzkit::flow_export(&d);
    }
}

#[test]
fn garbled_flow_inputs_never_panic() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for f in FILES {
        let data = std::fs::read(format!("{DATA}{f}")).unwrap();
        // header and block headers: every truncation point in the first 600 bytes
        for n in 0..600.min(data.len()) {
            fuzzkit::flow_export(&data[..n]);
        }
        mutate_all(&data, &mut rng, 150);
    }
    let mut seeds: Vec<_> = std::fs::read_dir(SEEDS).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).collect();
    seeds.sort();
    for p in seeds {
        let data = std::fs::read(&p).unwrap();
        if !data.is_empty() {
            mutate_all(&data, &mut rng, 150);
        }
    }
}
