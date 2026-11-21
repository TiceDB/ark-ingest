//! Test helpers for parser unit tests: an initialised global registry, bare sessions,
//! running corpus pcaps, and a fuzz loop.

use crate::config::Config;
use crate::engine::{Engine, VecSink};
use crate::packet::MProto;
use crate::session::{Session, SessionId};

fn cfg() -> Config {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
    Config::from_text(&text, "test").unwrap()
}

/// Make sure the field registry / classifiers are installed.
pub fn init() {
    crate::engine::init_globals(&cfg()).unwrap();
}

/// A fresh TCP session (globals initialised).
pub fn session() -> Session {
    init();
    let mut id = [0u8; 40];
    id[0] = 16;
    let mut s = Session::new(SessionId(id), MProto::Tcp, 10000, 0);
    s.port1 = 40000;
    s.port2 = 445;
    s.ip_protocol = 6;
    s
}

/// Run a corpus pcap (by base name, in /home/ubuntu/arkime/tests/pcap) and return each document body.
/// Returns None when the corpus is not available.
pub fn run_pcap(name: &str) -> Option<Vec<String>> {
    let path = format!("/home/ubuntu/arkime/tests/pcap/{name}.pcap");
    if !std::path::Path::new(&path).exists() {
        return None;
    }
    let mut e = Engine::new(cfg()).unwrap();
    let mut sink = VecSink::default();
    e.file(&path, 0, &mut sink).unwrap();
    e.finish(&mut sink);
    Some(sink.0.into_iter().map(|d| String::from_utf8_lossy(&d.body).into_owned()).collect())
}

/// Assert that some document of `pcap` contains every needle.
pub fn assert_pcap(pcap: &str, needles: &[&str]) {
    let Some(docs) = run_pcap(pcap) else { return };
    let all = docs.join("\n");
    for n in needles {
        assert!(all.contains(n), "{pcap}: missing {n}");
    }
}

/// Feed truncated prefixes of `seed` and pseudo-random buffers (also seed-prefixed mutations) to `f`.
pub fn fuzz_seed(seed: &[u8], mut f: impl FnMut(&mut Session, &[u8])) {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for n in 0..=seed.len() {
        f(&mut session(), &seed[..n]);
    }
    for i in 0..400 {
        let len = (rnd() % 300) as usize;
        let mut d: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
        if i % 2 == 0 && !seed.is_empty() {
            d = seed.to_vec();
            for _ in 0..1 + rnd() % 8 {
                let j = (rnd() as usize) % d.len();
                d[j] = rnd() as u8;
            }
        }
        let mut s = session();
        f(&mut s, &d);
        f(&mut s, &d);
    }
}

pub fn fuzz(f: impl FnMut(&mut Session, &[u8])) {
    fuzz_seed(&[], f)
}

/// A fresh session with the given IP protocol (6 tcp, 17 udp).
pub fn session_proto(ip_protocol: u8) -> Session {
    let mut s = session();
    s.ip_protocol = ip_protocol;
    s
}

/// Deterministic pseudo random bytes.
pub fn rand_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed as u8
        })
        .collect()
}

/// String values of the string field with expression `exp`.
pub fn strs(s: &Session, exp: &str) -> Vec<String> {
    use crate::field::FieldVal;
    let id = crate::field::registry().by_exp(exp);
    let l = |k: &Vec<u8>| String::from_utf8_lossy(k).into_owned();
    match s.field(id).map(|f| &f.val) {
        Some(FieldVal::StrHash(m)) => m.keys().map(l).collect(),
        Some(FieldVal::StrGHash(m)) => m.iter().map(l).collect(),
        Some(FieldVal::StrArray(a)) => a.iter().map(l).collect(),
        _ => vec![],
    }
}
