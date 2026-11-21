//! Test helpers for parser unit tests: an initialised global registry, bare sessions,
//! running corpus pcaps, and a fuzz loop.

use crate::config::Config;
use crate::engine::{Engine, VecSink};
use crate::packet::MProto;
use crate::parsers::ClassifyFn;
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

// ---- telecom helpers ----

/// A fresh session with the given L4 protocol (6/17/132) and ports (globals initialised).
pub fn session_with(ip_protocol: u8, port1: u16, port2: u16) -> Session {
    init();
    let mut id = [0u8; 40];
    id[0] = 16;
    let mp = match ip_protocol {
        6 => MProto::Tcp,
        132 => MProto::Sctp,
        _ => MProto::Udp,
    };
    let mut s = Session::new(SessionId(id), mp, 10000, 0);
    s.port1 = port1;
    s.port2 = port2;
    s.ip_protocol = ip_protocol;
    s
}

/// Feed every prefix of `seed`, mutated copies of it and pseudo-random buffers through classifier `f`
/// followed by the registered parsers, in both directions, on a session made by `mk`.
pub fn fuzz_classifier_seed(seed: &[u8], mk: impl Fn() -> Session, f: ClassifyFn) {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let run = |d: &[u8]| {
        let mut s = mk();
        for which in [0usize, 1, 0] {
            f(&mut s, d, which, "");
            s.process_data(d, which);
        }
        s.parsers_save(true);
        s.parsers_free();
    };
    for n in 0..=seed.len() {
        run(&seed[..n]);
    }
    for i in 0..600 {
        let len = (rnd() % 300) as usize;
        let mut d: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
        if i % 2 == 0 && !seed.is_empty() {
            d = seed.to_vec();
            for _ in 0..1 + rnd() % 8 {
                let j = (rnd() as usize) % d.len();
                d[j] = rnd() as u8;
            }
        }
        run(&d);
    }
}

/// `fuzz_classifier_seed` without a seed on a UDP session.
pub fn fuzz_classifier(f: ClassifyFn) {
    fuzz_classifier_seed(&[], || session_with(17, 1000, 2000), f)
}

/// Decode a hex string (whitespace ignored).
pub fn hex(s: &str) -> Vec<u8> {
    let v: Vec<u8> = s.bytes().filter(|c| c.is_ascii_hexdigit()).collect();
    v.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

/// String values of field `exp` in a session (empty when unset).
pub fn strs(s: &Session, exp: &str) -> Vec<String> {
    let id = crate::field::registry().by_exp(exp);
    match s.field(id).map(|f| &f.val) {
        Some(crate::field::FieldVal::StrGHash(m)) => m.iter().map(|v| String::from_utf8_lossy(v).into_owned()).collect(),
        Some(crate::field::FieldVal::StrHash(m)) => m.keys().map(|v| String::from_utf8_lossy(v).into_owned()).collect(),
        Some(crate::field::FieldVal::StrArray(a)) => a.iter().map(|v| String::from_utf8_lossy(v).into_owned()).collect(),
        Some(crate::field::FieldVal::Str(v)) => vec![String::from_utf8_lossy(v).into_owned()],
        _ => vec![],
    }
}

/// Integer values of field `exp` in a session (empty when unset).
pub fn ints(s: &Session, exp: &str) -> Vec<i32> {
    let id = crate::field::registry().by_exp(exp);
    match s.field(id).map(|f| &f.val) {
        Some(crate::field::FieldVal::IntHash(m)) => m.iter().copied().collect(),
        Some(crate::field::FieldVal::IntArray(a)) => a.clone(),
        Some(crate::field::FieldVal::Int(v)) => vec![*v],
        _ => vec![],
    }
}

/// A fresh session with the given IP protocol (6 tcp, 17 udp).
pub fn session_proto(ip_protocol: u8) -> Session {
    session_with(ip_protocol, 40000, 443)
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
