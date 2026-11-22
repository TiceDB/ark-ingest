//! Replays fuzz reproducers (tests/fuzz-regressions/<target>/*) through the same harness the cargo-fuzz
//! targets use (`ark_ingest::fuzzkit`). Each must finish without panicking and within a time bound
//! (timeouts found by the fuzzer are regressions too). Add new reproducers by copying
//! `fuzz/artifacts/<target>/crash-*` (or `timeout-*`) into the matching directory.

use ark_ingest::fuzzkit;
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(10);

fn replay(target: &str, f: impl Fn(&[u8])) {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fuzz-regressions/").to_string() + target;
    let Ok(rd) = std::fs::read_dir(&dir) else { return };
    let mut files: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    files.sort();
    for p in files {
        let data = std::fs::read(&p).unwrap();
        let t0 = Instant::now();
        f(&data);
        let el = t0.elapsed();
        assert!(el < LIMIT, "{}: took {el:?}", p.display());
    }
}

#[test]
fn pcap_file() {
    replay("pcap_file", fuzzkit::pcap_file);
}

#[test]
fn link() {
    replay("link", fuzzkit::link);
}

#[test]
fn flow_targets() {
    use fuzzkit::targets::*;
    for (name, t) in [("tcp_any", TCP_ANY), ("dns", DNS), ("http", HTTP), ("tls", TLS), ("smb", SMB), ("smtp", SMTP), ("asn1", ASN1)] {
        replay(name, |d| fuzzkit::flow(t, d));
    }
}

#[test]
fn flow_export() {
    replay("flow_export", fuzzkit::flow_export);
}

#[test]
fn wise_reply() {
    replay("wise_reply", fuzzkit::wise_reply);
}

/// A WISE reply defining thousands of new fields: every runtime definition clones (and leaks) the field
/// registry, and positions are u16, so an unbounded number of definitions used to grow memory
/// quadratically and finally panic ("too many fields"). Definitions past Arkime's field limit are ignored.
#[test]
fn wise_many_field_defs() {
    let base = {
        fuzzkit::wise_reply(&[0]);
        ark_ingest::field::registry().infos.len()
    };
    let mut body = Vec::new();
    body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
    body.extend_from_slice(&2u32.to_be_bytes());
    body.extend_from_slice(b"fffffffffffffffffffffffffffffff1");
    let n = 3000u16;
    body.extend_from_slice(&n.to_be_bytes());
    for i in 0..n {
        let d = format!("field:fz.f{i};db:fz.f{i};kind:termfield\0");
        body.extend_from_slice(&(d.len() as u16).to_be_bytes());
        body.extend_from_slice(d.as_bytes());
    }
    let mut input = vec![0u8];
    input.extend_from_slice(&body);
    let t0 = Instant::now();
    fuzzkit::wise_reply(&input);
    let after = ark_ingest::field::registry().infos.len();
    eprintln!("fields: base {base}, after {after}, {:?}", t0.elapsed());
    assert!(after <= 1024.max(base), "runtime fields not capped: {after}");
    assert!(t0.elapsed() < LIMIT);
}
