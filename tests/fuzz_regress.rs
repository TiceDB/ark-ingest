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
