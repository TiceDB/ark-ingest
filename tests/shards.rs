//! Output must not depend on the number of shards (timeoutMode=exact) nor on spilling (--spill-force).

use ark_ingest::config::Config;
use ark_ingest::engine::{Engine, VecSink};

fn docs(pcaps: &[&str], extra: &str) -> Vec<String> {
    let base = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
    let dir = std::env::temp_dir().join("ark-ingest-test-spill");
    let text = format!("{base}\n[test]\n{extra}\nspillDir={}\n", dir.display());
    let mut e = Engine::new(Config::from_text(&text, "test").unwrap()).unwrap();
    let mut sink = VecSink::default();
    for (i, p) in pcaps.iter().enumerate() {
        e.file(p, i as u32, &mut sink).unwrap();
    }
    e.finish(&mut sink);
    let mut v: Vec<String> = sink.0.iter().map(|d| regex_free_mask(&String::from_utf8_lossy(&d.body))).collect();
    v.sort();
    v
}

/// Blank the wall-clock `@timestamp`.
fn regex_free_mask(s: &str) -> String {
    match s.find("\"@timestamp\":") {
        Some(i) => {
            let j = i + "\"@timestamp\":".len();
            let k = s[j..].find(|c: char| !c.is_ascii_digit()).map_or(s.len(), |x| j + x);
            format!("{}0{}", &s[..j], &s[k..])
        }
        None => s.to_string(),
    }
}

#[test]
fn shards_and_spill_do_not_change_output() {
    let dir = "/home/ubuntu/arkime/tests/pcap";
    let names = ["http-content-gzip", "smtp-starttls", "dns-tcp", "bt-tcp", "long-session", "sctp-www"];
    let pcaps: Vec<String> = names.iter().map(|n| format!("{dir}/{n}.pcap")).filter(|p| std::path::Path::new(p).exists()).collect();
    if pcaps.is_empty() {
        return;
    }
    for p in &pcaps {
        let one = docs(&[p], "timeoutMode=exact\npacketThreads=1");
        assert!(!one.is_empty(), "{p}");
        for extra in
            ["timeoutMode=exact\npacketThreads=2", "timeoutMode=exact\npacketThreads=4", "timeoutMode=exact\npacketThreads=4\nspillForce=true"]
        {
            assert_eq!(one, docs(&[p], extra), "{p} with {extra}");
        }
        let arkime = docs(&[p], "packetThreads=1");
        assert_eq!(arkime, docs(&[p], "packetThreads=1\nspillForce=true"), "{p} spill-force");
    }
}
