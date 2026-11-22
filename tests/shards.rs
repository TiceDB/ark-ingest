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

#[test]
fn hash_partitions_union_equals_whole_stream() {
    let dir = "/home/ubuntu/arkime/tests/pcap";
    let names = ["http-content-gzip", "dns-tcp", "bt-tcp", "long-session", "sctp-www", "smtp-starttls"];
    let pcaps: Vec<String> = names.iter().map(|n| format!("{dir}/{n}.pcap")).filter(|p| std::path::Path::new(p).exists()).collect();
    if pcaps.is_empty() {
        return;
    }
    // maxStreams is a per-shard (per-partition) cap: keep it out of the way. One stream per file: like the
    // shard count, partitioning is output-neutral for streams whose clock does not jump back across
    // sessions (Arkime's idle queues are FIFO; a session with a far-future last packet blocks the sweep
    // of the sessions queued behind it in the same shard/partition, e.g. bt-tcp followed by long-session).
    let base = "timeoutMode=exact\nmaxStreams=16000000";
    for p in &pcaps {
        let whole = docs(&[p], &format!("{base}\npacketThreads=1"));
        for (k, threads) in [(2, 1), (3, 1), (3, 2)] {
            let mut union = vec![];
            for i in 0..k {
                union.extend(docs(&[p], &format!("{base}\npacketThreads={threads}\nhashPartition={i}/{k}")));
            }
            union.sort();
            assert_eq!(whole, union, "{p}: {k} partitions, {threads} threads");
        }
    }
}

/// `timeoutMode=arkime-strict`: any shard count reproduces one Arkime packet thread (`packetThreads=1`),
/// incl. the per-packet sweep caps that bind on `arkime_synthetic` (many sessions expiring at once).
#[test]
fn arkime_strict_matches_one_packet_thread() {
    let dir = "/home/ubuntu/arkime/tests/pcap";
    let names = [
        "arkime_synthetic",
        "http-content-gzip",
        "smtp-starttls",
        "dns-tcp",
        "bt-tcp",
        "long-session",
        "sctp-www",
        "cloudshark-bgp-md5",
        "y2038-bgp",
    ];
    let pcaps: Vec<String> = names.iter().map(|n| format!("{dir}/{n}.pcap")).filter(|p| std::path::Path::new(p).exists()).collect();
    if pcaps.is_empty() {
        return;
    }
    // one stream over every file too: sessions and timers of several captures interleave in the queues
    let all: Vec<&str> = pcaps.iter().map(|s| s.as_str()).collect();
    let mut cases: Vec<Vec<&str>> = pcaps.iter().map(|p| vec![p.as_str()]).collect();
    cases.push(all);
    for c in &cases {
        let one = docs(c, "packetThreads=1");
        assert!(!one.is_empty(), "{c:?}");
        for extra in [
            "timeoutMode=arkime-strict\npacketThreads=2",
            "timeoutMode=arkime-strict\npacketThreads=4",
            "timeoutMode=arkime-strict\npacketThreads=3\nspillForce=true",
            "timeoutMode=arkime-strict\npacketThreads=2\nmaxStreams=200",
        ] {
            let base = if extra.contains("maxStreams") { docs(c, "packetThreads=1\nmaxStreams=200") } else { one.clone() };
            assert_eq!(base, docs(c, extra), "{c:?} with {extra}");
        }
    }
}
