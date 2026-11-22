//! Python host end-to-end: runs the ark-ingest binary like tests/python.t runs Arkime capture.
//! Full upstream parity lives in `oracle/python/run.sh compare`; this checks python.t's assertions and the
//! hazard script without needing the Arkime binary.
#![cfg(feature = "python")]

use std::path::Path;
use std::process::Command;

const CORPUS: &str = "/home/ubuntu/arkime/tests/pcap";

fn run(plugins: &str, plugins_dir: &str, pcap: &str) -> Option<(serde_json::Value, String)> {
    let pcap = format!("{CORPUS}/{pcap}");
    if !Path::new(&pcap).exists() {
        eprintln!("skipping: {pcap} not found");
        return None;
    }
    let root = env!("CARGO_MANIFEST_DIR");
    let out = Command::new(env!("CARGO_BIN_EXE_ark-ingest"))
        .args(["--tests", "-c", &format!("{root}/oracle/python/python.ini"), "-n", "test"])
        .args([
            "-o",
            "disablePython=false",
            "-o",
            &format!("plugins={plugins}"),
            "-o",
            &format!(
                "pluginsDir={}",
                plugins_dir.split(';').map(|d| if d.starts_with('/') { d.to_string() } else { format!("{root}/{d}") }).collect::<Vec<_>>().join(";")
            ),
        ])
        .args(["-r", &pcap])
        .output()
        .expect("run ark-ingest");
    assert!(out.status.success(), "ark-ingest failed: {}", String::from_utf8_lossy(&out.stdout));
    let v: serde_json::Value = serde_json::from_slice(&out.stderr).expect("--tests json");
    Some((v, String::from_utf8_lossy(&out.stdout).into_owned()))
}

fn bodies(v: &serde_json::Value) -> Vec<&serde_json::Value> {
    v["sessions3"].as_array().unwrap().iter().map(|s| &s["body"]).collect()
}

#[test]
fn python_t_and_hazards() {
    // tests/python.t: session callbacks
    let Some((v, log)) = run("pythontest.py", "/home/ubuntu/arkime/tests/plugins", "aerospike.pcap") else { return };
    let b = bodies(&v);
    assert_eq!(b[0]["test"]["python"][0], "my value");
    assert_eq!(b[0]["http"]["statuscode"][0], 12345);
    assert!(log.contains("python: heap_bytes="), "{log}");

    // tests/python.t: packet callback returning None still processes the packet
    let (v, _) = run("pythonpacketcb.py", "/home/ubuntu/arkime/tests/plugins", "python-packet-cb.pcap").unwrap();
    let b = bodies(&v);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0]["network"]["packets"], 4);
    assert_eq!(b[0]["source"]["packets"], 4);

    // tests/python.t: per-session closure parser freed without crashing
    let (v, _) = run("pythongilrepro.py", "/home/ubuntu/arkime/tests/plugins", "http-301-get.pcap").unwrap();
    let b = bodies(&v);
    assert_eq!(b.len(), 1);
    assert!(b[0]["protocol"].as_array().unwrap().iter().any(|p| p == "pygilrepro"));

    // hazards: bogus/stale handles, kept memoryviews, unknown fields, late field_define, raising callbacks
    let (v, log) = run("pyhazard.py;pyrobust.py", "tests/python;oracle/python/plugins", "arkime_synthetic.pcap").unwrap();
    let mut results = std::collections::HashSet::new();
    for b in bodies(&v) {
        for r in b["pyhazard"]["result"].as_array().into_iter().flatten() {
            results.insert(r.as_str().unwrap().to_string());
        }
    }
    for want in [
        "bogus-rejected",
        "pb-rejected",
        "pkt-rejected",
        "stale-rejected",
        "unknown-pos--1",
        "unknown-add-False",
        "late-define-rejected",
        "nul-rejected",
        "kept-view-released",
    ] {
        assert!(results.contains(want), "missing {want} in {results:?}");
    }
    for bad in ["bogus-accepted", "pb-accepted", "pkt-accepted", "stale-accepted", "late-define-accepted", "kept-view-readable"] {
        assert!(!results.contains(bad), "{bad}");
    }
    assert!(log.contains("PYTHON ERROR - ") && log.contains("pyrobust.py"), "exceptions are logged with the script name");
}
