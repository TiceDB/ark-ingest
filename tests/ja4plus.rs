//! JA4+ (`ja4plus=true`): on the corpus tls/dtls/ssh/ike pcaps the documents with the flag on are the documents
//! with it off plus only the JA4S/JA4X/JA4SSH keys, and a few values computed by hand from FoxIO's description
//! (several equal FoxIO's published fingerprints: 2bab15409345 = C,ST,L,O,CN, 7022c563de38 = CN only).

use std::path::Path;
use std::process::Command;

use serde_json::Value;

const PCAPS: &str = "/home/ubuntu/arkime/tests/pcap";

fn run(pcap: &str, extra: &[&str]) -> Vec<Value> {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut c = Command::new(env!("CARGO_BIN_EXE_ark-ingest"));
    c.args(["--tests", "-c", &format!("{root}/oracle/compare.ini"), "-n", "test"]);
    for o in extra {
        c.args(["-o", o]);
    }
    c.args(["-r", &format!("{PCAPS}/{pcap}.pcap")]);
    let out = c.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stderr).unwrap();
    v["sessions3"].as_array().unwrap().iter().map(|d| d["body"].clone()).collect()
}

/// Remove the JA4+ keys; returns how many were removed.
fn strip(b: &mut Value) -> usize {
    let mut n = 0;
    for (obj, keys) in [("tls", &["ja4s", "ja4sCnt", "ja4s_r", "ja4s_rCnt"][..]), ("ssh", &["ja4ssh", "ja4sshCnt"][..])] {
        if let Some(o) = b.get_mut(obj).and_then(|o| o.as_object_mut()) {
            for k in keys {
                n += o.remove(*k).is_some() as usize;
            }
        }
    }
    if let Some(certs) = b.get_mut("cert").and_then(|c| c.as_array_mut()) {
        for c in certs {
            let o = c.as_object_mut().unwrap();
            n += o.remove("ja4x").is_some() as usize + o.remove("ja4x_r").is_some() as usize;
        }
    }
    n
}

fn strip_time(v: &mut [Value]) {
    for b in v {
        b.as_object_mut().unwrap().remove("@timestamp");
    }
}

fn values(docs: &[Value], f: impl Fn(&Value) -> Vec<String>) -> Vec<String> {
    let mut v: Vec<String> = docs.iter().flat_map(f).collect();
    v.sort();
    v.dedup();
    v
}

fn arr(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

#[test]
fn ja4plus_only_adds_fields() {
    if !Path::new(PCAPS).exists() {
        eprintln!("skipping: {PCAPS} not found");
        return;
    }
    for p in ["openssl-tls1_2", "curl-enabled-tls13", "cloudshark-dtls1", "wireshark-dtls12", "ssh2", "ike-cert_synthetic"] {
        let mut off = run(p, &["ja4Raw=true"]);
        let mut on = run(p, &["ja4Raw=true", "ja4plus=true"]);
        let added: usize = on.iter_mut().map(strip).sum();
        assert!(added > 0, "{p}: no JA4+ field");
        strip_time(&mut off);
        strip_time(&mut on);
        assert_eq!(on, off, "{p}: flag on changed more than the JA4+ fields");
        assert_eq!(off.iter_mut().map(strip).sum::<usize>(), 0, "{p}: JA4+ field without the flag");
    }
}

#[test]
fn ja4plus_values() {
    if !Path::new(PCAPS).exists() {
        return;
    }
    let tls = |p: &str, k: &str, raw: bool| {
        let opts: &[&str] = if raw { &["ja4plus=true", "ja4Raw=true"] } else { &["ja4plus=true", "ja4Raw=false"] };
        values(&run(p, opts), |b| arr(&b["tls"][k]))
    };
    // ServerHello: TLS 1.2, cipher c02f, renegotiation_info, ec_point_formats, session_ticket
    assert_eq!(tls("openssl-tls1_2", "ja4s", true), ["t120300_c02f_bec8bdbaef8a"]);
    assert_eq!(tls("openssl-tls1_2", "ja4s_r", true), ["t120300_c02f_ff01,000b,0023"]);
    // without ja4Raw there is no raw field
    assert!(tls("openssl-tls1_2", "ja4s_r", false).is_empty());
    // TLS 1.3 via supported_versions; key_share before supported_versions
    assert_eq!(tls("curl-enabled-tls13", "ja4s_r", true), ["t130200_1302_0033,002b"]);
    // DTLS 1.0 / 1.2
    assert_eq!(tls("cloudshark-dtls1", "ja4s", true), ["dd10300_0035_cef8820c8f19"]);
    assert_eq!(tls("wireshark-dtls12", "ja4s_r", true), ["dd20200_c0ff_000b,0100"]);

    let docs = run("openssl-tls1_2", &["ja4plus=true", "ja4Raw=false"]);
    assert!(docs.iter().all(|b| b["cert"].as_array().is_none_or(|a| a.iter().all(|c| c.get("ja4x_r").is_none()))));
    let x = values(&docs, |b| b["cert"].as_array().map(|a| a.iter().map(|c| c["ja4x"].as_str().unwrap().to_string()).collect()).unwrap_or_default());
    assert_eq!(x, ["a373a9f83c6b_2bab15409345_29378ef12ee8", "a373a9f83c6b_a373a9f83c6b_52cc06d4c2b4", "e7bc7ebc3d9e_a373a9f83c6b_97731fcbbbd7"]);
    let docs = run("ike-cert_synthetic", &["ja4plus=true", "ja4Raw=true"]);
    let x = values(&docs, |b| {
        b["cert"]
            .as_array()
            .map(|a| a.iter().map(|c| format!("{} {}", c["ja4x"].as_str().unwrap(), c["ja4x_r"].as_str().unwrap())).collect())
            .unwrap_or_default()
    });
    assert_eq!(x, ["7022c563de38_7022c563de38_000000000000 550403_550403_"]);

    // ssh2: client payloads 21,792,24,144,16,48,64 (all distinct -> smallest), server 23,640,152,464,48,80;
    // bare ACKs after the first payload packet: client 2, server 4
    let docs = run("ssh2", &["ja4plus=true"]);
    assert_eq!(values(&docs, |b| arr(&b["ssh"]["ja4ssh"])), ["c16s23_c7s6_c2s4"]);
}
