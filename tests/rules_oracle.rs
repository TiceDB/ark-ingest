//! Rules parity regression: run ark-ingest with the oracle/rules config on pcaps that exercise fieldSet rules
//! whose field gets its *first* value (tls host.http endsWith -> `tlsrulestest`, ip.socks -> `socksipset`,
//! host.http contains -> `rule-asset`, http.statuscode ranges) and compare with the upstream capture goldens in
//! oracle/rules-goldens via oracle/compare.py. The full suite is `oracle/rules/gen.sh ours` / scripts/all-oracles.sh.

use std::path::Path;
use std::process::Command;

const ARKIME_TESTS: &str = "/home/ubuntu/arkime/tests";
const PCAPS: &[&str] = &[
    "https3-301-get",
    "https-generalizedtime",
    "socks-https-example",
    "socks-http-example",
    "socks-http-pass",
    "http-500-head",
    "http-100-continue",
    "ntlm_synthetic",
];

#[test]
fn rules_oracle_field_set_subset() {
    let root = env!("CARGO_MANIFEST_DIR");
    if !Path::new(ARKIME_TESTS).join("pcap").exists() {
        eprintln!("skipping: {ARKIME_TESTS}/pcap not found");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ark-rules-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ini = std::fs::read_to_string(format!("{root}/oracle/rules/rules.ini.in")).unwrap().replace("RULESDIR", &format!("{root}/oracle/rules"));
    let ini_path = dir.join("rules.ini");
    std::fs::write(&ini_path, ini).unwrap();
    for p in PCAPS {
        let out = Command::new(env!("CARGO_BIN_EXE_ark-ingest"))
            .current_dir(ARKIME_TESTS)
            .args(["--tests", "-c"])
            .arg(&ini_path)
            .args(["-n", "test", "-t", "extratag1", "-t", "extratag2", "--op", "rule.int=42", "--op", "sample.md5=OpValue"])
            .args(["-r", &format!("pcap/{p}.pcap")])
            .output()
            .unwrap();
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let tail: String = err.chars().rev().take(2000).collect::<Vec<_>>().into_iter().rev().collect();
            panic!("{p}: ark-ingest failed ({}):\n{tail}", out.status);
        }
        std::fs::write(dir.join(format!("{p}.raw")), &out.stderr).unwrap();
    }
    let cmp = Command::new("python3")
        .arg(format!("{root}/oracle/compare.py"))
        .arg(format!("{root}/oracle/rules-goldens"))
        .arg(&dir)
        .args(["--only", &PCAPS.join(","), "--show", "10"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&cmp.stdout);
    std::fs::remove_dir_all(&dir).ok();
    assert!(cmp.status.success(), "rules oracle mismatch:\n{text}");
}
