//! Rules files are reloaded when they change (config.c `arkime_config_monitor_files`): sessions created after
//! the reload see the new rules; a reload with a parse error keeps the old rules.

use ark_ingest::config::Config;
use ark_ingest::db::{DocCtx, IdMode};
use ark_ingest::engine::{Engine, VecSink};
use std::time::{Duration, Instant, SystemTime};

const PCAP: &str = "/home/ubuntu/arkime/tests/pcap/dns-udp.pcap";

fn rules(tag: &str) -> String {
    format!(
        "---\nversion: 1\nrules:\n  - name: \"reload\"\n    when: \"beforeFinalSave\"\n    fields:\n      protocols:\n        - udp\n    ops:\n      tags: \"{tag}\"\n"
    )
}

/// Write `text` and push the mtime forward (the monitor compares mtimes).
fn write(path: &std::path::Path, text: &str, bump: u64) {
    std::fs::write(path, text).unwrap();
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::now() + Duration::from_secs(bump)).unwrap();
}

fn tags(e: &mut Engine, idx: u32) -> Vec<String> {
    let mut sink = VecSink::default();
    e.file(PCAP, idx, &mut sink).unwrap();
    e.finish(&mut sink);
    let mut v: Vec<String> = sink
        .0
        .iter()
        .filter_map(|d| serde_json::from_slice::<serde_json::Value>(&d.body).ok())
        .flat_map(|d| d["tags"].as_array().cloned().unwrap_or_default())
        .filter_map(|t| t.as_str().map(String::from))
        .collect();
    v.sort();
    v.dedup();
    v
}

fn wait_generation(g: u64) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(15) {
        if ark_ingest::rules::generation() >= g {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn rules_reload_on_change() {
    if !std::path::Path::new(PCAP).exists() {
        eprintln!("skipping: {PCAP} not found");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ark-rules-reload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rf = dir.join("rules.yaml");
    write(&rf, &rules("rules-v1"), 0);
    let base = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
    let text = format!("{base}\n[test]\nrulesFiles={}\nrulesReloadSeconds=1\n", rf.display());
    let mk = || {
        let mut e = Engine::new(Config::from_text(&text, "test").unwrap()).unwrap();
        e.set_output(None, DocCtx::new(IdMode::Deterministic, "test", false));
        e
    };
    let mut e = mk();
    let g0 = ark_ingest::rules::generation();
    assert_eq!(g0, 1);
    assert_eq!(tags(&mut e, 0), vec!["rules-v1"]);

    // changed file: reloaded after its size was stable for one poll
    write(&rf, &rules("rules-v2-changed"), 5);
    assert!(wait_generation(g0 + 1), "rules were not reloaded");
    assert_eq!(tags(&mut mk(), 0), vec!["rules-v2-changed"]);

    // a broken file is ignored (old rules stay)
    write(&rf, "---\nversion: 1\nrules:\n  - name: [unclosed\n", 10);
    std::thread::sleep(Duration::from_millis(3500));
    assert_eq!(ark_ingest::rules::generation(), g0 + 1);
    assert_eq!(tags(&mut mk(), 0), vec!["rules-v2-changed"]);
    let _ = std::fs::remove_dir_all(&dir);
}
