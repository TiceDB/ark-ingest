//! Session outputs against real services (docs/OUTPUTS.md). Skipped unless the services are given:
//!   ARK_TEST_ES=http://localhost:19200        (files/stats/sequence/fields; never the user's ES)
//!   ARK_TEST_CH=http://localhost:18123        ClickHouse >= 26.3
//!   ARK_TEST_KAFKA=localhost:19092            Kafka (needs `--features kafka`)
//! Each test uses its own prefix/topic and creates the minimal ES template / ClickHouse table itself.

use std::process::Command;

const PCAPS: &str = "/home/ubuntu/arkime/tests/pcap";
const FILES: &[&str] = &["http-301-get.pcap", "dns-udp.pcap", "smtp-zip.pcap", "v6-http.pcap", "https2-301-get.pcap", "sctp-www.pcap"];

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn http(method: &str, url: &str, body: Option<&str>) -> (u16, String) {
    let a = ureq::AgentBuilder::new().build();
    let r = match body {
        Some(b) => a.request(method, url).set("Content-Type", "application/json").send_string(b),
        None => a.request(method, url).call(),
    };
    match r {
        Ok(r) => (r.status(), r.into_string().unwrap_or_default()),
        Err(ureq::Error::Status(s, r)) => (s, r.into_string().unwrap_or_default()),
        Err(e) => panic!("{method} {url}: {e}"),
    }
}

fn unique(tag: &str) -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    format!("st{tag}{}", t % 100_000_000)
}

/// Just enough of `db.pl init` for ark-ingest's startup checks.
fn es_init(es: &str, prefix: &str, version: u32) {
    let t = format!(
        r#"{{"index_patterns":["{prefix}_sessions3-*"],"order":99,"settings":{{"number_of_replicas":0}},"mappings":{{"_meta":{{"molochDbVersion":{version}}}}}}}"#
    );
    let (s, b) = http("PUT", &format!("{es}/_template/{prefix}_sessions3_template"), Some(&t));
    assert!(s < 300, "{b}");
    let (s, b) = http("PUT", &format!("{es}/{prefix}_fields"), Some(r#"{"settings":{"number_of_replicas":0}}"#));
    assert!(s < 300, "{b}");
}

fn es_cleanup(es: &str, prefix: &str) {
    http("DELETE", &format!("{es}/_template/{prefix}_sessions3_template"), None);
    for i in ["files", "stats", "dstats", "sequence", "fields"] {
        http("DELETE", &format!("{es}/{prefix}_{i}"), None);
    }
    http("DELETE", &format!("{es}/{prefix}_sessions3-*?expand_wildcards=all"), None);
}

/// Run ark-ingest on FILES with extra config lines; returns the --stats-json report.
fn run(dir: &std::path::Path, es: &str, prefix: &str, extra: &str) -> serde_json::Value {
    let cfg = dir.join(format!("{prefix}.ini"));
    std::fs::write(&cfg, format!("[default]\nelasticsearch={es}\nprefix={prefix}\npcapDir={}\nrotateIndex=monthly\n{extra}\n", dir.display()))
        .unwrap();
    let stats = dir.join(format!("{prefix}-{}.json", std::process::id()));
    let mut c = Command::new(env!("CARGO_BIN_EXE_ark-ingest"));
    c.args(["-c", cfg.to_str().unwrap(), "-n", "sinktest", "--stats-json", stats.to_str().unwrap()]);
    for f in FILES {
        c.args(["-r", &format!("{PCAPS}/{f}")]);
    }
    let out = c.output().unwrap();
    assert!(out.status.success(), "ark-ingest failed: {}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_str(&std::fs::read_to_string(&stats).unwrap()).unwrap()
}

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ark-sinks-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn clickhouse_sessions_exactly_once() {
    let (Some(es), Some(ch)) = (env("ARK_TEST_ES"), env("ARK_TEST_CH")) else {
        eprintln!("skipped: ARK_TEST_ES / ARK_TEST_CH not set");
        return;
    };
    let prefix = unique("ch");
    es_init(&es, &prefix, 90);
    let q = |sql: &str| {
        let (s, b) = http("POST", &format!("{ch}/"), Some(sql));
        assert_eq!(s, 200, "{sql}: {b}");
        b
    };
    q("CREATE DATABASE IF NOT EXISTS arkime");
    q(&format!(
        "CREATE TABLE arkime.{prefix}_sessions3 (fields JSON(max_dynamic_paths = 4096, `_id` String, lastPacket Nullable(Int64)), \
         `_id` String DEFAULT fields.`_id`, lastPacket DateTime64(3, 'UTC') DEFAULT fromUnixTimestamp64Milli(ifNull(fields.lastPacket, 0))) \
         ENGINE = MergeTree ORDER BY lastPacket"
    ));
    let dir = tmpdir("ch");
    let ch_url = ch.replacen("http://", "clickhouse://", 1);
    let st = run(&dir, &es, &prefix, &format!("sessionsDbUrl={ch_url}\nclickhouseMaxBatchDocs=7"));
    let built = st["docs_built"].as_u64().unwrap();
    assert!(built > 10);
    assert_eq!(st["mode"], "clickhouse");
    assert_eq!(st["docs_ok"].as_u64().unwrap(), built);
    assert!(st["bulks"].as_u64().unwrap() >= built / 7);
    let count: u64 = q(&format!("SELECT count(), uniqExact(`_id`) FROM arkime.{prefix}_sessions3 FORMAT TSV"))
        .split_whitespace()
        .map(|x| x.parse::<u64>().unwrap())
        .sum();
    assert_eq!(count, 2 * built, "rows and unique _id");
    let row = q(&format!("SELECT fields FROM arkime.{prefix}_sessions3 WHERE fields.`http.uri` IS NOT NULL LIMIT 1 FORMAT JSONEachRow"));
    let v: serde_json::Value = serde_json::from_str(row.trim()).unwrap();
    let f = &v["fields"];
    assert!(f["index"].as_str().unwrap().starts_with(&format!("{prefix}_sessions3-")), "{f}");
    assert!(f["_id"].as_str().is_some());
    assert!(f["http"]["uriTokens"].is_array(), "tokens missing: {f}");
    // ES still holds the files docs (and nothing in sessions3)
    http("POST", &format!("{es}/{prefix}_*/_refresh"), None);
    let (_, b) = http("GET", &format!("{es}/{prefix}_files/_count"), None);
    assert!(b.contains(&format!("\"count\":{}", FILES.len())), "{b}");
    let (s, _) = http("GET", &format!("{es}/{prefix}_sessions3-*/_count?allow_no_indices=false"), None);
    assert_eq!(s, 404);
    q(&format!("DROP TABLE arkime.{prefix}_sessions3"));
    es_cleanup(&es, &prefix);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn es_schema88_interface_offsets() {
    let Some(es) = env("ARK_TEST_ES") else {
        eprintln!("skipped: ARK_TEST_ES not set");
        return;
    };
    let dir = tmpdir("s88");
    // two-interface pcapng: SHB(28) IDB(20) IDB(20) EPBs
    let ng = dir.join("two.pcapng");
    let st = Command::new("python3")
        .args([
            concat!(env!("CARGO_MANIFEST_DIR"), "/e2e/mkpcapng.py"),
            ng.to_str().unwrap(),
            &format!("{PCAPS}/http-301-get.pcap"),
            &format!("{PCAPS}/dns-udp.pcap"),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    for (ver, want) in [(90, Some("[28,48]")), (86, None)] {
        let prefix = unique(&format!("v{ver}"));
        es_init(&es, &prefix, ver);
        let cfg = dir.join(format!("{prefix}.ini"));
        std::fs::write(&cfg, format!("[default]\nelasticsearch={es}\nprefix={prefix}\npcapDir={}\n", dir.display())).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_ark-ingest"))
            .args(["-c", cfg.to_str().unwrap(), "-n", "sinktest", "-r", ng.to_str().unwrap(), "-r", &format!("{PCAPS}/dns-udp.pcap")])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        http("POST", &format!("{es}/{prefix}_files/_refresh"), None);
        let (_, b) = http("GET", &format!("{es}/{prefix}_files/_search?size=10"), None);
        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
        let hits = v["hits"]["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 2);
        for h in hits {
            let s = &h["_source"];
            let io = s.get("interfaceOffsets").map(|x| x.to_string());
            if s["name"].as_str().unwrap().ends_with(".pcapng") {
                assert_eq!(io.as_deref(), want, "schema {ver}: {s}");
            } else {
                assert_eq!(io, None);
            }
        }
        es_cleanup(&es, &prefix);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "kafka")]
#[test]
fn kafka_exactly_once_per_run() {
    use rdkafka::Message;
    use rdkafka::config::ClientConfig;
    use rdkafka::consumer::{BaseConsumer, Consumer};
    use std::collections::HashMap;

    let (Some(es), Some(kafka)) = (env("ARK_TEST_ES"), env("ARK_TEST_KAFKA")) else {
        eprintln!("skipped: ARK_TEST_ES / ARK_TEST_KAFKA not set");
        return;
    };
    let dir = tmpdir("kafka");
    for fmt in ["bulk", "bulk1", "doc"] {
        let prefix = unique(&format!("k{fmt}"));
        let topic = format!("{prefix}-topic");
        es_init(&es, &prefix, 86);
        let extra = format!("plugins=kafka.so\nkafkaBootstrapServers={kafka}\nkafkaTopic={topic}\nkafkaMsgFormat={fmt}\n");
        let a = run(&dir, &es, &prefix, &extra);
        let b = run(&dir, &es, &prefix, &extra);
        let built = a["docs_built"].as_u64().unwrap();
        assert_eq!(a["mode"], "kafka");
        assert_eq!(a["docs_ok"].as_u64().unwrap(), built);
        assert_eq!(b["docs_ok"].as_u64().unwrap(), built);

        let c: BaseConsumer = ClientConfig::new()
            .set("bootstrap.servers", &kafka)
            .set("group.id", &prefix)
            .set("auto.offset.reset", "earliest")
            .set("enable.auto.commit", "false")
            .create()
            .unwrap();
        c.subscribe(&[&topic]).unwrap();
        // id -> (occurrences, message keys seen with it)
        let mut ids: HashMap<String, usize> = HashMap::new();
        let mut msgs = 0;
        let t0 = std::time::Instant::now();
        while ids.values().sum::<usize>() < 2 * built as usize && t0.elapsed().as_secs() < 60 {
            let Some(m) = c.poll(std::time::Duration::from_millis(500)) else { continue };
            let m = m.unwrap();
            msgs += 1;
            let key = String::from_utf8(m.key().unwrap().to_vec()).unwrap();
            let p = std::str::from_utf8(m.payload().unwrap()).unwrap();
            assert!(p.ends_with('\n'));
            let lines: Vec<&str> = p.lines().collect();
            let mut first = None;
            if fmt == "doc" {
                assert_eq!(lines.len(), 1);
                let d: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
                assert!(d["index"].as_str().unwrap().starts_with(&format!("{prefix}_sessions3-")));
                let id = d["_id"].as_str().unwrap().to_string();
                first.get_or_insert(id.clone());
                *ids.entry(id).or_default() += 1;
            } else {
                assert_eq!(lines.len() % 2, 0);
                if fmt == "bulk1" {
                    assert_eq!(lines.len(), 2);
                }
                for pair in lines.chunks(2) {
                    let h: serde_json::Value = serde_json::from_str(pair[0]).unwrap();
                    let _: serde_json::Value = serde_json::from_str(pair[1]).unwrap();
                    let id = h["index"]["_id"].as_str().unwrap().to_string();
                    first.get_or_insert(id.clone());
                    *ids.entry(id).or_default() += 1;
                }
            }
            assert_eq!(first.unwrap(), key, "message key = _id of the first doc");
        }
        // every doc exactly once per run: deterministic ids -> each id exactly twice after two runs
        assert_eq!(ids.len() as u64, built, "{fmt}: unique ids");
        assert!(ids.values().all(|&n| n == 2), "{fmt}: {:?}", ids.values().filter(|&&n| n != 2).count());
        if fmt != "bulk" {
            assert_eq!(msgs as u64, 2 * built);
        }
        es_cleanup(&es, &prefix);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
