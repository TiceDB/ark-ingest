//! Alternative session-document outputs (docs/OUTPUTS.md): Kafka (upstream capture/plugins/kafka.c)
//! and the Arkime 7 ClickHouse sessions store (upstream dev7 capture/db.ch.c, `sessionsDbUrl`).
//!
//! Like upstream, only the session documents move: files, stats, dstats, sequence and fields stay in
//! Elasticsearch. Every output resolves each submitted document exactly once (acknowledged or
//! dead-lettered) and exposes the same counters as the lossless `es-sink`, so the end-of-run
//! accounting (`docs_ok + docs_dup + docs_dead_lettered == docs_built`) and the worker's
//! wait-for-acks before completing a lease work unchanged.

pub mod batch;
pub mod clickhouse;
#[cfg(feature = "kafka")]
pub mod kafka;

use es_sink::{Op, SinkStats};

use crate::config::RawConfig;

/// A session-document output other than Elasticsearch `_bulk`.
pub trait DocOutput: Send + Sync {
    fn name(&self) -> &'static str;
    /// Queue one document (blocks while the output's in-flight budget is used up).
    fn submit(&self, op: Op);
    /// Send the current partial batch now (does not wait for it).
    fn flush(&self);
    /// Submitted documents not resolved yet.
    fn pending(&self) -> u64;
    /// Unresolved documents of `tag`.
    fn pending_tag(&self, tag: u64) -> u64;
    fn stats(&self) -> SinkStats;
    /// Flush, wait until every document is resolved, stop the output's threads.
    fn finish(&self) -> SinkStats;
}

/// Which sessions output the configuration selects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// `elasticsearch` / `dbUrl` (default).
    Es,
    /// `sessionsDbUrl=clickhouse://...` (Arkime 7).
    ClickHouse(String),
    /// `plugins=kafka.so` (upstream kafka plugin) with `kafkaMsgFormat`.
    Kafka(KafkaFormat),
}

/// `kafkaMsgFormat` (kafka.c): arkime_db_set_send_bulk2(bulkHeader, indexInDoc, maxDocs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KafkaFormat {
    /// ES `_bulk` body (action line + doc), many docs per message up to `dbBulkSize`.
    Bulk,
    /// ES `_bulk` body with exactly one doc.
    Bulk1,
    /// The bare document with `"index"` (and Arkime 7 `"_id"`) inside it, one per message.
    Doc,
}

fn has_kafka_plugin(raw: &RawConfig) -> bool {
    let list = |k: &str| raw.str_list(k, None).unwrap_or_default();
    list("plugins").iter().chain(list("rootPlugins").iter()).any(|p| {
        let p = p.trim();
        let base = p.rsplit('/').next().unwrap_or(p);
        base == "kafka.so" || base == "kafka"
    })
}

/// URL scheme of the first entry of a (comma/semicolon separated) url list, lowercased.
pub fn url_scheme(url: &str) -> Option<String> {
    let first = url.trim_start_matches([' ', ',', ';']);
    let first = &first[..first.find([',', ';']).unwrap_or(first.len())];
    first.find("://").map(|i| first[..i].to_ascii_lowercase())
}

/// Select the sessions output from the configuration (validated; errors are config errors).
pub fn target(raw: &RawConfig) -> Result<Target, String> {
    let kafka = has_kafka_plugin(raw);
    let sessions_url = raw.str("sessionsDbUrl", None).filter(|s| !s.trim().is_empty());
    if let Some(u) = &sessions_url {
        match url_scheme(u).as_deref() {
            Some("clickhouse" | "clickhouses" | "chttp" | "chttps") => {
                if kafka {
                    return Err("sessionsDbUrl=clickhouse and the kafka plugin both replace the sessions output; use one".into());
                }
                return Ok(Target::ClickHouse(u.clone()));
            }
            Some("http" | "https" | "elasticsearch" | "opensearch") | None => {}
            Some(o) => return Err(format!("sessionsDbUrl scheme '{o}' can't hold the sessions db, use Elasticsearch/OpenSearch or ClickHouse")),
        }
    }
    if kafka {
        let f = match raw.str("kafkaMsgFormat", Some("bulk")).unwrap_or_default().as_str() {
            "bulk" => KafkaFormat::Bulk,
            "bulk1" => KafkaFormat::Bulk1,
            "doc" => KafkaFormat::Doc,
            o => return Err(format!("Unknown config kafkaMsgFormat value '{o}'")),
        };
        return Ok(Target::Kafka(f));
    }
    Ok(Target::Es)
}

/// Document layout the selected output needs: (index + _id inside the doc, *Tokens fields).
pub fn doc_layout(raw: &RawConfig) -> (bool, bool) {
    match target(raw) {
        Ok(Target::ClickHouse(_)) => (true, true),
        Ok(Target::Kafka(KafkaFormat::Doc)) => (true, false),
        _ => (false, false),
    }
}

/// Build the configured non-ES output (None = Elasticsearch `_bulk`).
pub fn build(raw: &RawConfig) -> Result<Option<Box<dyn DocOutput>>, String> {
    match target(raw)? {
        Target::Es => Ok(None),
        Target::ClickHouse(url) => Ok(Some(Box::new(clickhouse::ClickHouseSink::new(raw, &url)?))),
        #[cfg(feature = "kafka")]
        Target::Kafka(f) => Ok(Some(Box::new(kafka::KafkaSink::new(raw, f)?))),
        #[cfg(not(feature = "kafka"))]
        Target::Kafka(_) => {
            Err("the kafka plugin is configured but this ark-ingest was built without the `kafka` feature (cargo build --features kafka)".into())
        }
    }
}

/// Common retry/dead-letter settings (shared with the ES output's keys).
#[derive(Clone, Debug)]
pub struct RetryPolicy {
    pub retry_forever: bool,
    pub max_attempts: u32,
    pub dead_letter_dir: std::path::PathBuf,
}

impl RetryPolicy {
    pub fn from_config(raw: &RawConfig) -> RetryPolicy {
        RetryPolicy {
            retry_forever: raw.boolean("esRetryForever", true),
            max_attempts: raw.int("esMaxAttempts", 10, 1, 1000),
            dead_letter_dir: raw.str("deadLetterDir", Some("es-deadletter")).unwrap_or_default().into(),
        }
    }

    /// Append a failed payload to `<deadLetterDir>/<sink>-deadletter.ndjson` (fsynced).
    pub fn dead_letter(&self, sink: &str, reason: &str, payload: &[u8]) {
        use std::io::Write;
        let _ = std::fs::create_dir_all(&self.dead_letter_dir);
        let p = self.dead_letter_dir.join(format!("{sink}-deadletter.ndjson"));
        let line = serde_json::json!({"sink": sink, "reason": reason, "payload": String::from_utf8_lossy(payload)});
        match std::fs::OpenOptions::new().create(true).append(true).open(&p) {
            Ok(mut f) => {
                let _ = writeln!(f, "{line}");
                let _ = f.sync_all();
            }
            Err(e) => eprintln!("ERROR - can't write dead letter file {}: {e}", p.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(text: &str) -> RawConfig {
        crate::config::Config::from_text(text, "test").unwrap().raw
    }

    #[test]
    fn targets() {
        assert_eq!(target(&raw("[default]\n")).unwrap(), Target::Es);
        assert_eq!(
            target(&raw("[default]\nsessionsDbUrl=clickhouse://u:p@ch:8123\n")).unwrap(),
            Target::ClickHouse("clickhouse://u:p@ch:8123".into())
        );
        assert_eq!(target(&raw("[default]\nsessionsDbUrl=http://es:9200\n")).unwrap(), Target::Es);
        assert_eq!(target(&raw("[default]\nplugins=wise.so;kafka.so\n")).unwrap(), Target::Kafka(KafkaFormat::Bulk));
        assert_eq!(target(&raw("[default]\nplugins=kafka.so\nkafkaMsgFormat=doc\n")).unwrap(), Target::Kafka(KafkaFormat::Doc));
        assert!(target(&raw("[default]\nplugins=kafka.so\nkafkaMsgFormat=x\n")).is_err());
        assert!(target(&raw("[default]\nsessionsDbUrl=postgres://x\n")).is_err());
        assert_eq!(doc_layout(&raw("[default]\nsessionsDbUrl=chttps://ch\n")), (true, true));
        assert_eq!(doc_layout(&raw("[default]\nplugins=kafka.so\nkafkaMsgFormat=bulk1\n")), (false, false));
    }
}
