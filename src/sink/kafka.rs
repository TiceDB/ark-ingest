//! Kafka session output, equivalent to upstream capture/plugins/kafka.c (`plugins=kafka.so`).
//!
//! Config keys (same names as the plugin): `kafkaBootstrapServers` (`;` or `,` separated),
//! `kafkaTopic` (arkime-json), `kafkaSSL`, `kafkaSSLCALocation`, `kafkaSSLCertificateLocation`,
//! `kafkaSSLKeyLocation`, `kafkaSSLKeyPassword`, `kafkaMsgFormat` (bulk | bulk1 | doc) and the
//! `[kafka-config]` section passed verbatim to librdkafka. ark-ingest additions: `kafkaSASLMechanism`,
//! `kafkaSASLUsername`, `kafkaSASLPassword` (security.protocol SASL_PLAINTEXT / SASL_SSL).
//!
//! Message payloads are byte-identical to the plugin's: `bulk` = an ES `_bulk` body (one
//! `{"index":{"_index":..., "_id": ...}}` line + the doc per session) of up to `dbBulkSize` bytes,
//! `bulk1` = the same with one session, `doc` = the bare document with `"index"`/`"_id"` inside.
//! Unlike the plugin (fire and forget, gives up after 5 queue-full retries or a 10 s exit flush),
//! the producer is lossless: `enable.idempotence=true` (acks=all, retries, no reordering or
//! duplicates from retries within a run), `message.timeout.ms=0` (retry until delivered), queue-full
//! waits, and only the delivery report resolves the documents of a message (the same ledger the ES
//! sink drives). A message whose delivery fails permanently is dead-lettered. Each message is keyed
//! by the `_id` of its (first) document, so a re-run's duplicates are identifiable by key.

use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use es_sink::{Op, SinkStats};
use rdkafka::ClientContext;
use rdkafka::config::ClientConfig;
use rdkafka::error::{KafkaError, RDKafkaErrorCode};
use rdkafka::message::Message;
use rdkafka::producer::{BaseRecord, DeliveryResult, Producer, ProducerContext, ThreadedProducer};

use super::batch::{Batch, BatchConfig, Batcher, Ledger, Outcome};
use super::{DocOutput, KafkaFormat, RetryPolicy};
use crate::config::RawConfig;
use crate::json::js0n_str;

struct Ctx {
    ledger: Arc<Ledger>,
    policy: RetryPolicy,
}

impl ClientContext for Ctx {
    fn error(&self, error: KafkaError, reason: &str) {
        eprintln!("WARNING - kafka: {error}: {reason}");
    }
}

impl ProducerContext for Ctx {
    type DeliveryOpaque = Box<Batch>;

    fn delivery(&self, r: &DeliveryResult<'_>, b: Box<Batch>) {
        match r {
            Ok(_) => self.ledger.resolve(&b, Outcome::Ok),
            Err((e, m)) => {
                let msg = format!("Message delivery failed (broker {:?}): {e}", m.partition());
                eprintln!("ERROR - kafka: {msg}");
                self.policy.dead_letter("kafka", &msg, m.payload().unwrap_or_default());
                self.ledger.resolve(&b, Outcome::DeadLettered);
            }
        }
    }
}

pub struct KafkaSink {
    producer: Arc<ThreadedProducer<Ctx>>,
    batcher: Arc<Batcher>,
    ledger: Arc<Ledger>,
    format: KafkaFormat,
    sender: Mutex<Option<JoinHandle<()>>>,
    pub topic: String,
}

/// librdkafka settings from the plugin's keys plus the lossless defaults; `[kafka-config]` wins.
pub fn client_config(raw: &RawConfig) -> Result<(ClientConfig, String), String> {
    let brokers: Vec<String> = raw
        .str_list("kafkaBootstrapServers", Some(""))
        .unwrap_or_default()
        .iter()
        .flat_map(|s| s.split(',').map(|x| x.trim().to_string()).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .collect();
    if brokers.is_empty() {
        return Err("kafka plugin: kafkaBootstrapServers is not set".into());
    }
    let topic = raw.str("kafkaTopic", Some("arkime-json")).unwrap_or_default();
    let mut c = ClientConfig::new();
    c.set("metadata.broker.list", brokers.join(","));
    // lossless producer: acks=all, retries, idempotent ordering; retry until delivered
    c.set("enable.idempotence", "true");
    c.set("acks", "all");
    c.set("message.timeout.ms", "0");
    c.set("compression.codec", "lz4");
    c.set("linger.ms", "20");
    let bulk = raw.int("dbBulkSize", 1_000_000, 500_000, 15_000_000) as u64;
    c.set("message.max.bytes", (bulk + 64 * 1024).max(1_000_000).to_string());
    let ssl = raw.boolean("kafkaSSL", false);
    let sasl = raw.str("kafkaSASLMechanism", None);
    let proto = match (ssl, sasl.is_some()) {
        (true, true) => Some("SASL_SSL"),
        (false, true) => Some("SASL_PLAINTEXT"),
        (true, false) => Some("SSL"),
        (false, false) => None,
    };
    if let Some(p) = proto {
        c.set("security.protocol", p);
    }
    if ssl {
        for (k, lk) in [
            ("kafkaSSLCALocation", "ssl.ca.location"),
            ("kafkaSSLCertificateLocation", "ssl.certificate.location"),
            ("kafkaSSLKeyLocation", "ssl.key.location"),
            ("kafkaSSLKeyPassword", "ssl.key.password"),
        ] {
            if let Some(v) = raw.str(k, None) {
                c.set(lk, v);
            }
        }
    }
    if let Some(m) = sasl {
        c.set("sasl.mechanism", m);
        if let Some(u) = raw.str("kafkaSASLUsername", None) {
            c.set("sasl.username", u);
        }
        if let Some(p) = raw.str("kafkaSASLPassword", None) {
            c.set("sasl.password", p);
        }
    }
    for k in raw.section_keys("kafka-config") {
        if let Some(v) = raw.section_str("kafka-config", &k) {
            c.set(k.trim(), v.trim());
        }
    }
    Ok((c, topic))
}

/// One framed session for `format` (db.c: bulk header line unless `doc`, doc ends with `\n`).
pub fn frame(format: KafkaFormat, op: &Op, out: &mut Vec<u8>) {
    if format != KafkaFormat::Doc {
        out.extend_from_slice(b"{\"index\":{\"_index\":\"");
        out.extend_from_slice(op.index.as_bytes());
        out.push(b'"');
        if let Some(id) = &op.id {
            out.extend_from_slice(b", \"_id\": ");
            js0n_str(out, id.as_bytes(), false);
        }
        out.extend_from_slice(b"}}\n");
    }
    out.extend_from_slice(&op.body);
    out.push(b'\n');
}

impl KafkaSink {
    pub fn new(raw: &RawConfig, format: KafkaFormat) -> Result<KafkaSink, String> {
        let (cc, topic) = client_config(raw)?;
        let ledger = Arc::new(Ledger::default());
        let ctx = Ctx { ledger: ledger.clone(), policy: RetryPolicy::from_config(raw) };
        let producer: ThreadedProducer<Ctx> = cc.create_with_context(ctx).map_err(|e| format!("Failed to create new kafka producer: {e}"))?;
        let producer = Arc::new(producer);
        let bulk = raw.int("dbBulkSize", 1_000_000, 500_000, 15_000_000) as usize;
        let max_docs = if format == KafkaFormat::Bulk { u64::MAX } else { 1 };
        let (batcher, rx) =
            Batcher::new(BatchConfig { max_docs, max_bytes: bulk, flush_interval: Duration::from_secs(1), queue: 64 }, ledger.clone());
        let p2 = producer.clone();
        let t2 = topic.clone();
        let l2 = ledger.clone();
        let pol = RetryPolicy::from_config(raw);
        let sender = std::thread::Builder::new()
            .name("ark-kafka".into())
            .spawn(move || {
                while let Ok(mut b) = rx.recv() {
                    let payload = std::mem::take(&mut b.payload);
                    let key = b.first_id.clone().unwrap_or_default();
                    l2.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    l2.bytes.fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
                    let mut rec = BaseRecord::with_opaque_to(&t2, Box::new(b)).payload(&payload);
                    if !key.is_empty() {
                        rec = rec.key(&key);
                    }
                    let mut waited = 0u32;
                    loop {
                        match p2.send(rec) {
                            Ok(()) => break,
                            Err((KafkaError::MessageProduction(RDKafkaErrorCode::QueueFull), r)) => {
                                // the local queue drains as deliveries are acknowledged
                                rec = r;
                                waited += 1;
                                if waited.is_multiple_of(600) {
                                    eprintln!("WARNING - kafka producer queue full for {}s", waited / 10);
                                }
                                std::thread::sleep(Duration::from_millis(100));
                            }
                            Err((e, r)) => {
                                let msg = format!("Failed to produce to topic {t2}: {e}");
                                eprintln!("ERROR - kafka: {msg}");
                                pol.dead_letter("kafka", &msg, r.payload.map(|p| p.as_slice()).unwrap_or_default());
                                l2.resolve(&r.delivery_opaque, Outcome::DeadLettered);
                                break;
                            }
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        eprintln!("INFO - Kafka sessions output: topic {topic}, format {format:?}");
        Ok(KafkaSink { producer, batcher, ledger, format, sender: Mutex::new(Some(sender)), topic })
    }
}

impl DocOutput for KafkaSink {
    fn name(&self) -> &'static str {
        "kafka"
    }
    fn submit(&self, op: Op) {
        let hint = op.body.len() + op.index.len() + 64;
        let f = self.format;
        self.batcher.push(op.tag, op.id.as_deref(), hint, |p| frame(f, &op, p));
    }
    fn flush(&self) {
        self.batcher.flush();
        let _ = self.producer.flush(Duration::from_millis(0));
    }
    fn pending(&self) -> u64 {
        self.ledger.pending()
    }
    fn pending_tag(&self, tag: u64) -> u64 {
        self.ledger.pending_tag(tag)
    }
    fn stats(&self) -> SinkStats {
        self.ledger.stats()
    }
    fn finish(&self) -> SinkStats {
        // sealed batches -> producer; then wait for every delivery report
        self.batcher.flush();
        while self.ledger.pending() > 0 {
            if self.producer.flush(Duration::from_millis(500)).is_ok() {
                // nothing in librdkafka's queue: batches are still on their way from the sender thread
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        self.batcher.close();
        if let Some(h) = self.sender.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
        let _ = self.producer.flush(Duration::from_secs(10));
        self.ledger.stats()
    }
}

impl Drop for KafkaSink {
    fn drop(&mut self) {
        if self.ledger.pending() > 0 {
            self.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use es_sink::Action;

    #[test]
    fn framing() {
        let op = Op {
            action: Action::Create,
            index: "arkime_sessions3-240101".into(),
            id: Some("240101-abc".into()),
            body: b"{\"a\":1}".to_vec(),
            tag: 0,
        };
        let mut o = Vec::new();
        frame(KafkaFormat::Bulk, &op, &mut o);
        assert_eq!(o, b"{\"index\":{\"_index\":\"arkime_sessions3-240101\", \"_id\": \"240101-abc\"}}\n{\"a\":1}\n");
        o.clear();
        frame(KafkaFormat::Doc, &op, &mut o);
        assert_eq!(o, b"{\"a\":1}\n");
        let op = Op { id: None, ..op };
        o.clear();
        frame(KafkaFormat::Bulk1, &op, &mut o);
        assert_eq!(o, b"{\"index\":{\"_index\":\"arkime_sessions3-240101\"}}\n{\"a\":1}\n");
    }

    #[test]
    fn config() {
        let raw = crate::config::Config::from_text(
            "[default]\nplugins=kafka.so\nkafkaBootstrapServers=a:9092;b:9092\nkafkaSSL=true\nkafkaSSLCALocation=/ca\nkafkaSASLMechanism=SCRAM-SHA-512\nkafkaSASLUsername=u\n[kafka-config]\nlinger.ms=5\n",
            "test",
        )
        .unwrap()
        .raw;
        let (c, topic) = client_config(&raw).unwrap();
        assert_eq!(topic, "arkime-json");
        assert_eq!(c.get("metadata.broker.list"), Some("a:9092,b:9092"));
        assert_eq!(c.get("security.protocol"), Some("SASL_SSL"));
        assert_eq!(c.get("ssl.ca.location"), Some("/ca"));
        assert_eq!(c.get("sasl.username"), Some("u"));
        assert_eq!(c.get("enable.idempotence"), Some("true"));
        assert_eq!(c.get("linger.ms"), Some("5"));
    }
}
