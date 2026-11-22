//! Arkime 7 ClickHouse sessions store (upstream dev7 capture/db.ch.c).
//!
//! `sessionsDbUrl=clickhouse://[user:pass@]host:port` (also `clickhouses://`, `chttp://`, `chttps://`).
//! Documents are the Arkime 7 layout (`"index"` + `"_id"` inside the doc, `*Tokens` fields written
//! by capture), newline separated, `clickhouseMaxBatchDocs` (200) / `clickhouseMaxBatchBytes` (4 MiB)
//! per request, inserted with the same statement as db.ch.c:
//!
//! ```sql
//! INSERT INTO <db>.<prefix><table> (fields, `_id`, lastPacket) SELECT data, CAST(data.`_id` AS String),
//!   fromUnixTimestamp64Milli(toInt64OrZero(toString(data.lastPacket))) FROM input('data JSON') FORMAT JSONAsObject
//! ```
//!
//! Unlike db.ch.c (which counts a failed batch and drops it), a batch is retried until ClickHouse
//! answers 200 (`esRetryForever`, default) or `esMaxAttempts` is exhausted, then dead-lettered; every
//! request carries an `insert_deduplication_token` derived from the batch content, so a retry after an
//! ambiguous failure is dropped by tables with deduplication enabled and is otherwise identifiable by
//! `_id`.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use es_sink::{Op, SinkStats};

use super::batch::{BatchConfig, Batcher, Ledger, Outcome, backoff};
use super::{DocOutput, RetryPolicy};
use crate::config::RawConfig;

/// Parsed `sessionsDbUrl` (db.ch.c arkime_db_ch_parse_url).
#[derive(Debug, PartialEq, Eq)]
pub struct ChUrl {
    /// `http(s)://host:port`
    pub base: String,
    /// `user:password` from the url (unescaped), if any.
    pub userpwd: Option<String>,
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            o.push(v);
            i += 3;
            continue;
        }
        o.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

pub fn parse_url(url: &str) -> Option<ChUrl> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("clickhouses://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("clickhouse://") {
        ("http", r)
    } else if let Some(r) = url.strip_prefix("chttps://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("chttp://") {
        ("http", r)
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    // split userinfo at the LAST '@' so an unescaped '@' in a password works
    let (userpwd, host) = match auth.rfind('@') {
        Some(at) => ((at > 0).then(|| unescape(&auth[..at])), &auth[at + 1..]),
        None => (None, auth),
    };
    if host.is_empty() {
        return None;
    }
    Some(ChUrl { base: format!("{scheme}://{host}"), userpwd })
}

/// URI component escaping (g_uri_escape_string with no reserved chars allowed).
fn uri_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// The INSERT statement of db.ch.c.
pub fn insert_sql(database: &str, prefix: &str, table: &str) -> String {
    format!(
        "INSERT INTO {database}.{prefix}{table} (fields, `_id`, lastPacket) SELECT data, CAST(data.`_id` AS String), fromUnixTimestamp64Milli(toInt64OrZero(toString(data.lastPacket))) FROM input('data JSON') FORMAT JSONAsObject"
    )
}

struct Shared {
    agent: ureq::Agent,
    base: String,
    path: String,
    auth: Option<String>,
    gzip: bool,
    policy: RetryPolicy,
    ledger: Arc<Ledger>,
}

pub struct ClickHouseSink {
    batcher: Arc<Batcher>,
    ledger: Arc<Ledger>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    pub table: String,
}

impl ClickHouseSink {
    pub fn new(raw: &RawConfig, url: &str) -> Result<ClickHouseSink, String> {
        let u = parse_url(url).ok_or_else(|| format!("Couldn't parse sessionsDbUrl '{url}'"))?;
        let user = raw.str("clickhouseUser", Some("")).unwrap_or_default();
        let pass = raw.str("clickhousePassword", Some("")).unwrap_or_default();
        let database = raw.str("clickhouseDatabase", Some("arkime")).unwrap_or_default();
        let table = raw.str("clickhouseSessionsTable", Some("sessions3")).unwrap_or_default();
        let max_docs = raw.int("clickhouseMaxBatchDocs", 200, 1, 0xffff) as u64;
        let max_bytes = raw.int("clickhouseMaxBatchBytes", 4 * 1024 * 1024, 1, 128 * 1024 * 1024) as usize;
        let conns = raw.int("maxESConns", 2, 1, 64).clamp(1, 8) as usize;
        let prefix = crate::config::sessions_prefix(raw);
        let userpwd = u.userpwd.or_else(|| (!user.is_empty() || !pass.is_empty()).then(|| format!("{user}:{pass}")));
        let auth = userpwd.map(|up| {
            use base64::Engine as _;
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(up))
        });
        let sql = insert_sql(&database, &prefix, &table);
        let path = format!("/?database={}&query={}", uri_escape(&database), uri_escape(&sql));
        let timeout = raw.int("esRequestTimeout", 120, 5, 3600) as u64;
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(timeout))
            .max_idle_connections_per_host(conns + 2)
            .build();
        let ledger = Arc::new(Ledger::default());
        let (batcher, rx) =
            Batcher::new(BatchConfig { max_docs, max_bytes, flush_interval: Duration::from_secs(1), queue: conns * 2 }, ledger.clone());
        let sh = Arc::new(Shared {
            agent,
            base: u.base.clone(),
            path,
            auth,
            gzip: raw.boolean("compressES", true),
            policy: RetryPolicy::from_config(raw),
            ledger: ledger.clone(),
        });
        let mut threads = Vec::new();
        for i in 0..conns {
            let rx = rx.clone();
            let sh = sh.clone();
            let h = std::thread::Builder::new()
                .name(format!("ark-ch-{i}"))
                .spawn(move || {
                    while let Ok(b) = rx.recv() {
                        let how = sh.send(&b.payload, b.docs);
                        sh.ledger.resolve(&b, how);
                    }
                })
                .map_err(|e| e.to_string())?;
            threads.push(h);
        }
        eprintln!("INFO - ClickHouse sessions enabled: {} {database}.{prefix}{table}", u.base);
        Ok(ClickHouseSink { batcher, ledger, threads: Mutex::new(threads), table: format!("{database}.{prefix}{table}") })
    }
}

impl Shared {
    fn post(&self, body: &[u8], token: &str) -> Result<(u16, String), String> {
        let url = format!("{}{}&insert_deduplication_token={token}", self.base, self.path);
        let mut req = self.agent.post(&url).set("Content-Type", "application/json");
        if let Some(a) = &self.auth {
            req = req.set("Authorization", a);
        }
        let wire;
        let data: &[u8] = if self.gzip {
            let mut e = flate2::write::GzEncoder::new(Vec::with_capacity(body.len() / 4), flate2::Compression::new(3));
            e.write_all(body).map_err(|e| e.to_string())?;
            wire = e.finish().map_err(|e| e.to_string())?;
            req = req.set("Content-Encoding", "gzip");
            &wire
        } else {
            body
        };
        self.ledger.bytes.fetch_add(body.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.ledger.bytes_wire.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.ledger.requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match req.send_bytes(data) {
            Ok(r) => {
                let st = r.status();
                let mut s = String::new();
                let _ = r.into_reader().take(4096).read_to_string(&mut s);
                Ok((st, s))
            }
            Err(ureq::Error::Status(st, r)) => {
                let mut s = String::new();
                let _ = r.into_reader().take(4096).read_to_string(&mut s);
                Ok((st, s))
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// One batch until it is accepted (200) or given up on (dead-lettered).
    fn send(&self, payload: &[u8], docs: u64) -> Outcome {
        let token = blake3::hash(payload).to_hex()[..32].to_string();
        let mut attempt = 0u32;
        loop {
            let err = match self.post(payload, &token) {
                Ok((200, _)) => return Outcome::Ok,
                Ok((st, body)) => {
                    // 4xx other than 408/429 are not going to get better (schema, auth, bad data)
                    let permanent = (400..500).contains(&st) && st != 408 && st != 429;
                    let msg = format!("ClickHouse bulk issue. Code: {st} docs: {docs} {}", body.trim());
                    if permanent && !(st == 401 || st == 403 || st == 404) {
                        eprintln!("ERROR - {msg}");
                        self.policy.dead_letter("clickhouse", &msg, payload);
                        return Outcome::DeadLettered;
                    }
                    msg
                }
                Err(e) => format!("ClickHouse request failed (docs: {docs}): {e}"),
            };
            attempt += 1;
            if !self.policy.retry_forever && attempt >= self.policy.max_attempts {
                eprintln!("ERROR - {err}; giving up after {attempt} attempts");
                self.policy.dead_letter("clickhouse", &err, payload);
                return Outcome::DeadLettered;
            }
            if attempt == 1 || attempt.is_power_of_two() {
                eprintln!("WARNING - {err}; retrying (attempt {attempt})");
            }
            self.ledger.retries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.ledger.retried_items.fetch_add(docs, std::sync::atomic::Ordering::Relaxed);
            std::thread::sleep(backoff(attempt));
        }
    }
}

impl DocOutput for ClickHouseSink {
    fn name(&self) -> &'static str {
        "clickhouse"
    }
    fn submit(&self, op: Op) {
        let n = op.body.len() + 1;
        self.batcher.push(op.tag, op.id.as_deref(), n, |p| {
            p.extend_from_slice(&op.body);
            p.push(b'\n');
        });
    }
    fn flush(&self) {
        self.batcher.flush();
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
        self.batcher.close();
        for h in self.threads.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            let _ = h.join();
        }
        self.ledger.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(parse_url("clickhouse://localhost:8123"), Some(ChUrl { base: "http://localhost:8123".into(), userpwd: None }));
        assert_eq!(
            parse_url("clickhouses://us%3Aer:p@ss@ch.example:8443/db?x=1"),
            Some(ChUrl { base: "https://ch.example:8443".into(), userpwd: Some("us:er:p@ss".into()) })
        );
        assert_eq!(parse_url("chttp://@h:1"), Some(ChUrl { base: "http://h:1".into(), userpwd: None }));
        assert_eq!(parse_url("chttps://u:p@"), None);
        assert_eq!(parse_url("http://h:1"), None);
    }

    #[test]
    fn sql() {
        assert_eq!(
            insert_sql("arkime", "arkime_", "sessions3"),
            "INSERT INTO arkime.arkime_sessions3 (fields, `_id`, lastPacket) SELECT data, CAST(data.`_id` AS String), fromUnixTimestamp64Milli(toInt64OrZero(toString(data.lastPacket))) FROM input('data JSON') FORMAT JSONAsObject"
        );
        assert_eq!(uri_escape("a b/`"), "a%20b%2F%60");
    }
}
