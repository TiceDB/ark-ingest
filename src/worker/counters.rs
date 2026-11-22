//! Merged session counters of in-place files docs of partitioned batches, handed to this worker by
//! the coordinator when it can't reach the Postgres cluster db itself (no `elasticsearch.clusterDbUrl`):
//! in the `complete` answer of the last partition and in lease answers (rows nobody acknowledged,
//! e.g. after a crash right after `complete`). Writes set absolute values, so a repeat is harmless.

use crate::pgdb::{ConnInfo, PgConn};
use serde_json::{Value, json};
use std::sync::Mutex;

pub struct CounterWriter {
    ci: ConnInfo,
    prefix: String,
    conn: Mutex<Option<PgConn>>,
}

impl CounterWriter {
    /// Some when the cluster db (`dbUrl`) is Postgres.
    pub fn from_config(raw: &crate::config::RawConfig) -> Result<Option<CounterWriter>, String> {
        let url = crate::config::db_url(raw);
        if !matches!(crate::sink::url_scheme(&url).as_deref(), Some("postgres" | "postgresql")) {
            return Ok(None);
        }
        let prefix = crate::config::cluster_prefix(raw)?;
        Ok(Some(CounterWriter { ci: ConnInfo::parse(&url)?, prefix, conn: Mutex::new(None) }))
    }

    /// Write `[{id, node, num, started, present}]`; returns the ids written (a files doc that no
    /// longer exists counts as written).
    pub fn apply(&self, rows: &[Value]) -> Vec<i64> {
        let sql = format!("UPDATE {}files SET doc = doc || $2::jsonb, version = version + 1 WHERE id = $1", self.prefix);
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut done = vec![];
        for r in rows {
            let (Some(id), Some(node), Some(num), Some(a), Some(b)) =
                (r["id"].as_i64(), r["node"].as_str(), r["num"].as_i64(), r["started"].as_i64(), r["present"].as_i64())
            else {
                continue;
            };
            if guard.is_none() {
                match PgConn::connect(&self.ci) {
                    Ok(c) => *guard = Some(c),
                    Err(e) => {
                        eprintln!("WARNING - files doc session counters: Postgres cluster db: {e}");
                        break;
                    }
                }
            }
            let doc = json!({"sessionsStarted": a, "sessionsPresent": b}).to_string();
            let key = format!("{node}-{num}");
            match guard.as_mut().map(|c| c.exec(&sql, &[Some(&key), Some(&doc)])) {
                Some(Ok(_)) => done.push(id),
                Some(Err(e)) => {
                    eprintln!("WARNING - files doc {key} session counters: {e}");
                    *guard = None;
                }
                None => {}
            }
        }
        done
    }
}
