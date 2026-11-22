//! Client of the ark-coordinator lease API (crates/coordinator/src/lease.rs).

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Deserialize)]
pub struct LeaseFile {
    pub file_id: i64,
    pub path: String,
    pub size: i64,
    pub format: Option<String>,
    pub compression: Option<String>,
    pub linktype: Option<i32>,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub sequence: Option<i64>,
    pub overlap_group: i64,
    pub is_final: bool,
    pub late: bool,
    pub arkime_file_num: Option<i64>,
    pub sha256: Option<String>,
    pub meta: Option<Value>,
    /// Keyed Arkime file numbers recorded for rewritten outputs of this file.
    #[serde(default)]
    pub nums: std::collections::HashMap<String, i64>,
}

/// Partition `index` of `count` (hash-partitioned stream).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub struct PartitionInfo {
    pub index: i32,
    pub count: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Lease {
    pub stream: String,
    pub interface: String,
    pub node: String,
    #[serde(rename = "gen")]
    pub generation: i64,
    pub kind: String,
    pub ttl_seconds: u32,
    pub checkpoint_ref: Option<String>,
    pub watermark: Option<i64>,
    pub state: String,
    pub finalize: bool,
    pub class: String,
    pub sessions_index_prefix: String,
    pub es_prefix: String,
    pub group_no: Option<i32>,
    #[serde(default)]
    pub policies: Value,
    pub reparse: Option<Value>,
    pub files: Vec<LeaseFile>,
    #[serde(default)]
    pub partition: Option<PartitionInfo>,
}

#[derive(Debug)]
pub enum CoordError {
    /// 409: the lease generation is not current (fenced).
    Stale(String),
    /// Other HTTP status.
    Status(u16, String),
    /// Transport error (retryable).
    Transport(String),
}

impl std::fmt::Display for CoordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoordError::Stale(s) => write!(f, "stale lease: {s}"),
            CoordError::Status(c, s) => write!(f, "coordinator HTTP {c}: {s}"),
            CoordError::Transport(s) => write!(f, "coordinator unreachable: {s}"),
        }
    }
}

#[derive(Clone)]
pub struct Coordinator {
    base: String,
    agent: ureq::Agent,
    pub worker_id: String,
}

impl Coordinator {
    pub fn new(base: &str, worker_id: &str) -> Coordinator {
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(5)).timeout(Duration::from_secs(120)).build();
        Coordinator { base: base.trim_end_matches('/').to_string(), agent, worker_id: worker_id.to_string() }
    }

    /// One POST; JSON in, JSON out.
    fn post_once(&self, path: &str, body: &Value) -> Result<Value, CoordError> {
        let url = format!("{}{path}", self.base);
        match self.agent.post(&url).set("content-type", "application/json").send_string(&body.to_string()) {
            Ok(r) => {
                let t = r.into_string().map_err(|e| CoordError::Transport(e.to_string()))?;
                serde_json::from_str(&t).map_err(|e| CoordError::Status(200, format!("bad JSON: {e}: {t}")))
            }
            Err(ureq::Error::Status(409, r)) => Err(CoordError::Stale(r.into_string().unwrap_or_default())),
            Err(ureq::Error::Status(c, r)) => Err(CoordError::Status(c, r.into_string().unwrap_or_default())),
            Err(e) => Err(CoordError::Transport(e.to_string())),
        }
    }

    /// POST with retries on transport errors and 5xx (the coordinator may restart / fail over).
    /// `deadline`: give up after this long (None = keep trying).
    fn post(&self, path: &str, body: &Value, deadline: Option<Duration>) -> Result<Value, CoordError> {
        let t0 = std::time::Instant::now();
        let mut delay = Duration::from_millis(200);
        loop {
            match self.post_once(path, body) {
                Err(CoordError::Transport(e)) | Err(CoordError::Status(500..=599, e)) => {
                    if deadline.is_some_and(|d| t0.elapsed() >= d) {
                        return Err(CoordError::Transport(e));
                    }
                    eprintln!("WARNING - coordinator {path}: {e}; retrying");
                    std::thread::sleep(delay);
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
                r => return r,
            }
        }
    }

    /// Leases, and (`pg_cluster`: this worker writes a Postgres cluster db) merged files doc counters
    /// to apply and acknowledge (`counters_applied`).
    pub fn lease(&self, class: &str, capacity: u32, max_files: Option<u32>, pg_cluster: bool) -> Result<(Vec<Lease>, Vec<Value>), CoordError> {
        let mut b = json!({"worker_id": self.worker_id, "class": class, "capacity": capacity});
        if let Some(m) = max_files {
            b["max_files"] = m.into();
        }
        if pg_cluster {
            b["cluster_db"] = "postgres".into();
        }
        let v = self.post_once("/v1/lease", &b)?;
        let leases = serde_json::from_value(v["leases"].clone()).map_err(|e| CoordError::Status(200, format!("bad lease JSON: {e}")))?;
        Ok((leases, v["files_counters"].as_array().cloned().unwrap_or_default()))
    }

    /// Merged files doc counters this worker wrote (best effort: unacknowledged rows come back).
    pub fn counters_applied(&self, ids: &[i64]) -> Result<(), CoordError> {
        self.post("/v1/files_counters/applied", &json!({"ids": ids}), Some(Duration::from_secs(30))).map(|_| ())
    }

    pub fn heartbeat(&self, stream: &str, generation: i64, part: Option<i32>, checkpoint_ref: Option<&str>) -> Result<(), CoordError> {
        let mut b = json!({"gen": generation, "worker_id": self.worker_id, "partition": part});
        if let Some(r) = checkpoint_ref {
            b["checkpoint_ref"] = r.into();
        }
        // a heartbeat must land within the lease TTL; retry for a while only
        self.post(&format!("/v1/lease/{}/heartbeat", enc(stream)), &b, Some(Duration::from_secs(20))).map(|_| ())
    }

    /// Record file number `num` for `file_id` (`key` None: the file's own number; Some: a rewritten
    /// output). Returns the stored number (the first one recorded wins).
    pub fn file_num(&self, stream: &str, generation: i64, part: Option<i32>, file_id: i64, key: Option<&str>, num: i64) -> Result<i64, CoordError> {
        let b = json!({"gen": generation, "worker_id": self.worker_id, "file_id": file_id, "num": num, "key": key, "partition": part});
        let v = self.post(&format!("/v1/lease/{}/filenum", enc(stream)), &b, Some(Duration::from_secs(60)))?;
        v["num"].as_i64().ok_or_else(|| CoordError::Status(200, format!("no num in {v}")))
    }

    pub fn complete(&self, stream: &str, body: &Value) -> Result<Value, CoordError> {
        self.post(&format!("/v1/lease/{}/complete", enc(stream)), body, Some(Duration::from_secs(300)))
    }

    pub fn release(
        &self,
        stream: &str,
        generation: i64,
        part: Option<i32>,
        reason: &str,
        checkpoint_ref: Option<&str>,
        watermark: Option<i64>,
    ) -> Result<Value, CoordError> {
        let b = json!({"gen": generation, "worker_id": self.worker_id, "reason": reason, "checkpoint_ref": checkpoint_ref,
                       "watermark": watermark, "partition": part});
        self.post(&format!("/v1/lease/{}/release", enc(stream)), &b, Some(Duration::from_secs(60)))
    }

    /// Record documents saved with tag `wise-failed` for the re-enrich job (PLAN §8.2 `wise_retry`).
    /// items: `[{"index", "id", "values": [{"t","v","m"}]}]`.
    pub fn wise_retry(&self, interface: &str, items: &[Value]) -> Result<Value, CoordError> {
        let b = json!({"interface": interface, "items": items});
        self.post("/v1/wise_retry", &b, Some(Duration::from_secs(120)))
    }

    /// Any POST (re-enrich job API), retried on transport errors / 5xx for up to `deadline`.
    pub fn post_json(&self, path: &str, body: &Value, deadline: Duration) -> Result<Value, CoordError> {
        self.post(path, body, Some(deadline))
    }

    pub fn get_json(&self, path: &str) -> Result<Value, CoordError> {
        let url = format!("{}{path}", self.base);
        match self.agent.get(&url).call() {
            Ok(r) => {
                let t = r.into_string().map_err(|e| CoordError::Transport(e.to_string()))?;
                serde_json::from_str(&t).map_err(|e| CoordError::Status(200, format!("bad JSON: {e}: {t}")))
            }
            Err(ureq::Error::Status(c, r)) => Err(CoordError::Status(c, r.into_string().unwrap_or_default())),
            Err(e) => Err(CoordError::Transport(e.to_string())),
        }
    }

    /// `lateFilePolicy=reparse-window`: ask for a re-parse of `[from, to]` (seconds) of an interface.
    pub fn reparse(&self, interface: &str, from: f64, to: f64, reason: &str) -> Result<Value, CoordError> {
        let b = json!({"interface": interface, "from": from, "to": to, "reason": reason});
        self.post("/v1/reparse", &b, Some(Duration::from_secs(60)))
    }
}

/// Percent-encode a path segment.
fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}
