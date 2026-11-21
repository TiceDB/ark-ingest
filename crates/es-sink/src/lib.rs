//! Lossless, back-pressured Elasticsearch `_bulk` writer.
//!
//! Design goals (vs. Arkime capture's writer): never drop a document. Every
//! submitted op ends in exactly one of: acknowledged by ES (2xx), duplicate
//! (409 on `create`), or written + fsynced to a dead-letter NDJSON file.
//! Transient failures (transport errors, timeouts, 429, 5xx) are retried with
//! exponential backoff, and only the failed items of a bulk are resent.
//!
//! Threading: `submit` appends to a shared partial bulk; full bulks go onto a
//! queue drained by `max_in_flight_bulks` worker threads. A worker owns a bulk
//! until every op in it is resolved (it sleeps through backoffs itself, which
//! keeps the in-flight count honest). `submit` blocks while the bytes of all
//! unresolved ops exceed `in_flight_budget_bytes`.
//!
//! Ordering: bulks are processed concurrently and retries reorder items, so
//! there is no ordering guarantee between ops. Use `create`/idempotent ops.

mod client;
pub mod response;

use client::Client;
use response::{BULK_FILTER_PATH, Outcome, WholeOutcome, classify_item, classify_whole, parse_bulk_response};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- public types

#[derive(Debug, Clone)]
pub struct EsConfig {
    /// One or more base urls, e.g. `http://localhost:9200`; requests rotate.
    pub urls: Vec<String>,
    pub basic_auth: Option<(String, String)>,
    /// Encoded API key (sent as `Authorization: ApiKey <key>`); wins over basic.
    pub api_key: Option<String>,
    /// A bulk is sent once its uncompressed NDJSON reaches this size.
    pub bulk_target_bytes: usize,
    /// Worker threads == max concurrent `_bulk` requests.
    pub max_in_flight_bulks: usize,
    /// `submit` blocks while unresolved ops (queued + in flight) exceed this.
    pub in_flight_budget_bytes: usize,
    pub gzip: bool,
    /// gzip level 0-9 (Arkime `compressESLevel`; upstream uses zlib's default 6).
    pub gzip_level: u32,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub retry_backoff_base: Duration,
    pub retry_backoff_max: Duration,
    /// true: transient failures are retried forever. false: after
    /// `max_attempts` sends an op is dead-lettered.
    pub retry_forever: bool,
    pub max_attempts: u32,
    pub dead_letter_dir: PathBuf,
    /// Partial bulks older than this are sent automatically. None = only on
    /// size / `flush()`.
    pub flush_interval: Option<Duration>,
    /// Log retries/dead letters to stderr.
    pub log: bool,
}

impl EsConfig {
    /// `url` may be a comma-separated list.
    pub fn new(url: &str) -> EsConfig {
        EsConfig {
            urls: url.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            basic_auth: None,
            api_key: None,
            bulk_target_bytes: 5 * 1024 * 1024,
            max_in_flight_bulks: 4,
            in_flight_budget_bytes: 64 * 1024 * 1024,
            gzip: true,
            gzip_level: 6,
            request_timeout: Duration::from_secs(120),
            connect_timeout: Duration::from_secs(10),
            retry_backoff_base: Duration::from_millis(250),
            retry_backoff_max: Duration::from_secs(30),
            retry_forever: true,
            max_attempts: 10,
            dead_letter_dir: PathBuf::from("es-deadletter"),
            flush_interval: Some(Duration::from_secs(5)),
            log: true,
        }
    }
}

impl Default for EsConfig {
    fn default() -> Self {
        EsConfig::new("http://localhost:9200")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Create,
    Index,
    Update,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Action::Create => "create",
            Action::Index => "index",
            Action::Update => "update",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Op {
    pub action: Action,
    pub index: String,
    pub id: Option<String>,
    /// Serialised JSON source (for Update: the update body, e.g. `{"doc":..}`),
    /// no trailing newline.
    pub body: Vec<u8>,
    /// Caller-defined grouping key for acknowledgements (e.g. source file id).
    pub tag: u64,
}

#[derive(Debug)]
pub enum Error {
    Config(String),
    Http(String),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(s) => write!(f, "es-sink config: {s}"),
            Error::Http(s) => write!(f, "es-sink http: {s}"),
            Error::Io(e) => write!(f, "es-sink io: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SinkStats {
    /// Ops acknowledged with 2xx.
    pub docs_ok: u64,
    /// `create` ops answered 409 (already present) — also success.
    pub dup: u64,
    /// Items resent (summed over retry rounds).
    pub retried_items: u64,
    /// Retry rounds (re-sent requests).
    pub retries: u64,
    pub dead_lettered: u64,
    /// `_bulk` requests attempted (including retries and splits).
    pub bulks: u64,
    pub bytes_sent_uncompressed: u64,
    pub bytes_sent_compressed: u64,
    pub elapsed: Duration,
}

/// Reply of the small JSON helpers.
#[derive(Debug, Clone)]
pub struct JsonReply {
    pub status: u16,
    /// Parsed body; a non-JSON body is returned as `Value::String`, empty as Null.
    pub body: serde_json::Value,
}

pub type AckCallback = Arc<dyn Fn(u64) + Send + Sync>;

// --------------------------------------------------------------- internals

struct Pending {
    meta: Vec<u8>, // action line incl. trailing '\n'
    op: Op,
    attempts: u32,
}

impl Pending {
    fn size(&self) -> usize {
        self.meta.len() + self.op.body.len() + 1
    }
}

#[derive(Default)]
struct TagState {
    count: u64,
    sealed: bool,
}

struct State {
    cur: Vec<Pending>,
    cur_bytes: usize,
    cur_since: Instant,
    queue: VecDeque<Vec<Pending>>,
    outstanding_bytes: usize,
    outstanding_ops: u64,
    tags: HashMap<u64, TagState>,
    shutdown: bool,
}

#[derive(Default)]
struct Counters {
    docs_ok: AtomicU64,
    dup: AtomicU64,
    retried_items: AtomicU64,
    retries: AtomicU64,
    dead_lettered: AtomicU64,
    bulks: AtomicU64,
    bytes_raw: AtomicU64,
    bytes_wire: AtomicU64,
}

struct Inner {
    cfg: EsConfig,
    client: Client,
    state: Mutex<State>,
    work_cv: Condvar,  // workers / flusher wait here
    space_cv: Condvar, // submitters and finish() wait here
    stats: Counters,
    dead: Mutex<Option<File>>,
    ack_cb: Mutex<Option<AckCallback>>,
    acked: Mutex<Vec<u64>>,
    started: Instant,
}

pub struct EsSink {
    inner: Arc<Inner>,
    threads: Vec<JoinHandle<()>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panicking callback must not wedge the sink.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn action_line(op: &Op) -> Vec<u8> {
    let mut m = serde_json::Map::new();
    m.insert("_index".into(), op.index.clone().into());
    if let Some(id) = &op.id {
        m.insert("_id".into(), id.clone().into());
    }
    let mut outer = serde_json::Map::new();
    outer.insert(op.action.name().into(), m.into());
    let mut v = serde_json::to_vec(&serde_json::Value::Object(outer)).expect("serialise action");
    v.push(b'\n');
    v
}

impl EsSink {
    pub fn new(cfg: EsConfig) -> Result<EsSink> {
        if cfg.max_in_flight_bulks == 0 || cfg.bulk_target_bytes == 0 {
            return Err(Error::Config("max_in_flight_bulks and bulk_target_bytes must be > 0".into()));
        }
        let client = Client::new(&cfg)?;
        let nworkers = cfg.max_in_flight_bulks;
        let inner = Arc::new(Inner {
            client,
            state: Mutex::new(State {
                cur: Vec::new(),
                cur_bytes: 0,
                cur_since: Instant::now(),
                queue: VecDeque::new(),
                outstanding_bytes: 0,
                outstanding_ops: 0,
                tags: HashMap::new(),
                shutdown: false,
            }),
            work_cv: Condvar::new(),
            space_cv: Condvar::new(),
            stats: Counters::default(),
            dead: Mutex::new(None),
            ack_cb: Mutex::new(None),
            acked: Mutex::new(Vec::new()),
            started: Instant::now(),
            cfg,
        });
        let mut threads = Vec::new();
        for i in 0..nworkers {
            let inn = inner.clone();
            threads.push(
                std::thread::Builder::new()
                    .name(format!("es-sink-{i}"))
                    .spawn(move || inn.worker())?,
            );
        }
        if let Some(iv) = inner.cfg.flush_interval {
            let inn = inner.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("es-sink-flush".into())
                    .spawn(move || inn.flusher(iv))?,
            );
        }
        Ok(EsSink { inner, threads })
    }

    /// Queue one op. Blocks while the in-flight byte budget is exhausted.
    /// Never drops.
    pub fn submit(&self, op: Op) {
        let inn = &*self.inner;
        let p = Pending { meta: action_line(&op), op, attempts: 0 };
        let sz = p.size();
        let mut st = lock(&inn.state);
        while st.outstanding_bytes > 0 && st.outstanding_bytes + sz > inn.cfg.in_flight_budget_bytes {
            // make sure whatever is buffered can drain so we eventually wake
            if !st.cur.is_empty() {
                Inner::push_cur(&mut st);
                inn.work_cv.notify_all();
            }
            st = inn.space_cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.outstanding_bytes += sz;
        st.outstanding_ops += 1;
        st.tags.entry(p.op.tag).or_default().count += 1;
        if st.cur.is_empty() {
            st.cur_since = Instant::now();
        }
        st.cur_bytes += sz;
        st.cur.push(p);
        if st.cur_bytes >= inn.cfg.bulk_target_bytes {
            Inner::push_cur(&mut st);
            inn.work_cv.notify_all();
        }
    }

    /// Send the current partial bulk now (does not wait for it).
    pub fn flush(&self) {
        let mut st = lock(&self.inner.state);
        if !st.cur.is_empty() {
            Inner::push_cur(&mut st);
            self.inner.work_cv.notify_all();
        }
    }

    /// Declare that no more ops will be submitted for `tag`. Once every op of a
    /// sealed tag is resolved (ok, dup or dead-lettered+fsynced) the tag is
    /// reported exactly once, via the callback if set, else via `acked_tags()`.
    pub fn seal_tag(&self, tag: u64) {
        let fire = {
            let mut st = lock(&self.inner.state);
            let t = st.tags.entry(tag).or_default();
            t.sealed = true;
            if t.count == 0 {
                st.tags.remove(&tag);
                true
            } else {
                false
            }
        };
        if fire {
            self.inner.fire_acks(vec![tag]);
        }
    }

    /// Unresolved ops for `tag` (0 if unknown).
    pub fn pending_ops(&self, tag: u64) -> u64 {
        lock(&self.inner.state).tags.get(&tag).map_or(0, |t| t.count)
    }

    /// Unresolved ops overall.
    pub fn pending_total(&self) -> u64 {
        lock(&self.inner.state).outstanding_ops
    }

    /// Drain sealed tags that became fully durable (used when no callback set).
    pub fn acked_tags(&self) -> Vec<u64> {
        std::mem::take(&mut *lock(&self.inner.acked))
    }

    /// Callback invoked (from a sink worker thread, or from `seal_tag`) when a
    /// sealed tag is fully durable. Keep it cheap; never call `submit` from it.
    pub fn set_ack_callback(&self, cb: impl Fn(u64) + Send + Sync + 'static) {
        *lock(&self.inner.ack_cb) = Some(Arc::new(cb));
        // hand over anything queued before the callback existed
        let pending = self.acked_tags();
        self.inner.fire_acks(pending);
    }

    pub fn stats(&self) -> SinkStats {
        self.inner.snapshot()
    }

    /// Flush, wait until every submitted op is resolved, stop threads.
    /// With `retry_forever` this waits as long as ES is unavailable.
    pub fn finish(mut self) -> SinkStats {
        self.shutdown();
        self.inner.snapshot()
    }

    fn shutdown(&mut self) {
        if self.threads.is_empty() {
            return;
        }
        {
            let mut st = lock(&self.inner.state);
            while st.outstanding_ops > 0 {
                if !st.cur.is_empty() {
                    Inner::push_cur(&mut st);
                    self.inner.work_cv.notify_all();
                }
                st = self.inner.space_cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            st.shutdown = true;
            self.inner.work_cv.notify_all();
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        if let Some(f) = lock(&self.inner.dead).as_ref() {
            let _ = f.sync_all();
        }
    }

    // ----------------------------------------------------------- JSON helpers

    /// JSON request with the sink's retry policy for transport errors, 429 and
    /// 5xx. Other statuses (incl. 404) are returned to the caller as Ok.
    /// `Err` only when `retry_forever` is false and attempts ran out.
    pub fn request_json(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> Result<JsonReply> {
        let bytes = body.map(|b| serde_json::to_vec(b).expect("serialise json"));
        self.inner.request_json(method, path, bytes.as_deref())
    }
    /// Like `request_json` with a pre-serialised body (e.g. NDJSON for `/_bulk`).
    pub fn request_raw(&self, method: &str, path: &str, body: &[u8]) -> Result<JsonReply> {
        self.inner.request_json(method, path, Some(body))
    }
    pub fn get_json(&self, path: &str) -> Result<JsonReply> {
        self.request_json("GET", path, None)
    }
    pub fn post_json(&self, path: &str, body: &serde_json::Value) -> Result<JsonReply> {
        self.request_json("POST", path, Some(body))
    }
    pub fn put_json(&self, path: &str, body: &serde_json::Value) -> Result<JsonReply> {
        self.request_json("PUT", path, Some(body))
    }
}

impl Drop for EsSink {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Inner {
    fn push_cur(st: &mut State) {
        let b = std::mem::take(&mut st.cur);
        st.cur_bytes = 0;
        st.queue.push_back(b);
    }

    fn snapshot(&self) -> SinkStats {
        let s = &self.stats;
        SinkStats {
            docs_ok: s.docs_ok.load(Ordering::Relaxed),
            dup: s.dup.load(Ordering::Relaxed),
            retried_items: s.retried_items.load(Ordering::Relaxed),
            retries: s.retries.load(Ordering::Relaxed),
            dead_lettered: s.dead_lettered.load(Ordering::Relaxed),
            bulks: s.bulks.load(Ordering::Relaxed),
            bytes_sent_uncompressed: s.bytes_raw.load(Ordering::Relaxed),
            bytes_sent_compressed: s.bytes_wire.load(Ordering::Relaxed),
            elapsed: self.started.elapsed(),
        }
    }

    fn log(&self, msg: impl FnOnce() -> String) {
        if self.cfg.log {
            eprintln!("es-sink: {}", msg());
        }
    }

    fn worker(&self) {
        loop {
            let bulk = {
                let mut st = lock(&self.state);
                loop {
                    if let Some(b) = st.queue.pop_front() {
                        break b;
                    }
                    if st.shutdown {
                        return;
                    }
                    st = self.work_cv.wait(st).unwrap_or_else(|e| e.into_inner());
                }
            };
            self.process(bulk);
        }
    }

    fn flusher(&self, iv: Duration) {
        let tick = iv.clamp(Duration::from_millis(10), Duration::from_millis(500));
        let mut st = lock(&self.state);
        loop {
            if st.shutdown {
                return;
            }
            if !st.cur.is_empty() && st.cur_since.elapsed() >= iv {
                Inner::push_cur(&mut st);
                self.work_cv.notify_all();
            }
            st = self.work_cv.wait_timeout(st, tick).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Mark ops resolved: release budget, update tags, fire acks.
    fn resolve(&self, ops: &[Pending]) {
        if ops.is_empty() {
            return;
        }
        let mut fired = Vec::new();
        {
            let mut st = lock(&self.state);
            for p in ops {
                st.outstanding_bytes -= p.size();
                st.outstanding_ops -= 1;
                let tag = p.op.tag;
                if let Some(t) = st.tags.get_mut(&tag) {
                    t.count -= 1;
                    if t.count == 0 {
                        if t.sealed {
                            fired.push(tag);
                        }
                        st.tags.remove(&tag);
                    }
                }
            }
            self.space_cv.notify_all();
        }
        self.fire_acks(fired);
    }

    fn fire_acks(&self, tags: Vec<u64>) {
        if tags.is_empty() {
            return;
        }
        let cb = lock(&self.ack_cb).clone();
        match cb {
            Some(cb) => tags.into_iter().for_each(|t| cb(t)),
            None => lock(&self.acked).extend(tags),
        }
    }

    fn build_body(ops: &[Pending]) -> Vec<u8> {
        let mut b = Vec::with_capacity(ops.iter().map(Pending::size).sum());
        for p in ops {
            b.extend_from_slice(&p.meta);
            b.extend_from_slice(&p.op.body);
            b.push(b'\n');
        }
        b
    }

    /// Own a bulk until every op in it is resolved.
    fn process(&self, bulk: Vec<Pending>) {
        let mut stack = vec![bulk];
        while let Some(mut ops) = stack.pop() {
            let mut round = 0u32;
            while !ops.is_empty() {
                let body = Self::build_body(&ops);
                let res = self.client.request(
                    "POST",
                    &format!("/_bulk?{BULK_FILTER_PATH}"),
                    "application/x-ndjson",
                    Some(&body),
                );
                drop(body);
                self.stats.bulks.fetch_add(1, Ordering::Relaxed);

                let mut retry: Vec<Pending> = Vec::new();
                let mut last_err = String::new();
                match res {
                    Err(e) => {
                        last_err = e;
                        retry = ops;
                    }
                    Ok((reply, sent)) => {
                        self.stats.bytes_raw.fetch_add(sent.raw as u64, Ordering::Relaxed);
                        self.stats.bytes_wire.fetch_add(sent.wire as u64, Ordering::Relaxed);
                        match classify_whole(reply.status) {
                            WholeOutcome::Split => {
                                let text = String::from_utf8_lossy(&reply.body).into_owned();
                                if ops.len() == 1 {
                                    let err = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
                                    self.dead_letter(ops, reply.status, &err);
                                } else {
                                    self.log(|| {
                                        format!("bulk of {} ops got HTTP {}, splitting", ops.len(), reply.status)
                                    });
                                    let tail = ops.split_off(ops.len() / 2);
                                    stack.push(tail);
                                    stack.push(ops);
                                }
                                break;
                            }
                            WholeOutcome::Retry => {
                                last_err = format!(
                                    "HTTP {}: {}",
                                    reply.status,
                                    String::from_utf8_lossy(&reply.body[..reply.body.len().min(300)])
                                );
                                retry = ops;
                            }
                            WholeOutcome::Items => match parse_bulk_response(&reply.body) {
                                Err(e) => {
                                    last_err = e;
                                    retry = ops;
                                }
                                Ok(p) if p.items.len() != ops.len() => {
                                    if p.errors {
                                        last_err =
                                            format!("bulk reply has {} items for {} ops", p.items.len(), ops.len());
                                        retry = ops;
                                    } else {
                                        // ES says nothing failed
                                        self.stats.docs_ok.fetch_add(ops.len() as u64, Ordering::Relaxed);
                                        self.resolve(&ops);
                                    }
                                }
                                Ok(p) => {
                                    let mut done = Vec::with_capacity(ops.len());
                                    let mut dead = Vec::new();
                                    let (mut ok, mut dup) = (0u64, 0u64);
                                    for (op, item) in ops.into_iter().zip(p.items) {
                                        match classify_item(op.op.action, item.status) {
                                            Outcome::Ok => {
                                                ok += 1;
                                                done.push(op);
                                            }
                                            Outcome::Dup => {
                                                dup += 1;
                                                done.push(op);
                                            }
                                            Outcome::Retry => {
                                                if last_err.is_empty() {
                                                    last_err = format!(
                                                        "item status {}: {}",
                                                        item.status,
                                                        item.error.as_ref().map(|e| e.to_string()).unwrap_or_default()
                                                    );
                                                }
                                                retry.push(op);
                                            }
                                            Outcome::Dead => dead.push((op, item)),
                                        }
                                    }
                                    self.stats.docs_ok.fetch_add(ok, Ordering::Relaxed);
                                    self.stats.dup.fetch_add(dup, Ordering::Relaxed);
                                    self.resolve(&done);
                                    for (op, item) in dead {
                                        let err = item.error.unwrap_or(serde_json::Value::Null);
                                        self.dead_letter(vec![op], item.status, &err);
                                    }
                                }
                            },
                        }
                    }
                }

                if retry.is_empty() {
                    break;
                }
                let mut keep = Vec::with_capacity(retry.len());
                let mut exhausted = Vec::new();
                for mut p in retry {
                    p.attempts += 1;
                    if !self.cfg.retry_forever && p.attempts >= self.cfg.max_attempts {
                        exhausted.push(p);
                    } else {
                        keep.push(p);
                    }
                }
                if !exhausted.is_empty() {
                    let err = serde_json::json!({
                        "reason": format!("gave up after {} attempts", self.cfg.max_attempts),
                        "last_error": last_err,
                    });
                    self.dead_letter(exhausted, 0, &err);
                }
                ops = keep;
                if ops.is_empty() {
                    break;
                }
                self.stats.retries.fetch_add(1, Ordering::Relaxed);
                self.stats.retried_items.fetch_add(ops.len() as u64, Ordering::Relaxed);
                let wait = self.client.backoff(round);
                if round.is_multiple_of(10) {
                    self.log(|| format!("retrying {} ops in {:?} (round {}): {}", ops.len(), wait, round + 1, last_err));
                }
                std::thread::sleep(wait);
                round += 1;
            }
        }
    }

    /// Append ops to the dead-letter file and fsync, then resolve them.
    /// Retries the write forever: an op is never resolved unless durable.
    fn dead_letter(&self, ops: Vec<Pending>, status: u16, error: &serde_json::Value) {
        let mut buf = Vec::new();
        for p in &ops {
            let head = serde_json::json!({
                "action": p.op.action.name(),
                "index": p.op.index,
                "id": p.op.id,
                "tag": p.op.tag,
                "status": status,
                "error": error,
            });
            let mut line = serde_json::to_vec(&head).expect("serialise");
            line.pop(); // strip '}'
            line.extend_from_slice(b",\"body\":");
            if serde_json::from_slice::<serde::de::IgnoredAny>(&p.op.body).is_ok() {
                line.extend_from_slice(&p.op.body);
            } else {
                let s = serde_json::Value::String(String::from_utf8_lossy(&p.op.body).into_owned());
                line.extend_from_slice(&serde_json::to_vec(&s).expect("serialise"));
            }
            line.extend_from_slice(b"}\n");
            buf.extend_from_slice(&line);
        }
        let mut round = 0u32;
        while let Err(e) = self.write_dead(&buf) {
            self.log(|| format!("cannot write dead-letter file ({e}); retrying"));
            std::thread::sleep(self.client.backoff(round));
            round += 1;
        }
        self.stats.dead_lettered.fetch_add(ops.len() as u64, Ordering::Relaxed);
        self.log(|| {
            format!(
                "dead-lettered {} op(s) (status {status}) to {}: {}",
                ops.len(),
                self.cfg.dead_letter_dir.display(),
                error.to_string().chars().take(300).collect::<String>()
            )
        });
        self.resolve(&ops);
    }

    fn write_dead(&self, buf: &[u8]) -> std::io::Result<()> {
        let mut g = lock(&self.dead);
        if g.is_none() {
            std::fs::create_dir_all(&self.cfg.dead_letter_dir)?;
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let path = self
                .cfg
                .dead_letter_dir
                .join(format!("deadletter-{}-{}.ndjson", std::process::id(), ts));
            *g = Some(OpenOptions::new().create(true).append(true).open(path)?);
        }
        let f = g.as_mut().expect("dead-letter file");
        f.write_all(buf)?;
        f.sync_data()
    }

    fn request_json(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<JsonReply> {
        let mut round = 0u32;
        loop {
            let err = match self.client.request(method, path, "application/json", body) {
                Err(e) => e,
                Ok((r, _)) if r.status == 429 || r.status >= 500 => {
                    format!("HTTP {}: {}", r.status, String::from_utf8_lossy(&r.body))
                }
                Ok((r, _)) => {
                    let v = if r.body.is_empty() {
                        serde_json::Value::Null
                    } else {
                        serde_json::from_slice(&r.body).unwrap_or_else(|_| {
                            serde_json::Value::String(String::from_utf8_lossy(&r.body).into_owned())
                        })
                    };
                    return Ok(JsonReply { status: r.status, body: v });
                }
            };
            round += 1;
            if !self.cfg.retry_forever && round >= self.cfg.max_attempts {
                return Err(Error::Http(format!("{method} {path}: {err}")));
            }
            let wait = self.client.backoff(round - 1);
            self.log(|| format!("{method} {path} failed ({err}); retry in {wait:?}"));
            std::thread::sleep(wait);
        }
    }
}

#[cfg(test)]
mod tests;
