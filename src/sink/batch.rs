//! Batching and ack accounting shared by the Kafka and ClickHouse outputs.
//!
//! Documents are appended to an open batch; a batch is sealed when it reaches the output's doc or
//! byte limit (Arkime db.c: `sendMaxDocs` / `dbBulkSize`), on `flush()`, or when it has been open for
//! `flush_interval`. Sealed batches go through a bounded channel to the output's sender threads, so a
//! slow or unreachable target blocks `submit` instead of growing memory. The `Ledger` counts every
//! document from submit to its single resolution (ok / duplicate / dead-lettered).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, bounded};
use es_sink::SinkStats;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One sealed batch: the payload exactly as it goes on the wire, plus what it accounts for.
#[derive(Default, Debug)]
pub struct Batch {
    pub payload: Vec<u8>,
    pub docs: u64,
    /// (tag, docs) of the documents in the batch.
    pub tags: Vec<(u64, u64)>,
    /// `_id` of the first document (Kafka message key).
    pub first_id: Option<String>,
}

impl Batch {
    fn add_tag(&mut self, tag: u64) {
        match self.tags.last_mut() {
            Some((t, n)) if *t == tag => *n += 1,
            _ => self.tags.push((tag, 1)),
        }
    }
}

/// Per-document accounting: outstanding counts (total and per tag) and outcome counters.
#[derive(Default)]
pub struct Ledger {
    state: Mutex<LedgerState>,
    cv: Condvar,
    pub docs_ok: AtomicU64,
    pub dup: AtomicU64,
    pub dead_lettered: AtomicU64,
    pub retries: AtomicU64,
    pub retried_items: AtomicU64,
    pub requests: AtomicU64,
    pub bytes: AtomicU64,
    pub bytes_wire: AtomicU64,
    started: Mutex<Option<Instant>>,
}

#[derive(Default)]
struct LedgerState {
    outstanding: u64,
    tags: HashMap<u64, u64>,
}

/// How a batch was resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Dup,
    DeadLettered,
}

impl Ledger {
    pub fn add(&self, tag: u64) {
        let mut st = lock(&self.state);
        st.outstanding += 1;
        *st.tags.entry(tag).or_default() += 1;
        lock(&self.started).get_or_insert_with(Instant::now);
    }

    pub fn resolve(&self, b: &Batch, how: Outcome) {
        match how {
            Outcome::Ok => &self.docs_ok,
            Outcome::Dup => &self.dup,
            Outcome::DeadLettered => &self.dead_lettered,
        }
        .fetch_add(b.docs, Ordering::Relaxed);
        let mut st = lock(&self.state);
        st.outstanding = st.outstanding.saturating_sub(b.docs);
        for (t, n) in &b.tags {
            if let Some(c) = st.tags.get_mut(t) {
                *c = c.saturating_sub(*n);
                if *c == 0 {
                    st.tags.remove(t);
                }
            }
        }
        self.cv.notify_all();
    }

    pub fn pending(&self) -> u64 {
        lock(&self.state).outstanding
    }

    pub fn pending_tag(&self, tag: u64) -> u64 {
        lock(&self.state).tags.get(&tag).copied().unwrap_or(0)
    }

    /// Block until nothing is outstanding.
    pub fn wait_idle(&self) {
        let mut st = lock(&self.state);
        while st.outstanding > 0 {
            st = self.cv.wait_timeout(st, Duration::from_millis(200)).map(|r| r.0).unwrap_or_else(|e| e.into_inner().0);
        }
    }

    pub fn stats(&self) -> SinkStats {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        SinkStats {
            docs_ok: g(&self.docs_ok),
            dup: g(&self.dup),
            retried_items: g(&self.retried_items),
            retries: g(&self.retries),
            dead_lettered: g(&self.dead_lettered),
            bulks: g(&self.requests),
            bytes_sent_uncompressed: g(&self.bytes),
            bytes_sent_compressed: g(&self.bytes_wire),
            elapsed: lock(&self.started).map(|t| t.elapsed()).unwrap_or_default(),
        }
    }
}

/// Batch limits and framing.
#[derive(Clone, Debug)]
pub struct BatchConfig {
    pub max_docs: u64,
    pub max_bytes: usize,
    pub flush_interval: Duration,
    /// Sealed batches waiting for a sender (backpressure bound).
    pub queue: usize,
}

struct Open {
    cur: Batch,
    since: Instant,
}

/// Accumulates documents into batches and hands sealed batches to the sender threads.
pub struct Batcher {
    cfg: BatchConfig,
    open: Mutex<Open>,
    tx: Mutex<Option<Sender<Batch>>>,
    pub ledger: Arc<Ledger>,
    stop: Arc<AtomicBool>,
    timer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Batcher {
    /// Returns the batcher and the receiving end for the sender threads.
    pub fn new(cfg: BatchConfig, ledger: Arc<Ledger>) -> (Arc<Batcher>, Receiver<Batch>) {
        let (tx, rx) = bounded(cfg.queue.max(1));
        let b = Arc::new(Batcher {
            cfg,
            open: Mutex::new(Open { cur: Batch::default(), since: Instant::now() }),
            tx: Mutex::new(Some(tx)),
            ledger,
            stop: Arc::new(AtomicBool::new(false)),
            timer: Mutex::new(None),
        });
        let weak = Arc::downgrade(&b);
        let stop = b.stop.clone();
        let iv = b.cfg.flush_interval;
        let h = std::thread::Builder::new()
            .name("ark-sink-flush".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                    let Some(b) = weak.upgrade() else { break };
                    let due = {
                        let o = lock(&b.open);
                        o.cur.docs > 0 && o.since.elapsed() >= iv
                    };
                    if due {
                        b.flush();
                    }
                }
            })
            .ok();
        *lock(&b.timer) = h;
        (b, rx)
    }

    /// Append one framed document. `frame` writes the document's bytes into the payload.
    pub fn push(&self, tag: u64, id: Option<&str>, len_hint: usize, frame: impl FnOnce(&mut Vec<u8>)) {
        self.ledger.add(tag);
        let sealed = {
            let mut o = lock(&self.open);
            // seal first if this document would overflow the batch (a single huge doc still goes alone)
            let full = o.cur.docs > 0 && o.cur.payload.len() + len_hint > self.cfg.max_bytes;
            let s = if full { Some(self.take(&mut o)) } else { None };
            if o.cur.docs == 0 {
                o.since = Instant::now();
                o.cur.first_id = id.map(|s| s.to_string());
            }
            frame(&mut o.cur.payload);
            o.cur.docs += 1;
            o.cur.add_tag(tag);
            let s2 = if o.cur.docs >= self.cfg.max_docs || o.cur.payload.len() >= self.cfg.max_bytes { Some(self.take(&mut o)) } else { None };
            (s, s2)
        };
        // send outside the lock: a full queue blocks only this producer
        if let Some(b) = sealed.0 {
            self.send(b);
        }
        if let Some(b) = sealed.1 {
            self.send(b);
        }
    }

    fn take(&self, o: &mut Open) -> Batch {
        std::mem::take(&mut o.cur)
    }

    fn send(&self, b: Batch) {
        let tx = lock(&self.tx).clone();
        match tx {
            Some(tx) => {
                if let Err(e) = tx.send(b) {
                    // senders gone (shutdown): nothing can deliver it any more
                    eprintln!("ERROR - sink closed with {} documents unsent", e.0.docs);
                    self.ledger.resolve(&e.0, Outcome::DeadLettered);
                }
            }
            None => {
                eprintln!("ERROR - sink closed with {} documents unsent", b.docs);
                self.ledger.resolve(&b, Outcome::DeadLettered);
            }
        }
    }

    pub fn flush(&self) {
        let b = {
            let mut o = lock(&self.open);
            if o.cur.docs == 0 {
                return;
            }
            self.take(&mut o)
        };
        self.send(b);
    }

    /// Flush, wait for every document to resolve, close the channel (sender threads then exit).
    pub fn close(&self) {
        self.flush();
        self.ledger.wait_idle();
        self.stop.store(true, Ordering::Relaxed);
        lock(&self.tx).take();
        if let Some(h) = lock(&self.timer).take() {
            let _ = h.join();
        }
    }
}

/// Exponential backoff with jitter: 100ms .. 30s.
pub fn backoff(attempt: u32) -> Duration {
    let base = 100u64 << attempt.min(9);
    let ms = base.min(30_000);
    let jitter = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos() as u64 % (ms / 4 + 1)).unwrap_or(0);
    Duration::from_millis(ms - ms / 8 + jitter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_by_docs_and_bytes() {
        let ledger = Arc::new(Ledger::default());
        let (b, rx) = Batcher::new(BatchConfig { max_docs: 3, max_bytes: 20, flush_interval: Duration::from_secs(60), queue: 64 }, ledger.clone());
        for i in 0..7u64 {
            b.push(i % 2, Some(&format!("id{i}")), 4, |p| p.extend_from_slice(b"abc\n"));
        }
        // 3 + 3 sealed by doc count, 1 open
        let a = rx.try_recv().unwrap();
        assert_eq!((a.docs, a.first_id.as_deref(), a.tags.len()), (3, Some("id0"), 3));
        assert_eq!(rx.try_recv().unwrap().docs, 3);
        assert!(rx.try_recv().is_err());
        assert_eq!(ledger.pending(), 7);
        b.flush();
        let c = rx.try_recv().unwrap();
        assert_eq!(c.docs, 1);
        ledger.resolve(&a, Outcome::Ok);
        assert_eq!(ledger.pending(), 4);
        assert_eq!(ledger.pending_tag(0), 2);
        // byte limit: 6 docs of 4 bytes with max 20 -> 5 + 1
        let ledger = Arc::new(Ledger::default());
        let (b, rx) = Batcher::new(BatchConfig { max_docs: 100, max_bytes: 20, flush_interval: Duration::from_secs(60), queue: 64 }, ledger);
        for _ in 0..6 {
            b.push(0, None, 4, |p| p.extend_from_slice(b"abc\n"));
        }
        assert_eq!(rx.try_recv().unwrap().docs, 5);
    }

    #[test]
    fn timer_flushes() {
        let ledger = Arc::new(Ledger::default());
        let (b, rx) = Batcher::new(BatchConfig { max_docs: 100, max_bytes: 1 << 20, flush_interval: Duration::from_millis(200), queue: 4 }, ledger);
        b.push(0, None, 2, |p| p.extend_from_slice(b"{}"));
        let got = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(got.docs, 1);
    }
}
