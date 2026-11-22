//! Prometheus metrics of the worker (`arkworker_*`, see deploy/grafana/gen_dashboard.py).

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct Metrics {
    pub packets_read: AtomicU64,
    pub bytes_read: AtomicU64,
    pub sessions: AtomicU64,
    pub docs_emitted: AtomicU64,
    pub docs_acked: AtomicU64,
    pub docs_dup: AtomicU64,
    pub docs_dead: AtomicU64,
    pub drafts: AtomicU64,
    pub open_sessions: AtomicU64,
    pub spill_writes: AtomicU64,
    pub spill_restores: AtomicU64,
    pub spill_bytes: AtomicU64,
    pub unspillable_bytes: AtomicU64,
    pub blocked_ms: AtomicU64,
    pub es_pending: AtomicU64,
    pub es_bulks: AtomicU64,
    pub es_retries: AtomicU64,
    pub leases_active: AtomicU64,
    pub checkpoint_bytes: AtomicU64,
    /// counters with one label: (metric, label) -> value
    events: Mutex<BTreeMap<(&'static str, String), u64>>,
    /// stream -> state
    lease_state: Mutex<BTreeMap<String, &'static str>>,
    ckpt_hist: Mutex<Hist>,
}

const BUCKETS: [f64; 12] = [0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0];

#[derive(Default)]
struct Hist {
    counts: [u64; 12],
    sum: f64,
    n: u64,
}

impl Metrics {
    pub fn add(&self, c: &AtomicU64, v: u64) {
        c.fetch_add(v, Relaxed);
    }

    /// `arkworker_<metric>{<label>}` += 1
    pub fn event(&self, metric: &'static str, label: &str) {
        *self.events.lock().unwrap().entry((metric, label.to_string())).or_default() += 1;
    }

    pub fn set_lease_state(&self, stream: &str, state: Option<&'static str>) {
        let mut m = self.lease_state.lock().unwrap();
        match state {
            Some(s) => {
                m.insert(stream.to_string(), s);
            }
            None => {
                m.remove(stream);
            }
        }
        self.leases_active.store(m.len() as u64, Relaxed);
    }

    pub fn checkpoint_seconds(&self, s: f64) {
        let mut h = self.ckpt_hist.lock().unwrap();
        for (i, b) in BUCKETS.iter().enumerate() {
            if s <= *b {
                h.counts[i] += 1;
            }
        }
        h.sum += s;
        h.n += 1;
    }

    pub fn render(&self, worker: &str, class: &str) -> String {
        let l = format!("worker=\"{worker}\",class=\"{class}\"");
        let mut o = String::new();
        let mut typed: std::collections::HashSet<String> = Default::default();
        let mut put = |name: &str, typ: &str, lab: &str, v: String| {
            if typed.insert(name.to_string()) {
                o.push_str(&format!("# TYPE {name} {typ}\n"));
            }
            o.push_str(&format!("{name}{{{l}{}{lab}}} {v}\n", if lab.is_empty() { "" } else { "," }));
        };
        let g = |c: &AtomicU64| c.load(Relaxed).to_string();
        put("arkworker_packets_read_total", "counter", "", g(&self.packets_read));
        put("arkworker_bytes_read_total", "counter", "", g(&self.bytes_read));
        put("arkworker_sessions_total", "counter", "", g(&self.sessions));
        for (r, c) in [
            ("emitted", &self.docs_emitted),
            ("acked", &self.docs_acked),
            ("dup_409", &self.docs_dup),
            ("dead_lettered", &self.docs_dead),
            ("draft", &self.drafts),
        ] {
            put("arkworker_docs_total", "counter", &format!("result=\"{r}\""), g(c));
        }
        put("arkworker_open_sessions", "gauge", "", g(&self.open_sessions));
        put("arkworker_spill_writes_total", "counter", "", g(&self.spill_writes));
        put("arkworker_spill_restores_total", "counter", "", g(&self.spill_restores));
        put("arkworker_spill_bytes", "gauge", "", g(&self.spill_bytes));
        put("arkworker_unspillable_bytes", "gauge", "", g(&self.unspillable_bytes));
        put("arkworker_input_blocked_seconds_total", "counter", "", format!("{:.3}", self.blocked_ms.load(Relaxed) as f64 / 1000.0));
        put("arkworker_es_pending_ops", "gauge", "", g(&self.es_pending));
        put("arkworker_es_bulks_total", "counter", "", g(&self.es_bulks));
        put("arkworker_es_retries_total", "counter", "", g(&self.es_retries));
        put("arkworker_leases_active", "gauge", "", g(&self.leases_active));
        put("arkworker_checkpoint_bytes_total", "counter", "", g(&self.checkpoint_bytes));
        let tags = crate::mem::heap_by_tag();
        for (n, v) in crate::mem::TAG_NAMES.iter().zip(tags) {
            put("arkworker_memory_bytes", "gauge", &format!("subsystem=\"{n}\""), v.max(0).to_string());
        }
        put("arkworker_memory_bytes", "gauge", "subsystem=\"python\"", crate::mem::external_heap().max(0).to_string());
        put("arkworker_rss_bytes", "gauge", "", crate::mem::rss().to_string());
        if let Some(b) = crate::mem::budget() {
            put("arkworker_memory_budget_bytes", "gauge", "", b.limit.to_string());
            put("arkworker_memory_pressure_level", "gauge", "", (b.pressure() as u8).to_string());
        }
        for ((m, lab), v) in self.events.lock().unwrap().iter() {
            put(m, "counter", lab, v.to_string());
        }
        for (s, st) in self.lease_state.lock().unwrap().iter() {
            put("arkworker_lease_state", "gauge", &format!("stream=\"{s}\",state=\"{st}\""), "1".into());
        }
        let h = self.ckpt_hist.lock().unwrap();
        o.push_str("# TYPE arkworker_checkpoint_seconds histogram\n");
        for (i, b) in BUCKETS.iter().enumerate() {
            o.push_str(&format!("arkworker_checkpoint_seconds_bucket{{{l},le=\"{b}\"}} {}\n", h.counts[i]));
        }
        o.push_str(&format!("arkworker_checkpoint_seconds_bucket{{{l},le=\"+Inf\"}} {}\n", h.n));
        o.push_str(&format!("arkworker_checkpoint_seconds_sum{{{l}}} {}\n", h.sum));
        o.push_str(&format!("arkworker_checkpoint_seconds_count{{{l}}} {}\n", h.n));
        o
    }
}

/// Serve `GET /metrics` (and `/healthz`) on `addr` in a background thread.
pub fn serve(addr: &str, m: &'static Metrics, worker: String, class: String) -> std::io::Result<()> {
    let l = std::net::TcpListener::bind(addr)?;
    std::thread::Builder::new().name("metrics".into()).spawn(move || {
        for c in l.incoming().flatten() {
            let mut c = c;
            let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = [0u8; 2048];
            let n = c.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let (code, body) = if req.starts_with("GET /metrics") {
                ("200 OK", m.render(&worker, &class))
            } else if req.starts_with("GET /healthz") {
                ("200 OK", "ok\n".to_string())
            } else {
                ("404 Not Found", "not found\n".to_string())
            };
            let _ = write!(
                c,
                "HTTP/1.1 {code}\r\ncontent-type: text/plain; version=0.0.4\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    })?;
    Ok(())
}
