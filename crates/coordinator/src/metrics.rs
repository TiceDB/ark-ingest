//! Prometheus text exposition: process counters plus gauges queried from Postgres at scrape time.

use crate::error::Result;
use crate::state::AppState;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Metrics {
    pub files_registered: AtomicU64,
    pub files_duplicate: AtomicU64,
    pub files_failed_registration: AtomicU64,
    pub leases_granted: AtomicU64,
    pub lease_stale_rejections: AtomicU64,
    pub completes: AtomicU64,
    pub releases: AtomicU64,
    pub promotions: AtomicU64,
    pub finalize_jobs_created: AtomicU64,
    pub scans: AtomicU64,
    pub scan_errors: AtomicU64,
    pub is_leader: AtomicU64,
}

pub fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

pub async fn render(st: &AppState) -> Result<String> {
    let m = &st.metrics;
    let mut o = String::new();
    let counters = [
        ("files_registered_total", &m.files_registered, "Files newly registered in the ledger"),
        ("files_duplicate_total", &m.files_duplicate, "Files marked skipped_duplicate"),
        ("files_failed_registration_total", &m.files_failed_registration, "Files that failed inspection"),
        ("leases_granted_total", &m.leases_granted, "Stream leases granted"),
        ("lease_stale_rejections_total", &m.lease_stale_rejections, "Requests rejected by fencing"),
        ("lease_completes_total", &m.completes, "Successful lease completions"),
        ("lease_releases_total", &m.releases, "Lease releases"),
        ("class_promotions_total", &m.promotions, "Streams promoted to a larger class"),
        ("finalize_jobs_created_total", &m.finalize_jobs_created, "Max-wait finalize jobs"),
        ("scans_total", &m.scans, "Completed scanner passes"),
        ("scan_errors_total", &m.scan_errors, "Scanner errors"),
    ];
    for (name, c, help) in counters {
        let _ = writeln!(o, "# HELP arkcoord_{name} {help}\n# TYPE arkcoord_{name} counter");
        let _ = writeln!(o, "arkcoord_{name} {}", c.load(Ordering::Relaxed));
    }
    let _ = writeln!(o, "# TYPE arkcoord_is_leader gauge\narkcoord_is_leader {}", m.is_leader.load(Ordering::Relaxed));

    let s = crate::api::status_snapshot(st).await?;
    let _ = writeln!(o, "# TYPE arkcoord_files gauge");
    let _ = writeln!(o, "# TYPE arkcoord_file_bytes gauge");
    if let Some(map) = s["files_by_status"].as_object() {
        for (k, v) in map {
            let _ = writeln!(o, "arkcoord_files{{status=\"{}\"}} {}", esc(k), v["files"]);
            let _ = writeln!(o, "arkcoord_file_bytes{{status=\"{}\"}} {}", esc(k), v["bytes"]);
        }
    }
    for g in ["backlog_streams", "backlog_files", "backlog_bytes", "oldest_backlog_age_seconds"] {
        let _ = writeln!(o, "# TYPE arkcoord_{g} gauge");
    }
    if let Some(map) = s["backlog"].as_object() {
        for (class, v) in map {
            let c = esc(class);
            let _ = writeln!(o, "arkcoord_backlog_streams{{class=\"{c}\"}} {}", v["streams"]);
            let _ = writeln!(o, "arkcoord_backlog_files{{class=\"{c}\"}} {}", v["files"]);
            let _ = writeln!(o, "arkcoord_backlog_bytes{{class=\"{c}\"}} {}", v["bytes"]);
            let _ = writeln!(o, "arkcoord_oldest_backlog_age_seconds{{class=\"{c}\"}} {}", v["oldest_age_seconds"]);
        }
    }
    let _ = writeln!(o, "# HELP arkcoord_wise_retry Documents tagged wise-failed by re-enrich state\n# TYPE arkcoord_wise_retry gauge");
    if let Some(map) = s["wise_retry"].as_object() {
        for (k, v) in map {
            let _ = writeln!(o, "arkcoord_wise_retry{{state=\"{}\"}} {}", esc(k), v);
        }
    }
    let _ = writeln!(o, "# TYPE arkcoord_active_leases gauge\narkcoord_active_leases {}", s["active_leases"]);
    let _ = writeln!(o, "# TYPE arkcoord_streams gauge");
    if let Some(map) = s["streams_by_state"].as_object() {
        for (k, v) in map {
            let _ = writeln!(o, "arkcoord_streams{{state=\"{}\"}} {v}", esc(k));
        }
    }
    let _ = writeln!(o, "# TYPE arkcoord_jobs gauge");
    if let Some(map) = s["jobs"].as_object() {
        for (k, v) in map {
            let (kind, state) = k.split_once('/').unwrap_or((k, ""));
            let _ = writeln!(o, "arkcoord_jobs{{kind=\"{}\",state=\"{}\"}} {v}", esc(kind), esc(state));
        }
    }
    Ok(o)
}
