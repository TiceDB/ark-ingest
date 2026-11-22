//! Leader election (Postgres session advisory lock) and the background loops it guards:
//! scanner, max-wait timer, job runner, group estimator/rebalancer.

use crate::state::AppState;
use crate::{interfaces, jobs, maxwait, scanner::Scanner};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Run forever: acquire leadership, then run background tasks while the lock connection is alive.
pub async fn run(st: AppState) {
    loop {
        match lead(&st).await {
            Ok(()) => {}
            Err(e) => tracing::warn!("leader loop: {e:#}"),
        }
        st.metrics.is_leader.store(0, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn lead(st: &AppState) -> anyhow::Result<()> {
    let client = crate::db::connect_single(&st.cfg.database).await?;
    loop {
        let got: bool = client.query_one("SELECT pg_try_advisory_lock($1)", &[&st.cfg.leader.lock_key]).await?.get(0);
        if got {
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    tracing::info!("acquired leadership");
    st.metrics.is_leader.store(1, Ordering::Relaxed);
    let mut scanner = Scanner::new(&st.cfg.scanner)?;
    let cfg = &st.cfg;
    let mut next_scan = Instant::now();
    let mut next_mw = Instant::now();
    let mut next_jobs = Instant::now();
    let mut next_rebal = Instant::now() + Duration::from_secs(cfg.groups.rebalance_interval_seconds);
    loop {
        // Losing the lock connection means losing leadership.
        client.query_one("SELECT 1", &[]).await?;
        let now = Instant::now();
        if cfg.scanner.enabled && !cfg.scanner.templates.is_empty() && now >= next_scan {
            match scanner.scan_once(st).await {
                Ok(s) if s.registered > 0 || s.errors > 0 => tracing::info!(?s, "scan"),
                Ok(_) => {}
                Err(e) => tracing::warn!("scan failed: {e}"),
            }
            next_scan = Instant::now() + Duration::from_secs(cfg.scanner.scan_interval_seconds);
        }
        if now >= next_mw {
            if let Err(e) = maxwait::tick(st).await {
                tracing::warn!("max-wait tick failed: {e}");
            }
            next_mw = Instant::now() + Duration::from_secs(cfg.max_wait.check_interval_seconds);
        }
        if now >= next_jobs {
            if let Err(e) = jobs::run_jobs_once(st).await {
                tracing::warn!("job runner failed: {e}");
            }
            if let Err(e) = crate::counters::tick(st).await {
                tracing::warn!("files doc counters: {e:#}");
            }
            next_jobs = Instant::now() + Duration::from_secs(cfg.jobs.poll_seconds);
        }
        if cfg.groups.auto_rebalance && now >= next_rebal {
            let r = async {
                interfaces::estimate_bytes_per_day(st).await?;
                interfaces::rebalance(st).await
            }
            .await;
            match r {
                Ok(m) if !m.is_empty() => tracing::info!(moves = m.len(), "groups rebalanced"),
                Ok(_) => {}
                Err(e) => tracing::warn!("rebalance failed: {e}"),
            }
            next_rebal = Instant::now() + Duration::from_secs(cfg.groups.rebalance_interval_seconds);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
