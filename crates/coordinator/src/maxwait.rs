//! Max-wait finalization (PLAN §4.3): streams in state `waiting` whose last file arrived longer than
//! their max-wait ago get a `finalize` job; workers pick it up as a `finalize` lease.

use crate::config::MaxWaitConfig;
use crate::error::Result;
use crate::metrics::inc;
use crate::state::AppState;
use tokio_postgres::GenericClient;

/// Effective max-wait: explicit per-interface value, else `learnFactor × median inter-arrival` of
/// the last `learnSamples` files, else the default; learned/default values are clamped to bounds.
pub fn effective_max_wait(cfg: &MaxWaitConfig, explicit: Option<i64>, arrivals: &[f64]) -> u64 {
    if let Some(v) = explicit {
        return v.max(0) as u64;
    }
    let mut gaps: Vec<f64> = arrivals.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
    let v = if gaps.len() >= 2 {
        gaps.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let med = gaps[gaps.len() / 2];
        (med * cfg.learn_factor) as u64
    } else {
        cfg.default_seconds
    };
    v.clamp(cfg.min_seconds, cfg.max_seconds)
}

pub async fn max_wait_for(st: &AppState, c: &impl GenericClient, iface: &str) -> Result<u64> {
    let explicit: Option<i64> = c
        .query_opt("SELECT max_wait_secs FROM interfaces WHERE id = $1", &[&iface])
        .await?
        .and_then(|r| r.get(0));
    let n = st.cfg.max_wait.learn_samples.max(3) as i64;
    let rows = c
        .query(
            "SELECT extract(epoch from registered_at)::float8 FROM files_ledger
             WHERE interface_id = $1 AND status <> 'skipped_duplicate'
             ORDER BY registered_at DESC LIMIT $2",
            &[&iface, &n],
        )
        .await?;
    let mut arrivals: Vec<f64> = rows.iter().map(|r| r.get(0)).collect();
    arrivals.reverse();
    Ok(effective_max_wait(&st.cfg.max_wait, explicit, &arrivals))
}

/// One timer pass. Returns the number of finalize jobs created.
pub async fn tick(st: &AppState) -> Result<usize> {
    let candidates: Vec<(String, f64)> = {
        let c = st.pool.get().await?;
        c.query(
            "SELECT s.interface_id,
                    extract(epoch from now() - COALESCE(s.last_file_at, s.last_complete_at, s.updated_at))::float8
             FROM streams s JOIN interfaces i ON i.id = s.interface_id
             WHERE s.state = 'waiting' AND NOT s.finalize_requested AND NOT i.deleting
               AND (s.lease_owner IS NULL OR s.lease_expires < now())
               AND NOT EXISTS (SELECT 1 FROM files_ledger f WHERE f.interface_id = s.interface_id
                               AND f.status IN ('queued','processing') AND f.reparse_job_id IS NULL)",
            &[],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect()
    };
    let mut created = 0;
    for (iface, idle) in candidates {
        let mut c = st.pool.get().await?;
        let mw = max_wait_for(st, &**c, &iface).await?;
        if idle < mw as f64 {
            continue;
        }
        let tx = c.transaction().await?;
        let still = tx
            .query_opt(
                "SELECT 1 FROM streams WHERE interface_id = $1 AND state = 'waiting' AND NOT finalize_requested
                   AND (lease_owner IS NULL OR lease_expires < now()) FOR UPDATE SKIP LOCKED",
                &[&iface],
            )
            .await?;
        if still.is_none() {
            continue;
        }
        let params = serde_json::json!({"reason": "max_wait", "max_wait_seconds": mw, "idle_seconds": idle});
        let job: i64 = tx
            .query_one(
                "INSERT INTO jobs (kind, state, interface_id, params) VALUES ('finalize', 'pending', $1, $2) RETURNING id",
                &[&iface, &params],
            )
            .await?
            .get(0);
        tx.execute(
            "UPDATE streams SET finalize_requested = true, finalize_job_id = $2, updated_at = now()
             WHERE interface_id = $1",
            &[&iface, &job],
        )
        .await?;
        tx.commit().await?;
        inc(&st.metrics.finalize_jobs_created);
        tracing::info!(interface = %iface, job, max_wait = mw, idle, "max-wait finalize scheduled");
        created += 1;
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn learned() {
        let cfg = MaxWaitConfig::default();
        assert_eq!(effective_max_wait(&cfg, Some(5), &[]), 5);
        assert_eq!(effective_max_wait(&cfg, None, &[]), 3600);
        // hourly files → 2h
        assert_eq!(effective_max_wait(&cfg, None, &[0.0, 3600.0, 7200.0, 10800.0]), 7200);
        // every minute → clamped to 15 min
        assert_eq!(effective_max_wait(&cfg, None, &[0.0, 60.0, 120.0]), 900);
    }
}
