//! ark-coordinator: the ark-ingest control plane (PLAN §4.1–4.3, §4.8, §4.10, §4.11, §4.14, §8).
//!
//! HTTP API (JSON; packet times are ns since the epoch unless noted):
//! - `POST /v1/files` manifest `{interface, path, sha256?, first_ts?, last_ts? (seconds), sequence?,
//!   final?, meta?}` → 201/200 `{file_id, status, existing, duplicate_of, node, error}` after commit.
//! - `GET /v1/files?status=a,b&interface=&after_id=&limit=`, `GET /v1/files/{id}`
//! - `POST /v1/lease {worker_id, class, capacity?, max_files?, max_bytes?, cluster_db?}` → `{leases:[Lease],
//!   files_counters?}` (`cluster_db: "postgres"`: merged files doc counters to write, counters.rs);
//!   `POST /v1/files_counters/applied {ids}` acknowledges them.
//! - `POST /v1/lease/{stream}/heartbeat {gen, checkpoint_ref?}` (progress checkpoint, becomes the resume
//!   point if the lease expires); `.../filenum {gen, file_id, num}` (Arkime file number allocated by the
//!   worker, first one wins, returned); `.../complete {gen, files:[{file_id, status,
//!   accounting?, blake3_full?, last_ts?, packets?, arkime_file_num?, error?}], checkpoint_ref,
//!   watermark, state: waiting|finalized, deadletters?}`; `.../release {gen, reason, checkpoint_ref?}`
//!   — stale generations get 409. `filenum` with `key` records the number of one rewritten output of the
//!   file (`file_nums`, returned in later leases as `files[].nums`).
//! - Partitioned streams (PLAN §4.4): a lease with `partition: {index, count}` is one hash partition of
//!   the stream's batch; heartbeat/filenum/complete/release then carry `partition: index` and the
//!   partition lease's `gen`. The last partition's `complete` merges all results and commits the batch.
//! - `GET /v1/status`, `GET /v1/interfaces`, `GET|PATCH /v1/interfaces/{id}`,
//!   `POST /v1/interfaces/{id}/delete {delete_pcaps?}`, `POST /v1/reparse {interface, from, to}`
//!   (seconds), `POST /v1/groups/rebalance`, `GET /v1/jobs`, `GET /v1/jobs/{id}`, `/metrics`, `/healthz`.
//! - WISE backfill (`reenrich.rs`): `complete` also takes `wise_retry: [{index, id, values}]`;
//!   `POST /v1/wise_retry {interface, items}`, `GET /v1/wise_retry?state=&interface=&limit=`,
//!   `POST /v1/reenrich {interface?, max_attempts?}` (job), `.../{job}/claim {worker_id, limit}`,
//!   `.../{job}/results {results:[{id, outcome: done|skipped|retry|failed, error?}]}`, `.../{job}/finish`.

pub mod api;
pub mod config;
pub mod counters;
pub mod db;
pub mod error;
pub mod es;
pub mod interfaces;
pub mod jobs;
pub mod leader;
pub mod lease;
pub mod maxwait;
pub mod metrics;
pub mod naming;
pub mod pcapinfo;
pub mod pgtls;
pub mod reenrich;
pub mod registry;
pub mod scanner;
pub mod state;

pub use config::Config;
pub use state::AppState;

/// Connect, migrate and build the shared state.
pub async fn init(cfg: Config) -> anyhow::Result<AppState> {
    let pool = db::make_pool(&cfg.database)?;
    let applied = db::migrate(&pool, &cfg.database).await?;
    if !applied.is_empty() {
        tracing::info!(?applied, "applied migrations");
    }
    let st = AppState::new(cfg, pool)?;
    interfaces::sync_config(&st).await?;
    Ok(st)
}
