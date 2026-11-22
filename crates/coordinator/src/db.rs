//! Postgres pool and embedded migrations.

use crate::config::DatabaseConfig;
use crate::pgtls::PgTarget;
use anyhow::Context;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};

/// Embedded migrations, applied in order at startup and by `ark-coordinator migrate`.
pub const MIGRATIONS: &[(i32, &str, &str)] = &[
    (1, "init", include_str!("../migrations/0001_init.sql")),
    (2, "wise_retry", include_str!("../migrations/0002_wise_retry.sql")),
    (3, "partitions", include_str!("../migrations/0003_partitions.sql")),
    (4, "files_counters", include_str!("../migrations/0004_files_counters.sql")),
];

const MIGRATION_LOCK: i64 = 0x41524b4d; // "ARKM"

/// The coordinator database: URL (with libpq `sslmode`/`sslrootcert`, see pgtls.rs), schema as
/// search_path.
pub fn pg_target(cfg: &DatabaseConfig) -> anyhow::Result<PgTarget> {
    let mut t = PgTarget::parse(&cfg.url, false).context("database.url")?;
    t.config.options(format!("-c search_path={}", cfg.schema));
    t.config.application_name("ark-coordinator");
    Ok(t)
}

pub fn make_pool(cfg: &DatabaseConfig) -> anyhow::Result<Pool> {
    let t = pg_target(cfg)?;
    let mgr = Manager::from_connect(t.config, t.connector, ManagerConfig { recycling_method: RecyclingMethod::Fast });
    Ok(Pool::builder(mgr).max_size(cfg.max_connections.max(2)).build()?)
}

/// Open a dedicated (non-pooled) connection, e.g. for the leader advisory lock.
pub async fn connect_single(cfg: &DatabaseConfig) -> anyhow::Result<tokio_postgres::Client> {
    let (client, _conn) = pg_target(cfg)?.connect().await?;
    Ok(client)
}

/// Create the schema if needed and apply pending migrations (serialised by an advisory lock).
pub async fn migrate(pool: &Pool, cfg: &DatabaseConfig) -> anyhow::Result<Vec<i32>> {
    let mut client = pool.get().await?;
    client.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS \"{}\"", cfg.schema)).await.context("create schema")?;
    let tx = client.transaction().await?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK]).await?;
    tx.batch_execute(
        "CREATE TABLE IF NOT EXISTS coordinator_migrations (
             version INTEGER PRIMARY KEY, name TEXT NOT NULL,
             applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
    )
    .await?;
    let rows = tx.query("SELECT version FROM coordinator_migrations", &[]).await?;
    let done: Vec<i32> = rows.iter().map(|r| r.get(0)).collect();
    let mut applied = vec![];
    for (v, name, sql) in MIGRATIONS {
        if done.contains(v) {
            continue;
        }
        tx.batch_execute(sql).await.with_context(|| format!("migration {v} {name}"))?;
        tx.execute("INSERT INTO coordinator_migrations (version, name) VALUES ($1, $2)", &[v, name]).await?;
        applied.push(*v);
    }
    tx.commit().await?;
    Ok(applied)
}
