//! Postgres pool and embedded migrations.

use crate::config::DatabaseConfig;
use anyhow::Context;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use tokio_postgres::NoTls;

/// Embedded migrations, applied in order at startup and by `ark-coordinator migrate`.
pub const MIGRATIONS: &[(i32, &str, &str)] = &[
    (1, "init", include_str!("../migrations/0001_init.sql")),
    (2, "wise_retry", include_str!("../migrations/0002_wise_retry.sql")),
    (3, "partitions", include_str!("../migrations/0003_partitions.sql")),
];

const MIGRATION_LOCK: i64 = 0x41524b4d; // "ARKM"

pub fn pg_config(cfg: &DatabaseConfig) -> anyhow::Result<tokio_postgres::Config> {
    let mut pc: tokio_postgres::Config = cfg.url.parse().context("database.url")?;
    pc.options(format!("-c search_path={}", cfg.schema));
    pc.application_name("ark-coordinator");
    Ok(pc)
}

pub fn make_pool(cfg: &DatabaseConfig) -> anyhow::Result<Pool> {
    let mgr = Manager::from_config(pg_config(cfg)?, NoTls, ManagerConfig { recycling_method: RecyclingMethod::Fast });
    Ok(Pool::builder(mgr).max_size(cfg.max_connections.max(2)).build()?)
}

/// Open a dedicated (non-pooled) connection, e.g. for the leader advisory lock.
pub async fn connect_single(cfg: &DatabaseConfig) -> anyhow::Result<tokio_postgres::Client> {
    let (client, conn) = pg_config(cfg)?.connect(NoTls).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::warn!("postgres connection closed: {e}");
        }
    });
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
