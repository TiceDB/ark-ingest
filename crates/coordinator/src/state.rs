//! Shared application state.

use crate::config::Config;
use crate::es::EsClient;
use crate::metrics::Metrics;
use crate::pgtls::PgTarget;
use deadpool_postgres::Pool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub pool: Pool,
    pub metrics: Arc<Metrics>,
    pub es: EsClient,
    /// The workers' Postgres cluster db (`elasticsearch.clusterDbUrl`), TLS settings parsed.
    pub cluster_pg: Option<PgTarget>,
}

impl AppState {
    pub fn new(cfg: Config, pool: Pool) -> anyhow::Result<AppState> {
        let es = EsClient::new(&cfg.elasticsearch)?;
        let cluster_pg = match cfg.elasticsearch.cluster_db_url.as_deref().filter(|u| u.starts_with("postgres")) {
            Some(u) => {
                let prefix = &cfg.elasticsearch.prefix;
                anyhow::ensure!(
                    prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                    "elasticsearch.prefix '{prefix}' isn't a Postgres table prefix (clusterDbUrl)"
                );
                let mut t = PgTarget::parse(u, true).map_err(|e| anyhow::anyhow!("elasticsearch.clusterDbUrl: {e:#}"))?;
                t.config.application_name("ark-coordinator");
                Some(t)
            }
            None => None,
        };
        Ok(AppState { cfg: Arc::new(cfg), pool, metrics: Arc::new(Metrics::default()), es, cluster_pg })
    }
}
