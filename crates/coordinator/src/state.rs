//! Shared application state.

use crate::config::Config;
use crate::es::EsClient;
use crate::metrics::Metrics;
use deadpool_postgres::Pool;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub pool: Pool,
    pub metrics: Arc<Metrics>,
    pub es: EsClient,
}

impl AppState {
    pub fn new(cfg: Config, pool: Pool) -> anyhow::Result<AppState> {
        let es = EsClient::new(&cfg.elasticsearch)?;
        Ok(AppState { cfg: Arc::new(cfg), pool, metrics: Arc::new(Metrics::default()), es })
    }
}
