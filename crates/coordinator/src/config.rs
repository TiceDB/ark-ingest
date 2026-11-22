//! Coordinator configuration. This file is the single place where every option and its default is
//! documented. Keys are camelCase in YAML; unknown keys are an error.
//!
//! `ark-coordinator print-default-config` prints the effective defaults as YAML.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct Config {
    /// HTTP listen address for the API and `/metrics`. Default `0.0.0.0:8090`.
    pub listen: String,
    pub database: DatabaseConfig,
    pub leases: LeaseConfig,
    /// Worker classes, ordered from smallest to largest. A `budget_exhausted` release promotes the
    /// stream to the next class in this list. Default: small, standard, large (weight 1.0 each).
    pub classes: Vec<ClassConfig>,
    /// Class given to newly seen interfaces. Default `standard`.
    pub default_class: String,
    pub scanner: ScannerConfig,
    pub manifest: ManifestConfig,
    pub registration: RegistrationConfig,
    pub max_wait: MaxWaitConfig,
    pub nodes: NodeConfig,
    /// `shared` (default): `<prefix>sessions3-*`; `grouped`: `<prefix>gNNN_sessions3-*` (PLAN §4.11).
    pub index_mode: IndexMode,
    pub groups: GroupConfig,
    pub elasticsearch: EsConfig,
    pub jobs: JobsConfig,
    pub leader: LeaderConfig,
    /// Static per-interface settings, applied when the interface is created and at every startup.
    pub interfaces: BTreeMap<String, InterfaceOverride>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct DatabaseConfig {
    /// Postgres URL. Default `postgres://arkingest:arkingest@localhost/arkingest`.
    pub url: String,
    /// Schema holding all coordinator tables (created if missing). Default `public`.
    pub schema: String,
    /// Connection pool size. Default 16.
    pub max_connections: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct LeaseConfig {
    /// Lease time-to-live; workers heartbeat every ~ttl/6. Default 60.
    pub ttl_seconds: u32,
    /// Max files per batch (a whole overlap group is always included). Default 64.
    pub max_batch_files: u32,
    /// Max bytes per batch (a whole overlap group is always included). Default 64 GiB.
    pub max_batch_bytes: u64,
    /// Workers may also take streams of *smaller* classes when their own class has no work. Default true.
    pub allow_lower_classes: bool,
    /// Max streams granted in one `POST /v1/lease` (`capacity` is clamped to this). Default 64.
    pub max_capacity: u32,
    /// Hash-partitioned processing (PLAN §4.4): a batch whose data rate (sum of file sizes over the
    /// packet time span of the batch) exceeds this many bytes per hour is split into
    /// `ceil(rate / threshold)` partition leases (at most `maxPartitions`). 0 = off (default).
    /// An interface policy `partitions: K` sets K explicitly (1 = never partition).
    pub partition_bytes_per_hour: u64,
    /// Upper bound for automatic and explicit partition counts. Default 16.
    pub max_partitions: u32,
    /// Merged files doc counters handed to a worker (Postgres cluster db without
    /// `elasticsearch.clusterDbUrl`) and not acknowledged are handed out again after this many seconds.
    /// Default 30.
    pub files_counters_resend_seconds: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct ClassConfig {
    pub name: String,
    /// Fairness weight: candidate streams are ordered by `backlog_age × weight × interface priority`.
    pub weight: f64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct ScannerConfig {
    /// Run the path-convention scanner (leader only). Default true (no-op without templates).
    pub enabled: bool,
    /// Path templates. Placeholders: `{interface}` (required, one path segment), `{yyyy}`, `{mm}`,
    /// `{dd}`, `{hh}`, `{any}` (one segment, ignored), `{a,b,c}` alternatives, `*` (within a segment),
    /// `**` (any number of segments). Example:
    /// `/data/incoming/{interface}/**/*.{pcap,pcapng,pcap.gz,pcap.zst}`. Default `[]`.
    pub templates: Vec<String>,
    /// Full scan interval (the scan is the source of truth; no inotify). Default 30.
    pub scan_interval_seconds: u64,
    /// File is ready when size+mtime are unchanged and mtime is at least this old. Default 60.
    pub ready_quiet_seconds: u64,
    /// Sidecar marker suffix; `<file><suffix>` existing makes the file ready immediately. Default `.done`.
    pub done_marker_suffix: String,
    /// Only register files that have a done marker. Default false.
    pub require_done_marker: bool,
    /// Follow symlinked directories while walking. Default false.
    pub follow_symlinks: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct ManifestConfig {
    /// Manifest paths must start with one of these prefixes (empty = any absolute path). Default `[]`.
    pub allowed_path_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DupScope {
    Global,
    Interface,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct RegistrationConfig {
    /// Duplicate detection scope (PLAN §4.8.1): `global` (default) or `interface`.
    pub dup_scope: DupScope,
    /// Bytes read from the tail of an uncompressed file to find `last_ts` cheaply. Default 256 KiB.
    pub tail_scan_bytes: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct MaxWaitConfig {
    /// Used when an interface has too little history and no explicit `maxWaitSeconds`. Default 3600.
    pub default_seconds: u64,
    /// Lower bound for the learned/default value. Default 900 (15 min).
    pub min_seconds: u64,
    /// Upper bound for the learned/default value. Default 93600 (26 h).
    pub max_seconds: u64,
    /// Learned max-wait = factor × median inter-arrival of recent files. Default 2.0.
    pub learn_factor: f64,
    /// Number of recent files used for learning (needs ≥ 3). Default 20.
    pub learn_samples: u32,
    /// Timer period. Default 30.
    pub check_interval_seconds: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct NodeConfig {
    /// Arkime node name template; `{interface}` is replaced and the result sanitised to
    /// `[A-Za-z0-9._-]` (other characters become `_`). Default `if-{interface}`.
    pub template: String,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IndexMode {
    Shared,
    Grouped,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct GroupConfig {
    /// Target bytes/day per group (bin capacity). Default 30 GiB.
    pub target_bytes_per_day: u64,
    /// Maximum number of groups; when full, the least-loaded group is used. Default 1000.
    pub max_groups: u32,
    /// Initial bytes/day estimate for a new interface. Default 1 GiB.
    pub default_interface_bytes_per_day: u64,
    /// Window used to re-estimate bytes/day from the ledger. Default 7.
    pub estimate_window_days: u32,
    /// Periodically re-estimate and rebalance overloaded groups (leader). Default false.
    pub auto_rebalance: bool,
    /// Period of the estimator/rebalancer. Default 3600.
    pub rebalance_interval_seconds: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct EsConfig {
    /// Elasticsearch URL (http only in this build). Default `http://localhost:9200`.
    pub url: String,
    /// Arkime index prefix incl. trailing `_`. Default `arkime_`.
    pub prefix: String,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Per-request timeout. Default 60.
    pub timeout_seconds: u64,
    /// `requests_per_second` for `_delete_by_query` (-1 = unthrottled). Default -1.
    pub delete_requests_per_second: f64,
    /// Arkime 7 Postgres cluster db of the workers (`dbUrl=postgres://...`, tables `<prefix>files`, ...):
    /// the node delete job removes the files/sequence/stats/dstats rows there instead of ES docs.
    pub cluster_db_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct JobsConfig {
    /// Job runner period (delete jobs, task polling). Default 5.
    pub poll_seconds: u64,
    /// Allow deleting pcap files on disk when a delete request asks for it. Default false.
    pub allow_pcap_deletion: bool,
    /// Re-run `_delete_by_query` up to this many times if documents remain. Default 3.
    pub delete_verify_attempts: u32,
    /// Grouped mode: when the deleted interface is (and always was) the only live member of an index
    /// group, drop that group's indices by name instead of `_delete_by_query`. Default true.
    pub drop_dedicated_groups: bool,
    /// Grouped mode: also `_delete_by_query` the shared `<prefix>sessions3-*` indices (data written
    /// before switching from shared to grouped). A term query on a node with no documents is cheap.
    /// Default true.
    pub delete_include_shared_indices: bool,
    /// After `_delete_by_query`, start `_forcemerge?only_expunge_deletes=true` on the affected indices
    /// (background task, not awaited; heavy I/O — see docs/DELETION.md). Default false.
    pub expunge_deletes: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct LeaderConfig {
    /// Background tasks (scanner, max-wait timer, jobs) run only on the replica holding this
    /// Postgres advisory lock. Default 0x41524b43 ("ARKC").
    pub lock_key: i64,
    /// Run background tasks at all (API-only replica when false). Default true.
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
pub struct InterfaceOverride {
    pub class: Option<String>,
    pub max_wait_seconds: Option<u64>,
    /// Fairness multiplier. Default 1.0.
    pub priority: Option<f64>,
    pub bytes_per_day: Option<u64>,
    /// Free-form policy JSON passed to workers with each lease (e.g. lateFilePolicy).
    pub policies: Option<serde_json::Value>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "0.0.0.0:8090".into(),
            database: DatabaseConfig::default(),
            leases: LeaseConfig::default(),
            classes: ["small", "standard", "large"].iter().map(|n| ClassConfig { name: (*n).into(), weight: 1.0 }).collect(),
            default_class: "standard".into(),
            scanner: ScannerConfig::default(),
            manifest: ManifestConfig::default(),
            registration: RegistrationConfig::default(),
            max_wait: MaxWaitConfig::default(),
            nodes: NodeConfig::default(),
            index_mode: IndexMode::Shared,
            groups: GroupConfig::default(),
            elasticsearch: EsConfig::default(),
            jobs: JobsConfig::default(),
            leader: LeaderConfig::default(),
            interfaces: BTreeMap::new(),
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        DatabaseConfig { url: "postgres://arkingest:arkingest@localhost/arkingest".into(), schema: "public".into(), max_connections: 16 }
    }
}
impl Default for LeaseConfig {
    fn default() -> Self {
        LeaseConfig {
            ttl_seconds: 60,
            max_batch_files: 64,
            max_batch_bytes: 64 << 30,
            allow_lower_classes: true,
            max_capacity: 64,
            partition_bytes_per_hour: 0,
            max_partitions: 16,
            files_counters_resend_seconds: 30,
        }
    }
}
impl Default for ClassConfig {
    fn default() -> Self {
        ClassConfig { name: "standard".into(), weight: 1.0 }
    }
}
impl Default for ScannerConfig {
    fn default() -> Self {
        ScannerConfig {
            enabled: true,
            templates: vec![],
            scan_interval_seconds: 30,
            ready_quiet_seconds: 60,
            done_marker_suffix: ".done".into(),
            require_done_marker: false,
            follow_symlinks: false,
        }
    }
}
impl Default for RegistrationConfig {
    fn default() -> Self {
        RegistrationConfig { dup_scope: DupScope::Global, tail_scan_bytes: 256 << 10 }
    }
}
impl Default for MaxWaitConfig {
    fn default() -> Self {
        MaxWaitConfig {
            default_seconds: 3600,
            min_seconds: 900,
            max_seconds: 93600,
            learn_factor: 2.0,
            learn_samples: 20,
            check_interval_seconds: 30,
        }
    }
}
impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig { template: "if-{interface}".into() }
    }
}
impl Default for GroupConfig {
    fn default() -> Self {
        GroupConfig {
            target_bytes_per_day: 30 << 30,
            max_groups: 1000,
            default_interface_bytes_per_day: 1 << 30,
            estimate_window_days: 7,
            auto_rebalance: false,
            rebalance_interval_seconds: 3600,
        }
    }
}
impl Default for EsConfig {
    fn default() -> Self {
        EsConfig {
            url: "http://localhost:9200".into(),
            prefix: "arkime_".into(),
            username: None,
            password: None,
            timeout_seconds: 60,
            delete_requests_per_second: -1.0,
            cluster_db_url: None,
        }
    }
}
impl Default for JobsConfig {
    fn default() -> Self {
        JobsConfig {
            poll_seconds: 5,
            allow_pcap_deletion: false,
            delete_verify_attempts: 3,
            drop_dedicated_groups: true,
            delete_include_shared_indices: true,
            expunge_deletes: false,
        }
    }
}
impl Default for LeaderConfig {
    fn default() -> Self {
        LeaderConfig { lock_key: 0x41524b43, enabled: true }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let text = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        let cfg: Config = serde_yaml::from_str(&text).map_err(|e| anyhow::anyhow!("parsing {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.classes.is_empty(), "classes must not be empty");
        anyhow::ensure!(self.class_index(&self.default_class).is_some(), "defaultClass {:?} is not in classes", self.default_class);
        for (id, o) in &self.interfaces {
            if let Some(c) = &o.class {
                anyhow::ensure!(self.class_index(c).is_some(), "interfaces.{id}.class {c:?} unknown");
            }
        }
        for t in &self.scanner.templates {
            anyhow::ensure!(t.contains("{interface}"), "scanner template {t:?} lacks {{interface}}");
            anyhow::ensure!(t.starts_with('/'), "scanner template {t:?} must be absolute");
        }
        anyhow::ensure!(self.nodes.template.contains("{interface}"), "nodes.template lacks {{interface}}");
        anyhow::ensure!(self.leases.ttl_seconds >= 2, "leases.ttlSeconds must be >= 2");
        anyhow::ensure!(self.max_wait.min_seconds <= self.max_wait.max_seconds, "maxWait min > max");
        anyhow::ensure!(self.database.schema.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'), "database.schema must be [A-Za-z0-9_]");
        Ok(())
    }

    pub fn class_index(&self, name: &str) -> Option<usize> {
        self.classes.iter().position(|c| c.name == name)
    }
}
