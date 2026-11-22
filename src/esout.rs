//! Elasticsearch output (capture/db.c, writer-inplace.c): startup checks, fields, file numbers,
//! in-place files docs, session bulk through the lossless `es-sink`, stats/dstats.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use es_sink::{Action, EsConfig, EsSink, JsonReply, Op};
use serde_json::{Value, json};

use crate::config::Config;
use crate::db::Doc;
use crate::engine::DocSink;
use crate::field::{self, ExistingField, FieldType, flags};
use crate::json::js0n_str;
use crate::shard::PcapWriter;

/// Arkime version string written to `stats.ver` (configure.ac AC_INIT of the spec commit).
pub const ARKIME_VERSION: &str = "6.9.3-GIT";
/// Lowest `molochDbVersion` capture accepts (ARKIME_MIN_DB_VERSION).
pub const MIN_DB_VERSION: u64 = 83;
/// db.pl version of the Arkime 7 layout written when the sessions db has no schema version.
pub const CURRENT_DB_VERSION: u64 = 90;

/// Field docs Arkime's fields index holds after `db.pl init` + capture (see scripts/gen-arkime-fields.sh).
pub(crate) const ARKIME_FIELDS: &str = include_str!("arkime_fields.tsv");

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn path_enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

// ------------------------------------------------------------------------------------- ids

/// Content fingerprint of an input file: blake3(size ‖ first 1 MiB ‖ last 1 MiB) (PLAN §4.8.1
/// quick_fingerprint). Independent of the file's path, so a moved/re-submitted file gets the same ids.
pub fn quick_fingerprint(path: &str) -> std::io::Result<[u8; 32]> {
    let mut f = std::fs::File::open(path)?;
    let size = f.metadata()?.len();
    let mut h = blake3::Hasher::new();
    h.update(b"ark-ingest/quick/v1");
    h.update(&size.to_le_bytes());
    const W: u64 = 1 << 20;
    let mut buf = vec![0u8; W as usize];
    let n = read_full(&mut f, &mut buf)?;
    h.update(&buf[..n]);
    if size > W {
        f.seek(SeekFrom::Start(size.saturating_sub(W).max(W)))?;
        let n = read_full(&mut f, &mut buf)?;
        h.update(&buf[..n]);
    }
    Ok(*h.finalize().as_bytes())
}

fn read_full(f: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let r = f.read(&mut buf[n..])?;
        if r == 0 {
            break;
        }
        n += r;
    }
    Ok(n)
}

pub fn path_fingerprint(path: &str, size: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ark-ingest/path/v1");
    h.update(path.as_bytes());
    h.update(&size.to_le_bytes());
    *h.finalize().as_bytes()
}

// ------------------------------------------------------------------------------- files table

/// One input file of the stream (Arkime `offlineInfo`).
#[derive(Clone, Debug, Default)]
pub struct InputFile {
    /// Absolute path (files doc `name`).
    pub name: String,
    pub size: u64,
    /// Arkime file number (0 = no files doc yet; created at the first written packet).
    pub num: u32,
    pub sessions_started: u32,
    pub sessions_present: u32,
    /// pcapng IDB offsets (Arkime 7 files-doc `interfaceOffsets`), None for classic pcap.
    pub interface_offsets: Option<Vec<u64>>,
}

#[derive(Default)]
pub struct FilesTable {
    pub files: Vec<InputFile>,
    /// Set when the files doc creation failed fatally.
    pub error: Option<String>,
    /// Dry-run file numbers (shared by the in-place and rewrite writers).
    pub next_local: u32,
}

pub type SharedFiles = Arc<Mutex<FilesTable>>;

/// writer-inplace.c: positions are the original record offsets, the files doc points at the input.
pub struct InplaceWriter {
    files: SharedFiles,
    es: Option<Arc<EsClient>>,
}

impl InplaceWriter {
    /// `es` None = dry run: file numbers are assigned locally (1, 2, ...), nothing is sent.
    pub fn new(files: SharedFiles, es: Option<Arc<EsClient>>) -> InplaceWriter {
        InplaceWriter { files, es }
    }
}

impl PcapWriter for InplaceWriter {
    fn file_num(&mut self, file_idx: u32, ts_sec: i64, ts_usec: i64) -> u32 {
        let mut t = self.files.lock().unwrap_or_else(|e| e.into_inner());
        let idx = file_idx as usize;
        if idx >= t.files.len() {
            t.files.resize(idx + 1, InputFile::default());
        }
        if t.files[idx].num != 0 {
            return t.files[idx].num;
        }
        let num = match &self.es {
            None => {
                t.next_local += 1;
                t.next_local
            }
            Some(es) => {
                let f = t.files[idx].clone();
                match es.create_file_ex(&f.name, f.size, ts_sec, ts_usec, f.interface_offsets.as_deref()) {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("ERROR - {e}");
                        t.error.get_or_insert(e);
                        // Keep going so the session still references a (bogus) file; exit status reports it.
                        u32::MAX
                    }
                }
            }
        };
        t.files[idx].num = num;
        num
    }
    fn session_started(&mut self, file_idx: u32) {
        let mut t = self.files.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = t.files.get_mut(file_idx as usize) {
            f.sessions_started += 1;
        }
    }
    fn session_present(&mut self, file_idx: u32) {
        let mut t = self.files.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = t.files.get_mut(file_idx as usize) {
            f.sessions_present += 1;
        }
    }
}

// ------------------------------------------------------------------------------- ES client

/// Settings of the ES output (from the Arkime ini plus ark-ingest keys).
#[derive(Clone, Debug)]
pub struct EsOptions {
    /// Elasticsearch url of the session documents (`sessionsDbUrl`, else the cluster db url when that is
    /// Elasticsearch, else `elasticsearch`).
    pub url: String,
    /// Cluster db url (`dbUrl`, else `elasticsearch`): Elasticsearch, or `postgres://` (Arkime 7).
    pub cluster_url: String,
    /// Cluster db prefix (`dbPrefix`, else `prefix`).
    pub prefix: String,
    /// Sessions indices prefix (`sessionsDbPrefix`, ...; config::sessions_prefix).
    pub sessions_prefix: String,
    pub node: String,
    pub hostname: String,
    pub gap_packet_pos: bool,
    pub locked: bool,
    pub stats_interval: u64,
    pub dstats_intervals: Vec<u64>,
    /// `dstatsNode`: write dstats (and one extra stats doc) for this aggregate pseudo-node, summed over
    /// every writer by a scripted upsert into time-aligned slots, instead of per-node dstats. Lets the
    /// stock viewer's Capture Graphs Total/Average (capped at 100000 dstats docs) stay exact with
    /// thousands of nodes (docs/DEPLOY.md §4).
    pub dstats_node: Option<String>,
    pub pcap_dirs: Vec<String>,
    /// `disableParsers` without `.so`: fields of these groups are not registered (Arkime never loads them).
    pub disabled_parsers: Vec<String>,
    /// `schemaVersion`: cap the db layout written (default: the cluster's `molochDbVersion`).
    pub schema_version: Option<u64>,
}

impl EsOptions {
    pub fn from_config(cfg: &Config) -> EsOptions {
        let raw = &cfg.raw;
        let hostname = raw.str("hostname", None).unwrap_or_else(system_hostname);
        let dstats_intervals = raw
            .str_list("dstatsIntervals", Some("60;600"))
            .unwrap_or_default()
            .iter()
            .filter_map(|s| s.trim().parse::<u64>().ok())
            .filter(|&n| n > 0)
            .collect();
        let cluster_url = crate::config::db_url(raw);
        let sessions_url = raw.str("sessionsDbUrl", None).filter(|u| {
            matches!(
                crate::sink::url_scheme(u).as_deref(),
                None | Some("http" | "https" | "elasticsearch" | "opensearch" | "elasticsearchs" | "opensearchs")
            ) && !u.trim().is_empty()
        });
        let url = match sessions_url {
            Some(u) => u,
            None if is_es_url(&cluster_url) => cluster_url.clone(),
            None => raw.str("elasticsearch", Some("http://localhost:9200")).unwrap_or_default(),
        };
        EsOptions {
            url: crate::config::es_http_url(&url),
            cluster_url,
            prefix: cfg.prefix.clone(),
            sessions_prefix: crate::config::sessions_prefix(raw),
            node: cfg.node_name.clone(),
            hostname,
            gap_packet_pos: cfg.gap_packet_pos,
            locked: !raw.boolean("noLockPcap", false),
            stats_interval: raw.int("statsInterval", 2, 1, 3600) as u64,
            dstats_intervals,
            dstats_node: raw.str("dstatsNode", None).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            pcap_dirs: raw.str_list("pcapDir", None).unwrap_or_default(),
            disabled_parsers: cfg.disable_parsers.iter().map(|d| d.trim_end_matches(".so").to_string()).collect(),
            schema_version: raw.str("schemaVersion", None).and_then(|v| v.trim().parse().ok()),
        }
    }
}

/// The url (list) names an Elasticsearch/OpenSearch cluster (no scheme = http).
pub fn is_es_url(url: &str) -> bool {
    matches!(
        crate::sink::url_scheme(url).as_deref(),
        None | Some("http" | "https" | "elasticsearch" | "opensearch" | "elasticsearchs" | "opensearchs")
    )
}

pub fn system_hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is valid for 255 bytes; gethostname NUL-terminates or truncates.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, 255) };
    if rc != 0 {
        return "localhost".into();
    }
    let n = buf.iter().position(|&b| b == 0).unwrap_or(255);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Synchronous ES requests (retried by the sink's policy) + the bulk sink itself.
pub struct EsClient {
    pub sink: EsSink,
    pub opt: EsOptions,
    /// Session documents go here instead of ES `_bulk` (Kafka plugin, ClickHouse sessions db);
    /// files/stats/sequence/fields stay in ES either way.
    pub docs: Option<Box<dyn crate::sink::DocOutput>>,
    /// `molochDbVersion` found by `check_db` (decides Arkime 7 files-doc fields such as interfaceOffsets).
    pub db_version: AtomicU64,
    /// Arkime 7 Postgres cluster db (`dbUrl=postgres://`): files, stats, dstats, fields and sequence go
    /// there instead of Elasticsearch.
    pub pg: Option<crate::pgdb::PgCluster>,
    /// The Elasticsearch cluster db when it isn't the sessions Elasticsearch (`dbUrl` and an
    /// Elasticsearch `sessionsDbUrl` naming different clusters).
    pub cluster_sink: Option<EsSink>,
}

fn status_ok(r: &JsonReply) -> bool {
    (200..300).contains(&r.status)
}

impl EsClient {
    pub fn new(cfg: &Config, opt: EsOptions) -> Result<EsClient, String> {
        let raw = &cfg.raw;
        let sessions_url = raw.str("sessionsDbUrl", None).filter(|u| !u.trim().is_empty());
        let pg = match crate::sink::url_scheme(&opt.cluster_url).as_deref() {
            Some("postgres" | "postgresql") => {
                if sessions_url.is_none() {
                    return Err(
                        "dbUrl scheme 'postgres' can't hold the sessions db, use Elasticsearch/OpenSearch or ClickHouse or set sessionsDbUrl".into(),
                    );
                }
                Some(crate::pgdb::PgCluster::new(&opt.cluster_url, &opt.prefix, &opt.node)?)
            }
            _ if is_es_url(&opt.cluster_url) => None,
            Some(o) => {
                return Err(format!(
                    "dbUrl scheme '{o}' can't hold the cluster db, use Elasticsearch/OpenSearch, postgres:// or a rootPlugins scheme, or set sessionsDbUrl and dbUrl"
                ));
            }
            None => None,
        };
        let sink = Self::make_sink(raw, &opt.url)?;
        let cluster_es = crate::config::es_http_url(&opt.cluster_url);
        let cluster_sink = if pg.is_none() && cluster_es != opt.url { Some(Self::make_sink(raw, &cluster_es)?) } else { None };
        let docs = crate::sink::build(raw)?;
        Ok(EsClient { sink, opt, docs, db_version: AtomicU64::new(0), pg, cluster_sink })
    }

    fn make_sink(raw: &crate::config::RawConfig, url: &str) -> Result<EsSink, String> {
        let mut ec = EsConfig::new(url);
        if let Some(k) = raw.str("elasticsearchAPIKey", None) {
            ec.api_key = Some(k);
        } else if let Some(b) = raw.str("elasticsearchBasicAuth", None) {
            match b.split_once(':') {
                Some((u, p)) => ec.basic_auth = Some((u.to_string(), p.to_string())),
                None => {
                    // Arkime accepts an already base64 encoded user:pass
                    use base64::Engine as _;
                    let dec = base64::engine::general_purpose::STANDARD.decode(b.as_bytes()).map_err(|e| format!("elasticsearchBasicAuth: {e}"))?;
                    let s = String::from_utf8_lossy(&dec).into_owned();
                    let (u, p) = s.split_once(':').ok_or("elasticsearchBasicAuth must be user:pass")?;
                    ec.basic_auth = Some((u.to_string(), p.to_string()));
                }
            }
        }
        ec.bulk_target_bytes = (raw.int("dbBulkSize", 1_000_000, 500_000, 15_000_000) as usize).max(500_000);
        ec.max_in_flight_bulks = raw.int("esMaxInflightBulks", 4, 1, 64) as usize;
        ec.in_flight_budget_bytes = raw.int("esInflightBudgetMB", 64, 1, 4096) as usize * 1024 * 1024;
        ec.gzip = raw.boolean("compressES", true);
        ec.gzip_level = raw.int("compressESLevel", 6, 0, 9);
        ec.retry_forever = raw.boolean("esRetryForever", true);
        ec.max_attempts = raw.int("esMaxAttempts", 10, 1, 1000);
        ec.request_timeout = Duration::from_secs(raw.int("esRequestTimeout", 120, 5, 3600) as u64);
        ec.dead_letter_dir = raw.str("deadLetterDir", Some("es-deadletter")).unwrap_or_default().into();
        ec.flush_interval = Some(Duration::from_secs(1));
        EsSink::new(ec).map_err(|e| e.to_string())
    }

    /// The Elasticsearch cluster db (files, stats, ... when they are not in Postgres).
    pub fn csink(&self) -> &EsSink {
        self.cluster_sink.as_ref().unwrap_or(&self.sink)
    }

    // ---- session documents: ES `_bulk` or the configured alternative output (src/sink)

    pub fn submit_doc(&self, op: Op) {
        match &self.docs {
            Some(d) => d.submit(op),
            None => self.sink.submit(op),
        }
    }

    pub fn flush_docs(&self) {
        match &self.docs {
            Some(d) => d.flush(),
            None => self.sink.flush(),
        }
    }

    /// Session documents not acknowledged yet.
    pub fn pending_docs(&self) -> u64 {
        match &self.docs {
            Some(d) => d.pending(),
            None => self.sink.pending_total(),
        }
    }

    /// Counters of the session-document output.
    pub fn doc_stats(&self) -> es_sink::SinkStats {
        match &self.docs {
            Some(d) => d.stats(),
            None => self.sink.stats(),
        }
    }

    /// Name of the session-document output ("es", "kafka", "clickhouse").
    pub fn doc_output(&self) -> &'static str {
        self.docs.as_ref().map_or("es", |d| d.name())
    }

    /// Flush and wait for every session document, stop the output's threads, then the ES sink's.
    pub fn finish(self) -> es_sink::SinkStats {
        match self.docs {
            Some(d) => {
                let s = d.finish();
                let _ = self.sink.finish();
                if let Some(c) = self.cluster_sink {
                    let _ = c.finish();
                }
                s
            }
            None => {
                if let Some(c) = self.cluster_sink {
                    let _ = c.finish();
                }
                self.sink.finish()
            }
        }
    }

    /// Arkime 7 (db.pl >= 88) files-doc fields are written.
    pub fn arkime7_files(&self) -> bool {
        self.db_version.load(Ordering::Relaxed) >= 88
    }

    /// A cluster db request (Elasticsearch cluster db).
    fn req(&self, method: &str, path: &str, body: Option<&Value>) -> Result<JsonReply, String> {
        self.csink().request_json(method, path, body).map_err(|e| format!("{method} {path}: {e}"))
    }

    fn craw(&self, method: &str, path: &str, body: &[u8]) -> Result<JsonReply, String> {
        self.csink().request_raw(method, path, body).map_err(|e| format!("{method} {path}: {e}"))
    }

    fn p(&self) -> &str {
        &self.opt.prefix
    }

    /// db.c arkime_db_check: the sessions3 template must exist with molochDbVersion >= 83.
    pub fn check_db(&self) -> Result<u64, String> {
        // Arkime 7: a sessions db without a schema version (ClickHouse, Kafka) writes the current layout
        if self.pg.is_some() && self.docs.is_some() {
            let ver = CURRENT_DB_VERSION;
            self.db_version.store(self.opt.schema_version.map_or(ver, |p| p.min(ver)), Ordering::Relaxed);
            return Ok(ver);
        }
        // The sessions template, where the sessions are (the cluster db with a Kafka/ClickHouse output)
        let (tname, r) = if self.docs.is_none() {
            let tname = format!("{}sessions3_template", self.opt.sessions_prefix);
            let path = format!("/_template/{tname}?filter_path=**._meta");
            let r = self.sink.request_json("GET", &path, None).map_err(|e| format!("GET {path}: {e}"))?;
            (tname, r)
        } else {
            let tname = format!("{}sessions3_template", self.p());
            let r = self.req("GET", &format!("/_template/{tname}?filter_path=**._meta"), None)?;
            (tname, r)
        };
        let hint = "run \"db/db.pl host:port init\" (or upgrade)";
        if !status_ok(&r) {
            return Err(format!(
                "Couldn't load version information for {tname} from {} (HTTP {}), database might be down or not initialized; {hint}",
                self.opt.url, r.status
            ));
        }
        let v = r.body.get(&tname).and_then(|t| t.get("mappings")).and_then(|m| m.get("_meta")).and_then(|m| m.get("molochDbVersion"));
        let Some(v) = v else {
            return Err(format!("Database version couldn't be found in template {tname}; {hint}"));
        };
        let ver = v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or(0);
        if ver < MIN_DB_VERSION {
            return Err(format!("Database version '{ver}' is too old, needs to be at least ({MIN_DB_VERSION}), run \"db/db.pl host:port upgrade\""));
        }
        // `schemaVersion=N` pins the layout written (e.g. 86 against an upgraded cluster)
        let eff = match self.opt.schema_version {
            Some(p) => p.min(ver),
            None => ver,
        };
        self.db_version.store(eff, Ordering::Relaxed);
        Ok(ver)
    }

    /// db.c arkime_db_load_fields: existing field docs keyed by db field (fieldECS wins over dbField2).
    pub fn load_fields(&self) -> Result<HashMap<String, ExistingField>, String> {
        if let Some(pg) = &self.pg {
            let mut m = HashMap::new();
            for (id, doc) in pg.each("fields").map_err(|e| format!("{e}, the database might be down or not initialized"))? {
                let Ok(src) = serde_json::from_str::<Value>(&doc) else { continue };
                if let Some((db, e)) = existing_from_source(&id, &src) {
                    m.insert(db, e);
                }
            }
            return Ok(m);
        }
        let r = self.req("GET", &format!("/{}fields/_search?size=3000", self.p()), None)?;
        let hits = r.body.get("hits").and_then(|h| h.get("hits")).and_then(|h| h.as_array());
        let Some(hits) = hits.filter(|_| status_ok(&r)) else {
            return Err(format!("Couldn't download {}fields (HTTP {}), database might be down or not initialized", self.p(), r.status));
        };
        let mut m = HashMap::new();
        for h in hits {
            let (Some(id), Some(src)) = (h.get("_id").and_then(|v| v.as_str()), h.get("_source")) else { continue };
            if let Some((db, e)) = existing_from_source(id, src) {
                m.insert(db, e);
            }
        }
        Ok(m)
    }

    /// Register field docs (one synchronous `_bulk`, like capture's exit flush of fieldBSB).
    pub fn register_fields(&self, existing: &HashMap<String, ExistingField>) -> Result<(usize, usize), String> {
        // A Postgres cluster db (Arkime 7) holds only the fields capture defines: db.pl creates no field docs there
        let (ops, added, updated) = fields_ops(existing, &self.opt.disabled_parsers, self.pg.is_some());
        if let Some(pg) = &self.pg {
            for op in &ops {
                pg_field_op(pg, op)?;
            }
            return Ok((added, updated));
        }
        let body = render_field_ops(self.p(), &ops);
        if body.is_empty() {
            return Ok((0, 0));
        }
        let r = self.csink().request_raw("POST", "/_bulk?filter_path=errors,items.*.error", &body).map_err(|e| format!("fields bulk: {e}"))?;
        if !status_ok(&r) || r.body.get("errors").and_then(|e| e.as_bool()).unwrap_or(false) {
            return Err(format!("fields bulk failed (HTTP {}): {}", r.status, r.body));
        }
        Ok((added, updated))
    }

    /// A field created at runtime (WISE reply field definitions): index its field docs.
    pub fn register_runtime_field(&self, info: &field::FieldInfo) {
        let mut ops = Vec::new();
        let (mut a, mut b) = (std::collections::HashSet::new(), std::collections::HashSet::new());
        if info_docs(info, &mut a, &mut b, &mut ops) == 0 {
            return;
        }
        if let Some(pg) = &self.pg {
            for op in &ops {
                if let Err(e) = pg_field_op(pg, op) {
                    println!("ERROR - registering field {}: {e}", info.expression);
                }
            }
            return;
        }
        let body = render_field_ops(self.p(), &ops);
        match self.csink().request_raw("POST", "/_bulk?refresh=true&filter_path=errors,items.*.error", &body) {
            Ok(r) if status_ok(&r) => {}
            Ok(r) => println!("ERROR - registering field {}: HTTP {} {}", info.expression, r.status, r.body),
            Err(e) => println!("ERROR - registering field {}: {e}", info.expression),
        }
    }

    /// db.c arkime_db_load_file_num: seed `fn-<node>` with version 100 if missing.
    pub fn seed_sequence(&self) -> Result<(), String> {
        if self.pg.is_some() {
            // PgCluster::new seeded fn-<node> at 100
            return Ok(());
        }
        let key = format!("/{}sequence/_doc/fn-{}", self.p(), path_enc(&self.opt.node));
        let r = self.req("GET", &key, None)?;
        if r.status == 404 || r.body.get("found").and_then(|f| f.as_bool()) == Some(false) {
            let r = self.req("POST", &format!("{key}?version_type=external&version=100"), Some(&json!({})))?;
            if !status_ok(&r) && r.status != 409 {
                return Err(format!("couldn't seed sequence fn-{}: HTTP {} {}", self.opt.node, r.status, r.body));
            }
        } else if !status_ok(&r) {
            return Err(format!("couldn't read sequence fn-{}: HTTP {} {}", self.opt.node, r.status, r.body));
        }
        Ok(())
    }

    /// db.c arkime_db_get_sequence_number_sync: next file number.
    pub fn next_file_num(&self) -> Result<u32, String> {
        if let Some(pg) = &self.pg {
            return pg.next_sequence(&format!("fn-{}", self.opt.node));
        }
        let key = format!("/{}sequence/_doc/fn-{}", self.p(), path_enc(&self.opt.node));
        for _ in 0..100 {
            let r = self.req("POST", &key, Some(&json!({})))?;
            if let Some(v) = r.body.get("_version").and_then(|v| v.as_u64()) {
                return Ok(v as u32);
            }
            eprintln!("ERROR - Couldn't fetch sequence: HTTP {} {}", r.status, r.body);
            std::thread::sleep(Duration::from_millis(500));
        }
        Err(format!("couldn't allocate a file number from {}sequence fn-{}", self.p(), self.opt.node))
    }

    /// db.c arkime_db_create_file_full (in-place variant), created with `refresh=true` before any
    /// session referencing it is sent.
    pub fn create_file(&self, name: &str, size: u64, ts_sec: i64, ts_usec: i64) -> Result<u32, String> {
        self.create_file_ex(name, size, ts_sec, ts_usec, None)
    }

    /// `create_file` with the Arkime 7 `interfaceOffsets` (pcapng IDB block offsets, writer-inplace.c),
    /// written only when the cluster is at schema >= 88.
    pub fn create_file_ex(&self, name: &str, size: u64, ts_sec: i64, ts_usec: i64, interface_offsets: Option<&[u64]>) -> Result<u32, String> {
        let num = self.next_file_num()?;
        let mut b: Vec<u8> = Vec::with_capacity(512);
        b.extend_from_slice(format!("{{\"num\":{num}, \"name\":").as_bytes());
        js0n_str(&mut b, name.as_bytes(), true);
        b.extend_from_slice(
            format!(", \"first\":{}, \"node\":\"{}\", \"filesize\":{}, \"locked\":{}", ts_sec as u64, self.opt.node, size, self.opt.locked as u8)
                .as_bytes(),
        );
        if self.opt.gap_packet_pos {
            b.extend_from_slice(b", \"packetPosEncoding\": \"gap0\"");
        }
        // reader-scheme.c: offlineInfo.scheme = the reader scheme's name ("file" for local paths)
        b.extend_from_slice(b", \"scheme\": \"file\"");
        if let Some(offs) = interface_offsets.filter(|o| !o.is_empty() && self.arkime7_files()) {
            b.extend_from_slice(interface_offsets_field(offs).as_bytes());
        }
        let first_ms = (ts_sec as u64).wrapping_mul(1000).wrapping_add(ts_usec as u64 / 1000);
        b.extend_from_slice(format!(", \"startTimestamp\":{}, \"firstTimestamp\":{}}}", now_ms(), first_ms).as_bytes());
        if let Some(pg) = &self.pg {
            pg.put("files", &format!("{}-{num}", self.opt.node), &String::from_utf8_lossy(&b), 0).map_err(|e| format!("create file {name}: {e}"))?;
            return Ok(num);
        }
        let key = format!("/{}files/_doc/{}-{num}?refresh=true", self.p(), path_enc(&self.opt.node));
        let r = self.craw("POST", &key, &b).map_err(|e| format!("create file {name}: {e}"))?;
        if !status_ok(&r) {
            return Err(format!("couldn't create files doc for {name}: HTTP {} {}", r.status, r.body));
        }
        Ok(num)
    }

    /// db.c arkime_db_update_file (sent reliably, not "droppable").
    pub fn update_file(&self, f: &InputFile, bytes: u64, packets: u64, last: Option<(i64, i64)>) -> Result<(), String> {
        if f.num == 0 || f.num == u32::MAX {
            return Ok(());
        }
        let mut s = format!("{{\"doc\": {{\"filesize\": {bytes}, \"packetsSize\": {bytes}, \"packets\": {packets}, \"finishTimestamp\":{}", now_ms());
        if let (true, Some((sec, usec))) = (packets > 0, last) {
            s.push_str(&format!(", \"lastTimestamp\":{}", (sec as u64).wrapping_mul(1000).wrapping_add(usec as u64 / 1000)));
        }
        s.push_str(&format!(", \"sessionsStarted\":{}, \"sessionsPresent\":{}}}}}", f.sessions_started, f.sessions_present));
        if let Some(pg) = &self.pg {
            // the partial doc without the ES `{"doc": ...}` wrapper, merged into the row
            let inner = &s["{\"doc\": ".len()..s.len() - 1];
            return pg.update("files", &format!("{}-{}", self.opt.node, f.num), inner).map_err(|e| format!("update file {}: {e}", f.name));
        }
        let key = format!("/{}files/_update/{}-{}", self.p(), path_enc(&self.opt.node), f.num);
        let r = self.craw("POST", &key, s.as_bytes()).map_err(|e| format!("update file {}: {e}", f.name))?;
        if !status_ok(&r) {
            return Err(format!("couldn't update files doc {}-{}: HTTP {} {}", self.opt.node, f.num, r.status, r.body));
        }
        Ok(())
    }

    /// Create a files doc built by the caller (rewrite mode, `crates/arkime-pcap` files_doc) with
    /// `refresh=true`, so it is searchable before any session referencing it is sent.
    pub fn create_files_doc(&self, num: u32, body: &Value) -> Result<(), String> {
        if let Some(pg) = &self.pg {
            return pg.put("files", &format!("{}-{num}", self.opt.node), &body.to_string(), 0);
        }
        let key = format!("/{}files/_doc/{}-{num}?refresh=true", self.p(), path_enc(&self.opt.node));
        let b = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let r = self.csink().request_raw("POST", &key, &b).map_err(|e| format!("create files doc {num}: {e}"))?;
        if !status_ok(&r) {
            return Err(format!("couldn't create files doc {}-{num}: HTTP {} {}", self.opt.node, r.status, r.body));
        }
        Ok(())
    }

    /// Create the files doc `<node>-<num>` unless it exists (worker leases: a replay keeps it).
    pub fn create_files_doc_new(&self, num: u32, body: &[u8]) -> Result<(), String> {
        let id = format!("{}-{num}", self.opt.node);
        if let Some(pg) = &self.pg {
            return pg.insert_new("files", &id, &String::from_utf8_lossy(body)).map_err(|e| format!("create files doc {id}: {e}"));
        }
        let key = format!("/{}files/_create/{}?refresh=true", self.p(), path_enc(&id));
        let r = self.craw("PUT", &key, body)?;
        if !status_ok(&r) && r.status != 409 {
            return Err(format!("couldn't create files doc {id}: HTTP {} {}", r.status, r.body));
        }
        Ok(())
    }

    /// A files doc by id (`<node>-<num>`), None when missing.
    pub fn get_files_doc(&self, id: &str) -> Result<Option<Value>, String> {
        if let Some(pg) = &self.pg {
            return pg.get("files", id)?.map(|d| serde_json::from_str(&d).map_err(|e| format!("files doc {id}: {e}"))).transpose();
        }
        let r = self.req("GET", &format!("/{}files/_doc/{}", self.p(), path_enc(id)), None)?;
        if r.status == 404 || r.body["found"] == json!(false) {
            return Ok(None);
        }
        if !status_ok(&r) {
            return Err(format!("files doc {id}: HTTP {} {}", r.status, r.body));
        }
        Ok(Some(r.body["_source"].clone()))
    }

    /// Delete a files doc by id (missing is fine).
    pub fn delete_files_doc(&self, id: &str) -> Result<(), String> {
        if let Some(pg) = &self.pg {
            return pg.delete("files", id);
        }
        let r = self.craw("DELETE", &format!("/{}files/_doc/{}?refresh=true", self.p(), path_enc(id)), b"")?;
        if !status_ok(&r) && r.status != 404 {
            return Err(format!("deleting files doc {id}: HTTP {}", r.status));
        }
        Ok(())
    }

    /// `_update` of a files doc (close-time update), retried a few times: it is the marker that the
    /// file is complete.
    pub fn update_files_doc(&self, num: u32, body: &Value) -> Result<(), String> {
        if let Some(pg) = &self.pg {
            let inner = body.get("doc").unwrap_or(body);
            return pg.update("files", &format!("{}-{num}", self.opt.node), &inner.to_string());
        }
        let key = format!("/{}files/_update/{}-{num}", self.p(), path_enc(&self.opt.node));
        let b = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let mut last = String::new();
        for attempt in 0..5 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(500 << attempt));
            }
            match self.csink().request_raw("POST", &key, &b) {
                Ok(r) if status_ok(&r) => return Ok(()),
                Ok(r) => last = format!("HTTP {} {}", r.status, r.body),
                Err(e) => last = e.to_string(),
            }
        }
        Err(format!("couldn't update files doc {}-{num}: {last}", self.opt.node))
    }

    /// `/<prefix>*/_refresh` at exit (db.c arkime_db_exit).
    pub fn refresh(&self) {
        if self.docs.is_none() {
            let _ = self.sink.request_json("POST", &format!("/{}*/_refresh", self.opt.sessions_prefix), None);
        }
        if self.pg.is_none() && (self.cluster_sink.is_some() || self.opt.sessions_prefix != self.opt.prefix || self.docs.is_some()) {
            let p = self.p();
            let _ = self.req("POST", &format!("/{p}files,{p}stats,{p}dstats,{p}fields,{p}sequence/_refresh?ignore_unavailable=true"), None);
        }
    }

    /// The newest files doc number of `name` on this node (db.c arkime_db_file_exists).
    pub fn file_exists(&self, name: &str) -> Result<Option<u32>, String> {
        if let Some(pg) = &self.pg {
            return pg.file_exists(&self.opt.node, name);
        }
        let q = json!({"size": 1, "sort": [{"num": "desc"}], "query": {"bool": {"filter": [{"term": {"node": self.opt.node}}, {"term": {"name": name}}]}}});
        let r = self.req("POST", &format!("/{}files/_search?rest_total_hits_as_int", self.p()), Some(&q))?;
        Ok(r.body.pointer("/hits/hits/0/_source/num").and_then(|v| v.as_u64()).map(|v| v as u32))
    }
}

/// `, "interfaceOffsets": [o1,o2,...]` (packet.c arkime_packet_interface_offsets_json).
pub fn interface_offsets_field(offs: &[u64]) -> String {
    let v: Vec<String> = offs.iter().map(|o| o.to_string()).collect();
    format!(", \"interfaceOffsets\": [{}]", v.join(","))
}

// ----------------------------------------------------------------------------- fields

fn src_str(src: &Value, k: &str) -> Option<String> {
    src.get(k).map(|v| match v {
        Value::String(s) => s.clone(),
        o => o.to_string(),
    })
}

fn existing_from_source(id: &str, src: &Value) -> Option<(String, ExistingField)> {
    let db = src_str(src, "fieldECS").or_else(|| src_str(src, "dbField2"))?;
    let kind = src_str(src, "type")?;
    let disabled = match src.get("disabled") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.starts_with("true"),
        _ => false,
    };
    Some((
        db,
        ExistingField {
            expression: id.to_string(),
            kind,
            disabled,
            friendly: src_str(src, "friendlyName").or_else(|| src_str(src, "friendly")),
            category: src_str(src, "category"),
            transform: src_str(src, "transform"),
            aliases: src_str(src, "aliases"),
        },
    ))
}

/// One fields write: a new field doc, or attributes merged into an existing one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldOp {
    Index {
        id: String,
        doc: Vec<u8>,
    },
    /// `doc` is the partial object (`{"name": value}`).
    Update {
        id: String,
        doc: Vec<u8>,
    },
}

/// Fields ops as an ES `_bulk` body.
pub fn render_field_ops(prefix: &str, ops: &[FieldOp]) -> Vec<u8> {
    let mut body = Vec::new();
    for op in ops {
        match op {
            FieldOp::Index { id, doc } => {
                bulk_line(&mut body, "index", prefix, id);
                body.extend_from_slice(doc);
            }
            FieldOp::Update { id, doc } => {
                bulk_line(&mut body, "update", prefix, id);
                body.extend_from_slice(b"{\"doc\": ");
                body.extend_from_slice(doc);
                body.push(b'}');
            }
        }
        body.push(b'\n');
    }
    body
}

/// A fields op on the Postgres cluster db (dev7 arkime_db_add_field put / arkime_db_update_field update).
fn pg_field_op(pg: &crate::pgdb::PgCluster, op: &FieldOp) -> Result<(), String> {
    match op {
        FieldOp::Index { id, doc } => pg.put("fields", id, &String::from_utf8_lossy(doc), 0),
        FieldOp::Update { id, doc } => pg.update("fields", id, &String::from_utf8_lossy(doc)),
    }
}

/// dev7 capture defines some table fields differently: the answer names are lotermfields, ethertype
/// has a lookup transform. Returns whether the doc changed.
fn arkime7_patch(id: &str, v: &mut Value) -> bool {
    let Some(o) = v.as_object_mut() else { return false };
    match id {
        "dns.answer.cname" | "dns.answer.mx" | "dns.answer.name" | "dns.answer.ns" | "dns.answer.ptr" | "dns.answer.srv" => {
            o.insert("type".into(), json!("lotermfield"));
            true
        }
        "ethertype" => {
            o.insert("transform".into(), json!("ethertypeLookup"));
            true
        }
        _ => false,
    }
}

fn bulk_line(out: &mut Vec<u8>, action: &str, prefix: &str, id: &str) {
    out.extend_from_slice(format!("{{\"{action}\": {{\"_index\": \"{prefix}fields\", \"_id\": ").as_bytes());
    js0n_str(out, id.as_bytes(), true);
    out.extend_from_slice(b"}}\n");
}

fn field_doc(friendly: &str, group: &str, help: &str, db: &str, kind: &str, extras: &[(String, String)]) -> Vec<u8> {
    let mut o = Vec::with_capacity(256);
    let kv = |o: &mut Vec<u8>, k: &str, v: &str, first: bool| {
        if !first {
            o.extend_from_slice(b", ");
        }
        o.extend_from_slice(format!("\"{k}\": ").as_bytes());
        if (k == "aliases" || k == "category") && v.starts_with('[') && serde_json::from_str::<Vec<String>>(v).is_ok() {
            o.extend_from_slice(v.as_bytes());
        } else {
            js0n_str(o, v.as_bytes(), true);
        }
    };
    o.push(b'{');
    kv(&mut o, "friendlyName", friendly, true);
    kv(&mut o, "group", group, false);
    kv(&mut o, "help", help, false);
    kv(&mut o, "dbField2", db, false);
    kv(&mut o, "type", kind, false);
    for (k, v) in extras {
        kv(&mut o, k, v, false);
    }
    o.push(b'}');
    o
}

/// Build the fields `_bulk`: every Arkime field doc (table) and every registry field (field.c
/// arkime_field_define + companions) whose db field is not in ES yet; `update`s for differing
/// friendlyName/category/transform/aliases of existing ones. Returns (body, added, updated).
pub fn fields_bulk(prefix: &str, existing: &HashMap<String, ExistingField>, disabled_groups: &[String]) -> (Vec<u8>, usize, usize) {
    let (ops, added, updated) = fields_ops(existing, disabled_groups, false);
    (render_field_ops(prefix, &ops), added, updated)
}

/// The field writes `fields_bulk` sends, as ops. Returns (ops, added, updated).
/// Field docs of the table that `db.pl init` (and the viewer) create, not capture: a Postgres cluster
/// db (Arkime 7) gets none of them from capture.
const DB_PL_FIELDS: &[&str] = &[
    "asn",
    "asn.dst",
    "asn.src",
    "bytes",
    "bytes.dst",
    "bytes.src",
    "country",
    "country.dst",
    "country.src",
    "databytes",
    "databytes.dst",
    "databytes.src",
    "destination.as.number",
    "destination.as.organization.name",
    "file",
    "host",
    "huntId",
    "huntName",
    "id",
    "ip",
    "ip.dst",
    "ip.protocol",
    "ip.src",
    "node",
    "packets",
    "payload8.dst.hex",
    "payload8.dst.utf8",
    "payload8.hex",
    "payload8.src.hex",
    "payload8.src.utf8",
    "payload8.utf8",
    "port",
    "port.dst",
    "port.src",
    "rir",
    "rir.dst",
    "rir.src",
    "rootId",
    "scrubbed.by",
    "source.as.number",
    "source.as.organization.name",
    "srcNode",
    "starttime",
    "stoptime",
    "view",
];

/// `capture_only`: leave out the table's db.pl docs (`DB_PL_FIELDS`), for a Postgres cluster db.
pub fn fields_ops(existing: &HashMap<String, ExistingField>, disabled_groups: &[String], capture_only: bool) -> (Vec<FieldOp>, usize, usize) {
    let mut ops = Vec::new();
    let (mut added, mut updated) = (0, 0);
    let mut have_db: std::collections::HashSet<String> = existing.keys().cloned().collect();
    let mut have_exp: std::collections::HashSet<String> = existing.values().map(|e| e.expression.clone()).collect();

    // 1. Arkime's own field docs.
    for line in ARKIME_FIELDS.lines().filter(|l| !capture_only || l.split_once('\t').is_none_or(|(id, _)| !DB_PL_FIELDS.contains(&id))) {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((id, src)) = line.split_once('\t') else { continue };
        let Ok(mut v) = serde_json::from_str::<Value>(src) else { continue };
        let patched;
        let src = if crate::config::arkime7() && arkime7_patch(id, &mut v) {
            patched = v.to_string();
            patched.as_str()
        } else {
            src
        };
        let Some((db, e)) = existing_from_source(id, &v) else { continue };
        if v.get("group").and_then(|g| g.as_str()).is_some_and(|g| disabled_groups.iter().any(|d| d == g)) {
            continue;
        }
        if let Some(ex) = existing.get(&db) {
            // field.c: existing doc found by db field -> update differing attributes
            let mut upd = |name: &str, want: &Option<String>, have: &Option<String>| {
                if let Some(w) = want
                    && have.as_ref() != Some(w)
                {
                    let mut doc = Vec::new();
                    doc.extend_from_slice(format!("{{\"{name}\": ").as_bytes());
                    if v.get(name).is_some_and(|x| x.is_array()) {
                        doc.extend_from_slice(v[name].to_string().as_bytes());
                    } else {
                        js0n_str(&mut doc, w.as_bytes(), true);
                    }
                    doc.push(b'}');
                    ops.push(FieldOp::Update { id: id.to_string(), doc });
                    updated += 1;
                }
            };
            if ex.expression == id {
                // dev7 field.c: termfield/lotermfield/uptermfield only differ in search casing, switched in place
                if crate::config::arkime7() && e.kind != ex.kind && e.kind.ends_with("termfield") && ex.kind.ends_with("termfield") {
                    upd("type", &Some(e.kind.clone()), &Some(ex.kind.clone()));
                }
                upd("category", &e.category, &ex.category);
                upd("transform", &e.transform, &ex.transform);
                upd("aliases", &e.aliases, &ex.aliases);
                upd("friendlyName", &e.friendly, &ex.friendly);
            }
            continue;
        }
        if have_db.contains(&db) {
            continue;
        }
        ops.push(FieldOp::Index { id: id.to_string(), doc: src.as_bytes().to_vec() });
        have_db.insert(db);
        have_exp.insert(id.to_string());
        added += 1;
    }

    // 2. Fields of our registry Arkime's table doesn't know (custom-fields, new parsers); in the Arkime 7
    // profile also the viewer-only (FAKE) definitions, which dev7 capture writes itself.
    let reg = field::registry();
    let fakes = if crate::config::arkime7() { &reg.fakes[..] } else { &[] };
    for info in reg.infos.iter().chain(fakes) {
        if disabled_groups.contains(&info.group) {
            continue;
        }
        added += info_docs(info, &mut have_db, &mut have_exp, &mut ops);
    }
    (ops, added, updated)
}

/// Field docs (+ Cnt / GEO / ASN / RIR companions) of one registry field not yet in `have_db`/`have_exp`.
fn info_docs(
    info: &field::FieldInfo,
    have_db: &mut std::collections::HashSet<String>,
    have_exp: &mut std::collections::HashSet<String>,
    body: &mut Vec<FieldOp>,
) -> usize {
    if info.flags & flags::NODB != 0 {
        return 0;
    }
    let mut added = 0;
    let mut add = |exp: &str, friendly: &str, help: &str, db: &str, kind: &str, extras: &[(String, String)], body: &mut Vec<FieldOp>| {
        if have_db.contains(db) || have_exp.contains(exp) {
            return;
        }
        body.push(FieldOp::Index { id: exp.to_string(), doc: field_doc(friendly, &info.group, help, db, kind, extras) });
        have_db.insert(db.to_string());
        have_exp.insert(exp.to_string());
        added += 1;
    };
    let (exp, db, fr, help) = (&info.expression, &info.db_full, &info.friendly, &info.help);
    add(exp, fr, help, db, &info.kind, &info.extras, body);
    if info.flags & flags::CNT != 0 {
        add(&format!("{exp}.cnt"), &format!("{fr} Cnt"), &format!("Unique number of {help}"), &format!("{db}Cnt"), "integer", &[], body);
    } else if info.flags & flags::ECS_CNT != 0 {
        add(&format!("{exp}.cnt"), &format!("{fr} Cnt"), &format!("Unique number of {help}"), &format!("{db}-cnt"), "integer", &[], body);
    }
    if matches!(info.ftype, FieldType::Ip | FieldType::IpGHash) && db.len() >= 2 {
        let base = &db[..db.len() - 2];
        if info.flags & flags::IPPRE != 0 && exp.starts_with("ip.") {
            let rest = &exp[3..];
            let fb = &fr[..fr.len().saturating_sub(2)];
            add(
                &format!("country.{rest}"),
                &format!("{fb} GEO"),
                &format!("GeoIP country string calculated from the {help}"),
                &format!("{base}GEO"),
                "uptermfield",
                &[],
                body,
            );
            add(
                &format!("asn.{rest}"),
                &format!("{fb} ASN"),
                &format!("GeoIP ASN string calculated from the {help}"),
                &format!("{base}ASN"),
                "termfield",
                &[],
                body,
            );
            add(
                &format!("rir.{rest}"),
                &format!("{fb} RIR"),
                &format!("Regional Internet Registry string calculated from {help}"),
                &format!("{base}RIR"),
                "uptermfield",
                &[],
                body,
            );
        } else {
            add(
                &format!("{exp}.country"),
                &format!("{fr} GEO"),
                &format!("GeoIP country string calculated from the {help}"),
                &format!("{base}GEO"),
                "uptermfield",
                &[],
                body,
            );
            add(
                &format!("{exp}.asn"),
                &format!("{fr} ASN"),
                &format!("GeoIP ASN string calculated from the {help}"),
                &format!("{base}ASN"),
                "termfield",
                &[],
                body,
            );
            add(
                &format!("{exp}.rir"),
                &format!("{fr} RIR"),
                &format!("Regional Internet Registry string calculated from {help}"),
                &format!("{base}RIR"),
                "uptermfield",
                &[],
                body,
            );
        }
    }
    added
}

// ----------------------------------------------------------------------------- session sink

/// Sends session documents to `<prefix>sessions3-<suffix>` with `create` (409 = duplicate).
pub struct EsDocSink {
    pub es: Arc<EsClient>,
    pub docs: u64,
}

impl DocSink for EsDocSink {
    fn doc(&mut self, d: Doc) {
        self.docs += 1;
        let action = if d.id.is_some() { Action::Create } else { Action::Index };
        self.es.submit_doc(Op { action, index: d.index, id: d.id, body: d.body, tag: 0 });
    }
}

/// `--dryrun`: documents are fully built, then discarded.
#[derive(Default)]
pub struct DryrunSink {
    pub docs: u64,
    pub bytes: u64,
}

impl DocSink for DryrunSink {
    fn doc(&mut self, d: Doc) {
        self.docs += 1;
        self.bytes += d.body.len() as u64 + d.index.len() as u64 + d.id.as_ref().map_or(0, |i| i.len() as u64);
    }
}

// ----------------------------------------------------------------------------- stats

/// Counters published by the ingest thread and read by the stats thread.
#[derive(Default)]
pub struct LiveCounters {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
    pub written_bytes: AtomicU64,
    pub sessions: AtomicU64,
    pub session_bytes: AtomicU64,
    pub frags_dropped: AtomicU64,
    pub frags: AtomicU64,
    pub monitoring: AtomicU64,
    pub ses: [AtomicU64; 6],
}

#[derive(Default, Clone, Copy)]
struct Snap {
    packets: u64,
    bytes: u64,
    written: u64,
    sessions: u64,
    session_bytes: u64,
    frags_dropped: u64,
    es_dropped: u64,
    cpu_ms: u64,
    t: Option<Instant>,
}

struct StatsState {
    es: Arc<EsClient>,
    live: Arc<LiveCounters>,
    start: Instant,
    start_sec: u64,
    version: u64,
    base_packets: u64,
    base_k: u64,
    base_sessions: u64,
    base_dropped: u64,
    last: HashMap<u64, Snap>,
    used_space_m: u64,
}

fn cpu_ms() -> u64 {
    // SAFETY: getrusage writes into a zeroed struct we own.
    unsafe {
        let mut u: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut u) != 0 {
            return 0;
        }
        let ms = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
        ms(u.ru_utime) + ms(u.ru_stime)
    }
}

fn memory() -> (u64, f64) {
    let rss = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
        // SAFETY: sysconf has no preconditions.
        .map(|p| p * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64)
        .unwrap_or(0);
    let total = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("MemTotal:")).and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok())))
        .map(|k| k * 1024)
        .unwrap_or(0);
    (rss, if total > 0 { rss as f64 * 100.0 / total as f64 } else { 0.0 })
}

fn disk_space(dirs: &[String]) -> (u64, u64) {
    let (mut free, mut total) = (0u64, 0u64);
    for d in dirs {
        let Ok(c) = std::ffi::CString::new(d.as_str()) else { continue };
        // SAFETY: c is a valid C string; vfs is a zeroed out-struct.
        unsafe {
            let mut vfs: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c.as_ptr(), &mut vfs) != 0 {
                continue;
            }
            free += ((vfs.f_frsize as f64 / 1000.0) * (vfs.f_bavail as f64 / 1000.0)) as u64;
            total += ((vfs.f_frsize as f64 / 1000.0) * (vfs.f_blocks as f64 / 1000.0)) as u64;
        }
    }
    (free, total.max(1))
}

fn used_space_m(dirs: &[String], node: &str) -> u64 {
    let mut b = 0u64;
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        for e in rd.flatten() {
            let n = e.file_name();
            let n = n.to_string_lossy();
            if n.starts_with('.') || !n.starts_with(node) {
                continue;
            }
            if let Ok(m) = std::fs::metadata(e.path()) {
                b += m.len();
            }
        }
    }
    b / 1_000_000
}

impl StatsState {
    fn load(es: Arc<EsClient>, live: Arc<LiveCounters>) -> Result<StatsState, String> {
        let key = format!("/{}stats/_doc/{}", es.opt.prefix, path_enc(&es.opt.node));
        // Postgres keeps only the typed stats columns (no totals), and an offline capture writes it unversioned
        let r = if es.pg.is_some() { JsonReply { status: 404, body: Value::Null } } else { es.req("GET", &key, None)? };
        if !status_ok(&r) && r.status != 404 {
            return Err(format!("Couldn't fetch stats {key}: HTTP {} {}", r.status, r.body));
        }
        let g = |k: &str| r.body.get("_source").and_then(|s| s.get(k)).and_then(|v| v.as_u64()).unwrap_or(0);
        let dirs = es.opt.pcap_dirs.clone();
        let node = es.opt.node.clone();
        Ok(StatsState {
            version: r.body.get("_version").and_then(|v| v.as_u64()).unwrap_or(0),
            base_packets: g("totalPackets"),
            base_k: g("totalK"),
            base_sessions: g("totalSessions"),
            base_dropped: g("totalDropped"),
            es,
            live,
            start: Instant::now(),
            start_sec: now_ms() / 1000,
            last: HashMap::new(),
            used_space_m: used_space_m(&dirs, &node),
        })
    }

    /// db.c arkime_db_update_stats. `iv` 0 = the stats doc (interval 1), else a dstats interval.
    fn update(&mut self, iv: u64) {
        let l = &self.live;
        let cur = Snap {
            packets: l.packets.load(Ordering::Relaxed),
            bytes: l.bytes.load(Ordering::Relaxed),
            written: l.written_bytes.load(Ordering::Relaxed),
            sessions: l.sessions.load(Ordering::Relaxed),
            session_bytes: l.session_bytes.load(Ordering::Relaxed),
            frags_dropped: l.frags_dropped.load(Ordering::Relaxed),
            es_dropped: self.es.doc_stats().dead_lettered,
            cpu_ms: cpu_ms(),
            t: Some(Instant::now()),
        };
        let last = self.last.get(&iv).copied().unwrap_or(Snap { t: Some(self.start), ..Default::default() });
        let diffms = (last.t.map(|t| t.elapsed().as_millis() as u64).unwrap_or(0)).max(1);
        if iv == 0 || self.used_space_m == 0 {
            self.used_space_m = used_space_m(&self.es.opt.pcap_dirs, &self.es.opt.node);
        }
        let (free, total) = disk_space(&self.es.opt.pcap_dirs);
        let (mem, mem_p) = memory();
        let ses: Vec<u64> = l.ses.iter().map(|a| a.load(Ordering::Relaxed)).collect();
        let es = &self.es;
        let interval = if iv == 0 { 1 } else { iv };
        let doc = format!(
            "{{\"ver\": \"{}\",\"nodeName\": \"{}\",\"hostname\": \"{}\",\"interval\": {},\"currentTime\": {},\"usedSpaceM\": {},\"freeSpaceM\": {},\"freeSpaceP\": {:.2},\"monitoring\": {},\"memory\": {},\"memoryP\": {:.2},\"cpu\": {},\"diskQueue\": 0,\"esQueue\": {},\"packetQueue\": 0,\"fragsQueue\": {},\"frags\": {},\"needSave\": 0,\"closeQueue\": 0,\"totalPackets\": {},\"totalK\": {},\"totalSessions\": {},\"totalDropped\": {},\"tcpSessions\": {},\"udpSessions\": {},\"icmpSessions\": {},\"sctpSessions\": {},\"espSessions\": {},\"otherSessions\": {},\"deltaPackets\": {},\"deltaBytes\": {},\"deltaWrittenBytes\": {},\"deltaUnwrittenBytes\": 0,\"deltaSessions\": {},\"deltaSessionBytes\": {},\"deltaDropped\": 0,\"deltaFragsDropped\": {},\"deltaOverloadDropped\": 0,\"deltaESDropped\": {},\"deltaDupDropped\": 0,\"esHealthMS\": 0,\"deltaMS\": {},\"startTime\": {}}}",
            ARKIME_VERSION,
            es.opt.node,
            es.opt.hostname,
            interval,
            now_ms() / 1000,
            self.used_space_m,
            free,
            free as f64 * 100.0 / total as f64,
            l.monitoring.load(Ordering::Relaxed),
            mem,
            mem_p,
            (cur.cpu_ms - last.cpu_ms.min(cur.cpu_ms)) * 10000 / diffms,
            es.pending_docs(),
            l.frags.load(Ordering::Relaxed),
            l.frags.load(Ordering::Relaxed),
            self.base_packets + cur.packets,
            self.base_k + cur.bytes / 1000,
            self.base_sessions + cur.sessions,
            self.base_dropped,
            ses[0],
            ses[1],
            ses[2],
            ses[3],
            ses[4],
            ses[5],
            cur.packets - last.packets,
            cur.bytes - last.bytes,
            cur.written - last.written,
            cur.sessions - last.sessions,
            cur.session_bytes - last.session_bytes,
            cur.frags_dropped - last.frags_dropped,
            cur.es_dropped - last.es_dropped,
            diffms,
            self.start_sec,
        );
        self.last.insert(iv, cur);
        let agg = es.opt.dstats_node.as_deref().filter(|_| es.pg.is_none());
        if let Some(name) = agg {
            let period = if iv == 0 { es.opt.stats_interval } else { iv };
            self.write_aggregate(name, iv, period, &doc);
            if iv != 0 {
                return; // per-node dstats would be summed twice by the viewer's Total
            }
        }
        if let Some(pg) = &es.pg {
            // db.pg.c: stats upserted by node (unversioned for an offline capture), dstats by slot
            let r = if iv == 0 {
                pg.put("stats", &es.opt.node, &doc, 0)
            } else {
                let now = now_ms() / 1000;
                pg.put("dstats", &format!("{}-{}-{iv}", es.opt.node, (now / iv) % 1440), &doc, 0)
            };
            if let Err(e) = r {
                eprintln!("WARNING - {e}");
            }
            return;
        }
        let node = path_enc(&es.opt.node);
        if iv == 0 {
            // external versioning keeps out-of-order stats writes from going backwards (db.c live mode)
            for _ in 0..3 {
                self.version += 1;
                let key = format!("/{}stats/_doc/{node}?version_type=external&version={}", es.opt.prefix, self.version);
                match es.csink().request_raw("POST", &key, doc.as_bytes()) {
                    Ok(r) if r.status == 409 => {
                        // a tombstone or another writer holds a higher version: jump ahead
                        self.version = self.version.max(now_ms());
                    }
                    Ok(r) if !status_ok(&r) => {
                        eprintln!("WARNING - stats write HTTP {}: {}", r.status, r.body);
                        break;
                    }
                    Ok(_) => break,
                    Err(e) => {
                        eprintln!("WARNING - stats write: {e}");
                        break;
                    }
                }
            }
        } else {
            let now = now_ms() / 1000;
            let key = format!("/{}dstats/_doc/{node}-{}-{iv}", es.opt.prefix, (now / iv) % 1440);
            match es.csink().request_raw("POST", &key, doc.as_bytes()) {
                Ok(r) if !status_ok(&r) => eprintln!("WARNING - dstats write HTTP {}: {}", r.status, r.body),
                Err(e) => eprintln!("WARNING - dstats write: {e}"),
                _ => {}
            }
        }
    }
}

/// Fields summed into an aggregate (`dstatsNode`) doc by every writer of the same slot; the others
/// come from the slot's first writer.
const AGG_SUM_FIELDS: &[&str] = &[
    "monitoring",
    "cpu",
    "memory",
    "esQueue",
    "frags",
    "fragsQueue",
    "tcpSessions",
    "udpSessions",
    "icmpSessions",
    "sctpSessions",
    "espSessions",
    "otherSessions",
    "deltaPackets",
    "deltaBytes",
    "deltaWrittenBytes",
    "deltaUnwrittenBytes",
    "deltaSessions",
    "deltaSessionBytes",
    "deltaDropped",
    "deltaFragsDropped",
    "deltaOverloadDropped",
    "deltaESDropped",
    "deltaDupDropped",
];

/// Scripted upsert of one writer's contribution to an aggregate slot: a newer slot (the 1440-slot ring
/// wrapped, or the next stats period) replaces the doc, the same slot adds (as long: JSON numbers below
/// 2^31 arrive as Integer and would wrap), an older one is ignored.
pub const AGG_SCRIPT: &str = "def d = params.d; def c = ctx._source.currentTime; \
if (c == null || c < d.currentTime) { ctx._source.clear(); ctx._source.putAll(d); ctx._source.writers = 1; } \
else if (c == d.currentTime) { for (k in params.add) { def v = d[k]; if (v != null) { def o = ctx._source[k]; \
ctx._source[k] = o == null ? v : ((Number) o).longValue() + ((Number) v).longValue(); } } ctx._source.writers = (ctx._source.writers == null ? 0 : ctx._source.writers) + 1; } \
else { ctx.op = 'noop'; }";

impl StatsState {
    /// Add this writer's deltas to the `dstatsNode` pseudo-node: dstats `<name>-<slot>-<iv>` (iv != 0)
    /// or the stats doc `<name>` (iv 0), `currentTime` aligned to the period so every writer of a slot
    /// lands on the same doc and the viewer maps it to one graph point.
    fn write_aggregate(&self, name: &str, iv: u64, period: u64, doc: &str) {
        let Ok(mut d) = serde_json::from_str::<Value>(doc) else { return };
        let t = now_ms() / 1000 / period * period;
        d["nodeName"] = json!(name);
        d["currentTime"] = json!(t);
        d["deltaMS"] = json!(period * 1000);
        let (index, id) = if iv == 0 { ("stats", path_enc(name)) } else { ("dstats", format!("{}-{}-{iv}", path_enc(name), (t / iv) % 1440)) };
        let body = json!({
            "scripted_upsert": true,
            "upsert": {},
            "script": {"lang": "painless", "source": AGG_SCRIPT, "params": {"d": d, "add": AGG_SUM_FIELDS}},
        });
        let key = format!("/{}{index}/_update/{id}?retry_on_conflict=50", self.es.opt.prefix);
        match self.es.csink().request_raw("POST", &key, body.to_string().as_bytes()) {
            Ok(r) if !status_ok(&r) => eprintln!("WARNING - {index} aggregate write HTTP {}: {}", r.status, r.body),
            Err(e) => eprintln!("WARNING - {index} aggregate write: {e}"),
            _ => {}
        }
    }
}

/// Background stats/dstats writer (db.c arkime_db_stats_thread).
pub struct StatsThread {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<StatsState>>,
}

impl StatsThread {
    pub fn start(es: Arc<EsClient>, live: Arc<LiveCounters>) -> Result<StatsThread, String> {
        let mut st = StatsState::load(es, live)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let handle = std::thread::Builder::new()
            .name("ark-stats".into())
            .spawn(move || {
                let mut ivs: Vec<(u64, u64)> = vec![(0, st.es.opt.stats_interval)];
                ivs.extend(st.es.opt.dstats_intervals.iter().map(|&i| (i, i)));
                let mut last_run: HashMap<u64, u64> = HashMap::new();
                // aggregate mode: write once per aligned period so writers meet in the same slot
                let aligned = st.es.opt.dstats_node.is_some() && st.es.pg.is_none();
                let t0 = now_ms() / 1000;
                while !stop2.load(Ordering::Relaxed) {
                    let now = now_ms() / 1000;
                    for &(iv, every) in &ivs {
                        let l = last_run.entry(iv).or_insert(if aligned && iv != 0 { t0 } else { 0 });
                        let due = if aligned { now / every != *l / every } else { now - *l >= every };
                        if due {
                            st.update(iv);
                            *l = now;
                        }
                    }
                    for _ in 0..5 {
                        if stop2.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                st
            })
            .map_err(|e| e.to_string())?;
        Ok(StatsThread { stop, handle: Some(handle) })
    }

    /// Stop the thread and write the final stats doc (db.c arkime_db_exit).
    pub fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take()
            && let Ok(mut st) = h.join()
        {
            // aggregate mode: flush the deltas since the last dstats slot so the fleet sums stay exact
            if st.es.opt.dstats_node.is_some() && st.es.pg.is_none() {
                for iv in st.es.opt.dstats_intervals.clone() {
                    st.update(iv);
                }
            }
            st.update(0);
        }
    }
}
