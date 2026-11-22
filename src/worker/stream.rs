//! One stream lease (PLAN §4.3, §4.6.4, §4.8, §4.10): restore the stream from its checkpoint, process
//! the leased files in order (k-way merge inside overlap groups), checkpoint periodically, then either
//! hold the open sessions in a batch checkpoint (`waiting`) or close them (`finalized`), and commit
//! everything with one `complete` after every document is acknowledged by ES.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use es_sink::{Action, Op};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::ckptfile::{self, CkDir, CkKind, Header, PartInfo, PartReader, PartWriter, SharedPart};
use super::coord::{CoordError, Coordinator, Lease, LeaseFile};
use super::input::{DedupState, Input, Merge};
use super::metrics::Metrics;
use crate::config::Config;
use crate::db::{Doc, DocCtx, IdMode};
use crate::engine::partition_of;
use crate::engine::{DocSink, Engine};
use crate::esout::FilesTable;
use crate::esout::{self, EsClient, EsOptions, InputFile, LiveCounters, StatsThread};
use crate::json::js0n_str;
use crate::packet::Packet;
use crate::reader;
use crate::writer::{self, Storage};

/// Worker-wide context shared by all lease threads.
pub struct Ctx {
    pub coord: Coordinator,
    /// Base ini text (with the worker's `-o` overrides in a `[default]` addendum).
    pub cfg_text: String,
    pub class: String,
    pub ckpt_root: PathBuf,
    pub metrics: &'static Metrics,
    pub shutdown: &'static AtomicBool,
    /// Streams released for `budget_exhausted` by this process (released at most once each).
    pub budget_released: Mutex<HashSet<String>>,
    /// ES prefixes whose fields were registered by this process.
    pub fields_done: Mutex<HashSet<String>>,
    /// Late files handed back for a re-parse window (a second time they are processed separately).
    pub late_handed_back: Mutex<HashSet<i64>>,
    /// Postgres cluster db: writes merged files doc counters handed out by the coordinator.
    pub counters: Option<super::counters::CounterWriter>,
}

// ------------------------------------------------------------------------------- state

/// Files table entry (engine file index -> Arkime files doc).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct WFile {
    pub name: String,
    pub size: u64,
    pub num: u32,
    pub created: bool,
    pub sessions_started: u32,
    pub sessions_present: u32,
}

impl WFile {
    fn from_input(f: &InputFile) -> WFile {
        WFile {
            name: f.name.clone(),
            size: f.size,
            num: f.num,
            created: true,
            sessions_started: f.sessions_started,
            sessions_present: f.sessions_present,
        }
    }
    fn into_input(self) -> InputFile {
        InputFile {
            name: self.name,
            size: self.size,
            num: self.num,
            sessions_started: self.sessions_started,
            sessions_present: self.sessions_present,
            interface_offsets: None,
        }
    }
}

/// Progress of one leased file (progress checkpoints).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FileProg {
    pub file_id: i64,
    pub idx: u32,
    pub records: u64,
    pub done: bool,
    /// The `complete` file result once done.
    pub result: Option<String>,
}

/// The overlap group being read when a progress checkpoint was written.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GroupProg {
    pub file_ids: Vec<i64>,
    pub acc_start: AccSnap,
    pub dedup: DedupState,
}

/// Worker part of a checkpoint.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct WState {
    pub files: Vec<WFile>,
    /// Highest packet time seen by the stream (ns).
    pub max_ts_ns: i64,
    /// Draft documents written for open sessions: (id hash part, index, id).
    pub drafts: Vec<(String, String, String)>,
    pub lease_kind: String,
    pub reparse_job: Option<i64>,
    pub progress: Vec<FileProg>,
    pub group: Option<GroupProg>,
    /// `lateFilePolicy=reparse-window` windows to request after the complete: (from s, to s).
    pub late_windows: Vec<(f64, f64)>,
    /// Hash partition (index, count) the sessions of this checkpoint belong to (None = all).
    pub partition: Option<(u32, u32)>,
    /// Rewritten outputs open at the checkpoint (mid-file progress checkpoints).
    pub outputs: writer::StorageSnap,
}

/// Counter snapshot for per-file / per-group accounting (PLAN §8.1).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct AccSnap {
    pub fed: u64,
    pub bytes: u64,
    pub in_sessions: u64,
    pub decode_disc: [u64; 11],
    pub emitted: u64,
    pub frags_pending: u64,
    pub dont_save: u64,
    pub drop_rule: u64,
    pub docs: u64,
    pub tail_bytes: u64,
    pub oversize: u64,
    /// Decoded packets of other partitions' sessions.
    pub skipped: u64,
}

const RC_NAMES: [&str; 11] = [
    "do_process",
    "ip_dropped",
    "overload_dropped",
    "corrupt",
    "unknown_ether",
    "unknown_ip",
    "ipport_dropped",
    "dont_process",
    "dont_process_or_free",
    "duplicate_dropped",
    "frag",
];

fn snap(e: &mut Engine, sink: &mut dyn DocSink) -> AccSnap {
    e.barrier(sink);
    let t = e.shard_totals();
    let d = &e.decoder.stats;
    AccSnap {
        fed: e.totals.packets_read,
        bytes: e.totals.bytes_read,
        in_sessions: t.packets_in_sessions,
        decode_disc: d.discards,
        emitted: d.emitted,
        frags_pending: e.decoder.frags_pending(),
        dont_save: t.dont_save_spi_packets,
        drop_rule: t.drop_by_rule_packets,
        docs: t.saved,
        tail_bytes: e.totals.truncated_tail_bytes,
        oversize: e.totals.skipped_oversize,
        skipped: e.part_skipped,
    }
}

/// Accounting record of the packets fed between two snapshots (balanced by construction:
/// packets_read == packets_in_sessions + Σ discards). Partition leases: partition 0 accounts the
/// packets that make no session and the others' sessions as `other_partition`; every other partition
/// accounts everything that is not its sessions as `other_partition` (the coordinator sums the
/// partitions and drops `other_partition`).
fn accounting(a: &AccSnap, b: &AccSnap, dups: u64, part: Option<(u32, u32)>) -> Value {
    let skipped = b.skipped - a.skipped;
    if let Some((pi, _)) = part.filter(|p| p.1 > 1 && p.0 != 0) {
        let fed = b.fed - a.fed;
        let emitted_mine = (b.emitted - a.emitted) - skipped;
        let ins = b.in_sessions - a.in_sessions;
        let mut disc = serde_json::Map::new();
        let (ds, dr) = (b.dont_save - a.dont_save, b.drop_rule - a.drop_rule);
        for (k, n) in [("dont_save_spi", ds), ("drop_by_rule", dr)] {
            if n > 0 {
                disc.insert(k.into(), n.into());
            }
        }
        let no_session = emitted_mine as i64 - ins as i64 - (ds + dr) as i64;
        if no_session != 0 {
            disc.insert("no_session".into(), no_session.into());
        }
        disc.insert("other_partition".into(), (fed as i64 + dups as i64 - emitted_mine as i64).into());
        return json!({
            "packets_read": fed + dups,
            "bytes_read": b.bytes - a.bytes,
            "packets_in_sessions": ins,
            "discards": disc,
            "truncated_file_tail_bytes": b.tail_bytes - a.tail_bytes,
            "skipped_oversize": b.oversize - a.oversize,
            "docs": {"emitted": b.docs - a.docs},
            "partition": pi,
        });
    }
    let fed = b.fed - a.fed;
    let mut disc = serde_json::Map::new();
    let mut decode = 0u64;
    #[allow(clippy::needless_range_loop)] // indexes three parallel arrays
    for k in 0..11 {
        let n = b.decode_disc[k] - a.decode_disc[k];
        decode += n;
        if n > 0 {
            disc.insert(RC_NAMES[k].into(), n.into());
        }
    }
    let emitted = b.emitted - a.emitted;
    let ins = b.in_sessions - a.in_sessions;
    let ruled = (b.dont_save - a.dont_save) + (b.drop_rule - a.drop_rule);
    let frag_other = fed as i64 - (emitted + decode) as i64;
    let held = b.frags_pending as i64 - a.frags_pending as i64;
    if held != 0 {
        // fragments waiting for reassembly at the end (+) or completed from earlier input (-)
        disc.insert("ip_fragments_held".into(), held.into());
    }
    if frag_other - held != 0 {
        disc.insert("ip_fragments_merged_or_dropped".into(), (frag_other - held).into());
    }
    for (k, n) in [("dont_save_spi", b.dont_save - a.dont_save), ("drop_by_rule", b.drop_rule - a.drop_rule)] {
        if n > 0 {
            disc.insert(k.into(), n.into());
        }
    }
    let no_session = emitted as i64 - skipped as i64 - ins as i64 - ruled as i64;
    if skipped > 0 {
        disc.insert("other_partition".into(), skipped.into());
    }
    if no_session != 0 {
        disc.insert("no_session".into(), no_session.into());
    }
    if dups > 0 {
        disc.insert("duplicate_overlap".into(), dups.into());
    }
    json!({
        "packets_read": fed + dups,
        "bytes_read": b.bytes - a.bytes,
        "packets_in_sessions": ins,
        "discards": disc,
        "truncated_file_tail_bytes": b.tail_bytes - a.tail_bytes,
        "skipped_oversize": b.oversize - a.oversize,
        "docs": {"emitted": b.docs - a.docs},
    })
}

// ------------------------------------------------------------------------------- policies

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LatePolicy {
    Separate,
    ReparseWindow,
}

struct Pol {
    late: LatePolicy,
    midsave: bool,
    drafts: Option<i64>,
    ck_every: Duration,
    ck_bytes: u64,
    late_slack_ns: i64,
    dedup: bool,
}

impl Pol {
    fn new(cfg: &Config, policies: &Value) -> Result<Pol, String> {
        let get = |k: &str| -> Option<String> {
            match policies.get(k) {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Null) | None => cfg.raw.str(k, None),
                Some(v) => Some(v.to_string()),
            }
        };
        let num = |k: &str, d: f64| -> f64 { get(k).and_then(|s| s.parse::<f64>().ok()).unwrap_or(d) };
        let late = match get("lateFilePolicy").as_deref().unwrap_or("separate") {
            "separate" => LatePolicy::Separate,
            "reparse-window" | "reparse_window" => LatePolicy::ReparseWindow,
            o => return Err(format!("lateFilePolicy must be separate or reparse-window, not {o}")),
        };
        let midsave = match get("fileBoundaryPolicy").as_deref().unwrap_or("hold") {
            "hold" => false,
            "midsave" => true,
            o => return Err(format!("fileBoundaryPolicy must be hold or midsave, not {o}")),
        };
        let drafts_on = matches!(get("drafts").as_deref(), Some("true" | "1" | "yes"));
        Ok(Pol {
            late,
            midsave,
            drafts: drafts_on.then(|| num("draftAfter", 900.0) as i64),
            ck_every: Duration::from_secs_f64(num("checkpointEvery", 300.0).max(0.05)),
            ck_bytes: num("checkpointEveryBytes", 10e9) as u64,
            late_slack_ns: (num("lateSlackSeconds", 60.0) * 1e9) as i64,
            dedup: !matches!(get("dedupOverlap").as_deref(), Some("false" | "0" | "no")),
        })
    }
}

// ------------------------------------------------------------------------------- output

/// Session documents of a lease: `create` (or `index` for re-parse), drafts, fencing.
struct WSink {
    es: Arc<EsClient>,
    action: Action,
    fenced: Arc<AtomicBool>,
    /// id hash part -> (index, id) of a draft written for a still open session
    drafts: HashMap<String, (String, String)>,
    /// drafts superseded by a final document in another index: delete after the final doc is acked
    deletes: Vec<(String, String)>,
    emitted: u64,
    /// documents saved with tag `wise-failed` since the last flush to the coordinator's wise_retry
    wise_failed: Vec<Value>,
}

fn id_hash(id: &str) -> &str {
    id.split_once('-').map_or(id, |x| x.1)
}

impl DocSink for WSink {
    fn doc(&mut self, d: Doc) {
        if self.fenced.load(Relaxed) {
            return; // lost the lease: stop writing (the new holder replays from the checkpoint)
        }
        self.emitted += 1;
        let mut action = if d.id.is_some() { self.action } else { Action::Index };
        if !self.drafts.is_empty()
            && let Some(id) = &d.id
            && let Some((idx, did)) = self.drafts.remove(id_hash(id))
        {
            if *did == *id && idx == d.index {
                action = Action::Index; // replaces the draft
            } else {
                self.deletes.push((idx, did));
            }
        }
        if let Some(w) = crate::wise::client()
            && d.id.is_some()
            && memchr::memmem::find(&d.body, b"\"wise-failed\"").is_some()
            && let Ok(v) = serde_json::from_slice::<Value>(&d.body)
            && v["tags"].as_array().is_some_and(|t| t.iter().any(|x| x == "wise-failed"))
        {
            self.wise_failed.push(json!({"index": d.index, "id": d.id, "values": w.doc_lookups(&v)}));
        }
        self.es.submit_doc(Op { action, index: d.index, id: d.id, body: d.body, tag: 0 });
    }
}

/// db.c arkime_db_create_file_full (in place) with a given number; an existing doc is kept (replay).
fn create_files_doc(
    es: &EsClient,
    num: u32,
    name: &str,
    size: u64,
    ts_sec: i64,
    ts_usec: i64,
    interface_offsets: Option<&[u64]>,
) -> Result<(), String> {
    let mut b: Vec<u8> = Vec::with_capacity(512);
    b.extend_from_slice(format!("{{\"num\":{num}, \"name\":").as_bytes());
    js0n_str(&mut b, name.as_bytes(), true);
    b.extend_from_slice(
        format!(", \"first\":{}, \"node\":\"{}\", \"filesize\":{}, \"locked\":{}", ts_sec as u64, es.opt.node, size, es.opt.locked as u8).as_bytes(),
    );
    if es.opt.gap_packet_pos {
        b.extend_from_slice(b", \"packetPosEncoding\": \"gap0\"");
    }
    b.extend_from_slice(b", \"scheme\": \"file\"");
    if let Some(offs) = interface_offsets.filter(|o| !o.is_empty() && es.arkime7_files()) {
        b.extend_from_slice(esout::interface_offsets_field(offs).as_bytes());
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let first_ms = (ts_sec as u64).wrapping_mul(1000).wrapping_add(ts_usec as u64 / 1000);
    b.extend_from_slice(format!(", \"startTimestamp\":{now}, \"firstTimestamp\":{first_ms}}}").as_bytes());
    es.create_files_doc_new(num, &b).map_err(|e| format!("{name}: {e}"))
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

// ------------------------------------------------------------------------------- the lease

/// How a lease ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Released(String),
    Fenced,
}

struct Run<'a> {
    ctx: &'a Ctx,
    lease: &'a Lease,
    fenced: Arc<AtomicBool>,
    pol: Pol,
    es: Arc<EsClient>,
    sink: WSink,
    engine: Option<Engine>,
    files: Arc<Mutex<FilesTable>>,
    storage: Option<Storage>,
    /// input idx -> (ledger file id, keyed numbers of its rewritten outputs known so far)
    alloc: Arc<Mutex<HashMap<u32, (i64, HashMap<String, i64>)>>>,
    /// Hash partition (index, count) of a partition lease.
    part: Option<(u32, u32)>,
    /// `partition` field of coordinator calls.
    part_idx: Option<i32>,
    /// stream (+ `#<partition>`): key of per-lease process state
    lease_key: String,
    st: WState,
    ckdir: CkDir,
    ck_seq: u32,
    base_ref: Option<String>,
    last_ck: Instant,
    bytes_since_ck: u64,
    /// file results for `complete`
    results: Vec<Value>,
    live: Arc<LiveCounters>,
    stats: Option<StatsThread>,
    admits0: u64,
    /// last values pushed to the worker metrics
    pushed: (u64, u64, u64, u64),
    pushed_es: (u64, u64, u64, u64, u64),
    pushed_blocked: u64,
    dead0: u64,
    dead_dir: String,
    /// processing a late group on a mini-stream engine (no checkpoints / releases meanwhile)
    in_late: bool,
}

fn stream_config(ctx: &Ctx, lease: &Lease, late: bool) -> Result<(String, Config), String> {
    let mut text = ctx.cfg_text.clone();
    // documents need ids (deterministic, `create`): never let ES generate them
    text.push_str(&format!("\n[{}]\nprefix={}\nautoGenerateId=false\n", lease.node, lease.es_prefix));
    if lease.sessions_index_prefix != lease.es_prefix
        && let Some(g) = lease.group_no
    {
        text.push_str(&format!("indexMode=grouped\nindexGroup={g}\n"));
    }
    let mut cfg = Config::from_text(&text, &lease.node)?;
    if late {
        cfg.extra_tags.push("late-data".into());
    }
    if lease.kind == "reparse" {
        cfg.extra_tags.push("reparse".into());
    }
    Ok((text, cfg))
}

impl<'a> Run<'a> {
    fn new(ctx: &'a Ctx, lease: &'a Lease, fenced: Arc<AtomicBool>) -> Result<Run<'a>, String> {
        let (_, cfg) = stream_config(ctx, lease, false)?;
        let pol = Pol::new(&cfg, &lease.policies)?;
        let es = Arc::new(EsClient::new(&cfg, EsOptions::from_config(&cfg))?);
        if es.docs.is_some() && (pol.drafts.is_some() || lease.kind == "reparse") {
            return Err("drafts and re-parse leases need Elasticsearch sessions (sessionsDbUrl is not Elasticsearch)".into());
        }
        es.check_db()?;
        es.seed_sequence()?;
        {
            let mut done = ctx.fields_done.lock().unwrap();
            if !done.contains(&es.opt.prefix) {
                let existing = es.load_fields()?;
                es.register_fields(&existing)?;
                // fields WISE replies define later go to this prefix's fields index too
                let es2 = es.clone();
                crate::field::on_new_field(Box::new(move |i| es2.register_runtime_field(i)));
                done.insert(es.opt.prefix.clone());
            }
        }
        let action = if lease.kind == "reparse" { Action::Index } else { Action::Create };
        let sink = WSink { es: es.clone(), action, fenced: fenced.clone(), drafts: HashMap::new(), deletes: vec![], emitted: 0, wise_failed: vec![] };
        let live = Arc::new(LiveCounters::default());
        let dead0 = es.doc_stats().dead_lettered;
        let part = lease.partition.map(|p| (p.index.max(0) as u32, p.count.max(1) as u32));
        let mut ckdir = CkDir::new(&ctx.ckpt_root, &lease.stream);
        let mut lease_key = lease.stream.clone();
        if let Some((i, k)) = part {
            ckdir.stream_dir = format!("{}/p{i}of{k}", ckdir.stream_dir);
            lease_key = format!("{}#{i}", lease.stream);
        }
        let mut r = Run {
            ctx,
            lease,
            fenced,
            pol,
            es,
            sink,
            engine: None,
            files: Arc::default(),
            storage: None,
            alloc: Arc::default(),
            part,
            part_idx: lease.partition.map(|p| p.index),
            lease_key,
            st: WState {
                lease_kind: lease.kind.clone(),
                reparse_job: lease.reparse.as_ref().and_then(|r| r["job_id"].as_i64()),
                ..Default::default()
            },
            ckdir,
            ck_seq: 0,
            base_ref: None,
            last_ck: Instant::now(),
            bytes_since_ck: 0,
            results: vec![],
            live,
            stats: None,
            admits0: 0,
            pushed: (0, 0, 0, 0),
            pushed_es: (0, 0, 0, 0, 0),
            pushed_blocked: 0,
            dead0,
            in_late: false,
            dead_dir: cfg.raw.str("deadLetterDir", Some("es-deadletter")).unwrap_or_default(),
        };
        let (e, st) = r.new_engine(cfg)?;
        r.engine = Some(e);
        r.storage = Some(st);
        Ok(r)
    }

    fn new_engine(&self, mut cfg: Config) -> Result<(Engine, Storage), String> {
        if cfg.raw.str("idMode", Some("deterministic")).as_deref() != Some("deterministic") {
            eprintln!("WARNING - the worker always uses idMode=deterministic (replays must reproduce document ids)");
        }
        if self.part.is_some_and(|p| p.1 > 1) && !cfg.timeout_exact {
            // partitions see only their sessions: the stream clock must be the broadcast one
            if matches!(cfg.raw.str("timeoutMode", None).as_deref(), Some("arkime" | "parity" | "arkime-strict")) {
                eprintln!("WARNING - {}: timeoutMode=arkime with a partitioned stream: using exact", self.lease.stream);
            }
            cfg.timeout_exact = true;
            cfg.timeout_strict = false;
        }
        let node = cfg.node_name.clone();
        let storage = Storage::new(&cfg, self.files.clone(), Some(self.es.clone()))?;
        storage.set_resumable(true);
        let (alloc, coord, es, fenced) = (self.alloc.clone(), self.ctx.coord.clone(), self.es.clone(), self.fenced.clone());
        let (stream, generation, part_idx) = (self.lease.stream.clone(), self.lease.generation, self.part_idx);
        let pfx = self.part.map(|(i, k)| format!("p{i}of{k}.")).unwrap_or_default();
        storage.set_num_allocator(Box::new(move |idx, key| {
            let k = format!("{pfx}{key}");
            let (fid, known) = match alloc.lock().unwrap().get(&idx) {
                Some((f, m)) => (*f, m.get(&k).copied()),
                None => return Ok(None),
            };
            if let Some(n) = known {
                return Ok(Some(n as u32));
            }
            let n = es.next_file_num()?;
            match coord.file_num(&stream, generation, part_idx, fid, Some(&k), n as i64) {
                Ok(v) => {
                    if let Some(e) = alloc.lock().unwrap().get_mut(&idx) {
                        e.1.insert(k, v);
                    }
                    Ok(Some(v as u32))
                }
                Err(CoordError::Stale(m)) => {
                    fenced.store(true, Relaxed);
                    Err(format!("lease fenced: {m}"))
                }
                Err(e) => Err(format!("recording file number: {e}")),
            }
        }));
        let mut e = Engine::new(cfg)?;
        e.partition = self.part.filter(|p| p.1 > 1);
        e.keep_oversize = storage.keeps_oversize();
        let st = storage.clone();
        let wf: crate::engine::WriterFactory = Arc::new(move || Box::new(st.clone()));
        let mut ctx = DocCtx::new(IdMode::Deterministic, &node, true);
        ctx.packet_pos_hook = storage.packet_pos_hook();
        e.set_output(Some(wf), ctx);
        Ok((e, storage))
    }

    fn e(&mut self) -> &mut Engine {
        self.engine.as_mut().unwrap()
    }

    fn check_fenced(&self) -> Result<(), Stop> {
        if self.fenced.load(Relaxed) { Err(Stop::Fenced) } else { Ok(()) }
    }

    // ---------------------------------------------------------------- checkpoints

    /// Load `checkpoint_ref`: a progress checkpoint is used only if it matches this lease's files,
    /// else its base. Returns true when resuming inside the leased files.
    fn restore(&mut self) -> Result<bool, String> {
        let Some(r) = self.lease.checkpoint_ref.clone() else { return Ok(false) };
        let mut h: Header<WState> = ckptfile::read_header(&self.ckdir.path_of(&r))?;
        let mut progress = false;
        let mut href = r.clone();
        if h.kind == CkKind::Progress {
            if self.progress_matches(&h.worker) {
                progress = true;
                self.base_ref = h.base_ref.clone();
            } else {
                eprintln!("INFO - {}: progress checkpoint {r} does not match the lease; resuming from its base", self.lease.stream);
                match h.base_ref.clone() {
                    Some(b) => {
                        h = ckptfile::read_header(&self.ckdir.path_of(&b))?;
                        href = b;
                    }
                    None => return Ok(false),
                }
            }
        }
        if h.kind == CkKind::Batch {
            self.base_ref = Some(href.clone());
        }
        let t0 = Instant::now();
        // a partition starting from a whole-stream checkpoint keeps only its sessions
        let mine = self.part.filter(|p| p.1 > 1);
        let split = match (h.worker.partition, mine) {
            (a, b) if a == b => None,
            (None, Some(p)) => Some(p),
            (a, b) => return Err(format!("checkpoint {href} is of partition {a:?}, the lease is {b:?}")),
        };
        let e = self.engine.as_mut().unwrap();
        e.ckpt_restore(&mut self.sink, &h.engine);
        let iter = PartsIter::new(&self.ckdir, &href, &h.parts)?;
        let mut iter = iter.filter(move |r| match (r, split) {
            (Ok(r), Some((i, k))) => partition_of(&r.fp, k) == i,
            _ => true,
        });
        let n = e.ckpt_import_sessions(&mut self.sink, &mut iter)?;
        let mut w = h.worker;
        w.partition = mine;
        if progress && !w.outputs.outputs.is_empty() {
            self.storage.as_ref().unwrap().restore(&w.outputs)?;
        }
        self.files.lock().unwrap().files = std::mem::take(&mut w.files).into_iter().map(WFile::into_input).collect();
        self.sink.drafts = w.drafts.iter().map(|(h, i, d)| (h.clone(), (i.clone(), d.clone()))).collect();
        if !progress {
            w.progress.clear();
            w.group = None;
            w.late_windows.clear();
        }
        w.outputs = Default::default();
        w.lease_kind = self.lease.kind.clone();
        w.reparse_job = self.st.reparse_job;
        self.st = w;
        eprintln!(
            "INFO - {}: restored {n} open sessions from {href} in {:.2}s{}",
            self.lease.stream,
            t0.elapsed().as_secs_f64(),
            if progress { " (resuming inside the batch)" } else { "" }
        );
        Ok(progress)
    }

    /// The progress checkpoint covers a prefix of this lease's overlap groups, whole groups only.
    fn progress_matches(&self, w: &WState) -> bool {
        if w.lease_kind != self.lease.kind || w.reparse_job != self.st.reparse_job {
            return false;
        }
        let p: HashSet<i64> = w.progress.iter().map(|f| f.file_id).collect();
        let mut covered = 0;
        for g in groups(&self.lease.files) {
            let inp = g.iter().filter(|f| p.contains(&f.file_id)).count();
            if inp == 0 {
                break;
            }
            if inp != g.len() {
                return false;
            }
            covered += inp;
        }
        if covered != p.len() {
            return false;
        }
        if let Some(gp) = &w.group {
            // the partially read group must be exactly the same set of files
            let ids: HashSet<i64> = gp.file_ids.iter().copied().collect();
            if !groups(&self.lease.files).iter().any(|g| g.iter().map(|f| f.file_id).collect::<HashSet<_>>() == ids) {
                return false;
            }
        }
        true
    }

    /// Write a checkpoint of the main engine. Returns its reference.
    fn write_checkpoint(&mut self, kind: CkKind) -> Result<String, String> {
        let t0 = Instant::now();
        self.ck_seq += 1;
        let r = self.ckdir.new_ref(self.lease.generation, self.ck_seq);
        let path = self.ckdir.path_of(&r);
        std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| format!("{}: {e}", path.display()))?;
        let parts: Arc<Mutex<Vec<SharedPart>>> = Arc::default();
        let (p2, base) = (parts.clone(), path.clone());
        let mk = move |k: usize| -> Box<dyn FnMut(crate::shard::SesRec) -> std::io::Result<()> + Send> {
            let slot: SharedPart = Arc::new(Mutex::new(None));
            {
                let mut v = p2.lock().unwrap();
                if v.len() <= k {
                    v.resize_with(k + 1, || Arc::new(Mutex::new(None)));
                }
                v[k] = slot.clone();
            }
            let ppath = PathBuf::from(format!("{}.p{k}", base.display()));
            *slot.lock().unwrap() = Some(PartWriter::create(&ppath).map_err(|e| format!("{}: {e}", ppath.display())));
            Box::new(move |rec| match slot.lock().unwrap().as_mut() {
                Some(Ok(w)) => w.write(&rec),
                Some(Err(e)) => Err(std::io::Error::other(e.clone())),
                None => Err(std::io::Error::other("no part writer")),
            })
        };
        let (est, info) = self.engine.as_mut().unwrap().ckpt_export(&mut self.sink, mk)?;
        if info.closed_unspillable > 0 {
            eprintln!(
                "WARNING - {}: {} sessions could not be serialised and were saved at the checkpoint",
                self.lease.stream, info.closed_unspillable
            );
        }
        let mut pinfo = vec![];
        for (k, slot) in parts.lock().unwrap().iter().enumerate() {
            let mut g = slot.lock().unwrap();
            let w = match g.as_mut() {
                Some(Ok(w)) => w,
                Some(Err(e)) => return Err(e.clone()),
                None => return Err("checkpoint part missing".into()),
            };
            let n = w.finish().map_err(|e| format!("checkpoint part {k}: {e}"))?;
            pinfo.push(PartInfo { name: format!("{}.p{k}", path.file_name().unwrap().to_string_lossy()), sessions: n });
        }
        let mut w = self.st.clone();
        w.partition = self.part.filter(|p| p.1 > 1);
        w.outputs = self.storage.as_ref().unwrap().snapshot()?;
        w.files = self.files.lock().unwrap().files.iter().map(WFile::from_input).collect();
        w.drafts = self.sink.drafts.iter().map(|(h, (i, d))| (h.clone(), i.clone(), d.clone())).collect();
        w.drafts.sort();
        let h = Header {
            version: ckptfile::VERSION,
            compat: ckptfile::compat_string(),
            fields: ckptfile::field_list(),
            stream: self.lease.stream.clone(),
            generation: self.lease.generation,
            created_ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
            kind: kind.clone(),
            base_ref: if kind == CkKind::Progress { self.base_ref.clone() } else { None },
            engine: est,
            worker: w,
            parts: pinfo,
        };
        ckptfile::write_header(&path, &h).map_err(|e| format!("{}: {e}", path.display()))?;
        let secs = t0.elapsed().as_secs_f64();
        self.ctx.metrics.checkpoint_seconds(secs);
        if let Ok(m) = std::fs::metadata(&path) {
            self.ctx.metrics.add(&self.ctx.metrics.checkpoint_bytes, m.len());
        }
        eprintln!("INFO - {}: checkpoint {r} ({:?}, {} sessions) in {secs:.2}s", self.lease.stream, kind, info.sessions);
        self.last_ck = Instant::now();
        self.bytes_since_ck = 0;
        Ok(r)
    }

    /// Every submitted document resolved (acked, duplicate or dead-lettered), then superseded drafts deleted.
    fn wait_acks(&mut self) -> Result<(), Stop> {
        self.es.flush_docs();
        while self.es.pending_docs() > 0 {
            self.check_fenced()?;
            std::thread::sleep(Duration::from_millis(20));
        }
        for (idx, id) in std::mem::take(&mut self.sink.deletes) {
            let r = self.es.sink.request_raw("DELETE", &format!("/{idx}/_doc/{}", enc(&id)), b"");
            match r {
                Ok(r) if (200..300).contains(&r.status) || r.status == 404 => {}
                Ok(r) => eprintln!("WARNING - deleting draft {idx}/{id}: HTTP {}", r.status),
                Err(e) => eprintln!("WARNING - deleting draft {idx}/{id}: {e}"),
            }
        }
        self.push_metrics();
        Ok(())
    }

    fn push_metrics(&mut self) {
        let m = self.ctx.metrics;
        let Some(e) = self.engine.as_ref() else { return };
        let t = e.shard_totals();
        let s = self.es.doc_stats();
        let cur = (e.totals.packets_read, e.totals.bytes_read, t.saved, self.sink.emitted);
        m.add(&m.packets_read, cur.0.saturating_sub(self.pushed.0));
        m.add(&m.bytes_read, cur.1.saturating_sub(self.pushed.1));
        m.add(&m.sessions, cur.2.saturating_sub(self.pushed.2));
        m.add(&m.docs_emitted, cur.3.saturating_sub(self.pushed.3));
        self.pushed = cur;
        m.open_sessions.store(t.sessions, Relaxed);
        m.spill_writes.store(t.spill_writes, Relaxed);
        m.spill_restores.store(t.spill_restores, Relaxed);
        m.spill_bytes.store(t.spill_bytes, Relaxed);
        m.unspillable_bytes.store(t.unspillable_bytes, Relaxed);
        m.es_pending.store(self.es.pending_docs(), Relaxed);
        let sc = (s.docs_ok, s.dup, s.dead_lettered, s.bulks, s.retries);
        let p = self.pushed_es;
        m.add(&m.docs_acked, sc.0.saturating_sub(p.0));
        m.add(&m.docs_dup, sc.1.saturating_sub(p.1));
        m.add(&m.docs_dead, sc.2.saturating_sub(p.2));
        m.add(&m.es_bulks, sc.3.saturating_sub(p.3));
        m.add(&m.es_retries, sc.4.saturating_sub(p.4));
        self.pushed_es = sc;
        m.add(&m.blocked_ms, e.blocked_ms.saturating_sub(self.pushed_blocked));
        self.pushed_blocked = e.blocked_ms;
        let r = Relaxed;
        self.live.packets.store(e.totals.packets_read, r);
        self.live.bytes.store(e.totals.bytes_read, r);
        self.live.written_bytes.store(t.written_bytes, r);
        self.live.sessions.store(t.saved, r);
        self.live.session_bytes.store(t.saved_bytes, r);
        self.live.monitoring.store(t.sessions, r);
        for (a, c) in self.live.ses.iter().zip(t.ses) {
            a.store(c as u64, r);
        }
    }

    // ---------------------------------------------------------------- main flow

    fn go(&mut self) -> Result<Outcome, Stop> {
        let resuming = self.restore().map_err(Stop::Error)?;
        self.cleanup_partial_outputs().map_err(Stop::Error)?;
        self.admits0 = self.e().over_budget_admits;
        if let Some(rp) = self.lease.reparse.clone()
            && rp["first_batch"].as_bool() == Some(true)
            && !resuming
            && self.lease.checkpoint_ref.is_none()
        {
            self.reparse_delete(&rp).map_err(Stop::Error)?;
        }
        // one stats writer per node: partition 0 (its packet counts cover the whole input)
        if self.part.is_none_or(|p| p.0 == 0) {
            self.stats = StatsThread::start(self.es.clone(), self.live.clone()).ok();
        }
        self.ctx.metrics.set_lease_state(&self.lease.stream, Some("processing"));
        let groups: Vec<Vec<LeaseFile>> = groups(&self.lease.files).into_iter().map(|g| g.into_iter().cloned().collect()).collect();
        for g in &groups {
            self.check_fenced()?;
            if self.ctx.shutdown.load(Relaxed) {
                return self.stop_and_release("shutdown");
            }
            self.group(g)?;
        }
        self.finish_batch()
    }

    /// Crash cleanup of rewritten outputs (PLAN §4.13): every output number recorded for this lease's
    /// files (and this partition) whose files doc has no `finishTimestamp` and that the restored
    /// checkpoint does not continue was being written when a previous holder died. Its pcap file and
    /// files doc are removed; the replay recreates it under the same number with identical content.
    /// Outputs the checkpoint continues were truncated to their checkpointed length by `restore`.
    fn cleanup_partial_outputs(&mut self) -> Result<(), String> {
        let pfx = self.part.map(|(i, k)| format!("p{i}of{k}.")).unwrap_or_else(|| "o".into());
        let resumed: HashSet<u32> = self.storage.as_ref().unwrap().open_nums().into_iter().collect();
        let mut nums: Vec<u32> = vec![];
        for f in &self.lease.files {
            for (k, n) in &f.nums {
                if k.starts_with(&pfx) && !resumed.contains(&(*n as u32)) {
                    nums.push(*n as u32);
                }
            }
        }
        if nums.is_empty() {
            return Ok(());
        }
        let node = self.es.opt.node.clone();
        for n in nums {
            let id = format!("{node}-{n}");
            let Some(src) = self.es.get_files_doc(&id)? else { continue };
            if !src["finishTimestamp"].is_null() || src["node"] != json!(node) {
                continue;
            }
            let Some(name) = src["name"].as_str() else { continue };
            match std::fs::remove_file(name) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("removing partial output {name}: {e}")),
            }
            self.es.delete_files_doc(&id)?;
            self.ctx.metrics.event("arkworker_partial_outputs_removed_total", "");
            eprintln!("INFO - {}: removed partial rewritten output {name} ({id}) of an earlier attempt", self.lease.stream);
        }
        Ok(())
    }

    /// Re-parse: delete the documents of this node in the job's time range first (PLAN §4.8.4).
    fn reparse_delete(&self, rp: &Value) -> Result<(), String> {
        let (Some(from), Some(to)) = (rp["from_ns"].as_i64(), rp["to_ns"].as_i64()) else { return Err("reparse lease without from_ns/to_ns".into()) };
        let q = json!({"query": {"bool": {"filter": [
            {"term": {"node": self.lease.node}},
            {"range": {"firstPacket": {"lte": to / 1_000_000}}},
            {"range": {"lastPacket": {"gte": from / 1_000_000}}},
        ]}}});
        let path = format!("/{}sessions3-*/_delete_by_query?conflicts=proceed&refresh=true&slices=auto", self.lease.sessions_index_prefix);
        let r = self.es.sink.request_json("POST", &path, Some(&q)).map_err(|e| format!("reparse delete: {e}"))?;
        if !(200..300).contains(&r.status) {
            return Err(format!("reparse delete: HTTP {} {}", r.status, r.body));
        }
        eprintln!(
            "INFO - {}: re-parse job {}: deleted {} documents of node {} in [{from}, {to}] ns",
            self.lease.stream, rp["job_id"], r.body["deleted"], self.lease.node
        );
        Ok(())
    }

    /// Ensure an Arkime file number for a leased file (lease, earlier allocation, or a new one
    /// recorded with the coordinator before use).
    fn file_num(&self, f: &LeaseFile) -> Result<u32, Stop> {
        if let Some(n) = f.arkime_file_num {
            return Ok(n as u32);
        }
        let n = self.es.next_file_num().map_err(Stop::Error)?;
        match self.ctx.coord.file_num(&self.lease.stream, self.lease.generation, self.part_idx, f.file_id, None, n as i64) {
            Ok(v) => Ok(v as u32),
            Err(CoordError::Stale(_)) => {
                self.fenced.store(true, Relaxed);
                Err(Stop::Fenced)
            }
            Err(e) => Err(Stop::Error(e.to_string())),
        }
    }

    /// The Arkime file number of pcapng section `k` (> 0) of a leased file: a keyed number (`sec<k>`)
    /// recorded with the coordinator before use, shared by the partitions.
    fn section_num(&self, f: &LeaseFile, k: usize) -> Result<u32, Stop> {
        let key = format!("sec{k}");
        if let Some(n) = f.nums.get(&key) {
            return Ok(*n as u32);
        }
        let n = self.es.next_file_num().map_err(Stop::Error)?;
        match self.ctx.coord.file_num(&self.lease.stream, self.lease.generation, self.part_idx, f.file_id, Some(&key), n as i64) {
            Ok(v) => Ok(v as u32),
            Err(CoordError::Stale(_)) => {
                self.fenced.store(true, Relaxed);
                Err(Stop::Fenced)
            }
            Err(e) => Err(Stop::Error(e.to_string())),
        }
    }

    fn group(&mut self, g: &[LeaseFile]) -> Result<(), Stop> {
        let done: HashMap<i64, FileProg> = self.st.progress.iter().filter(|p| p.done).map(|p| (p.file_id, p.clone())).collect();
        if g.iter().all(|f| done.contains_key(&f.file_id)) {
            for f in g {
                if let Some(r) = &done[&f.file_id].result {
                    self.results.push(serde_json::from_str(r).unwrap_or(Value::Null));
                }
            }
            return Ok(());
        }
        let late = g.iter().any(|f| f.late) && self.lease.kind != "reparse" && !self.in_late;
        let handed_back = g.iter().any(|f| self.ctx.late_handed_back.lock().unwrap().contains(&f.file_id));
        if handed_back {
            eprintln!("WARNING - {}: late file(s) came back after a re-parse request; processing them as a separate mini-stream", self.lease.stream);
        }
        if late && self.pol.late == LatePolicy::ReparseWindow && !handed_back {
            // whole seconds, widened (the API takes float seconds)
            let from = (g.iter().filter_map(|f| f.first_ts).min().unwrap_or(0).div_euclid(1_000_000_000) - 1) as f64;
            let to = (g.iter().filter_map(|f| f.last_ts.or(f.first_ts)).max().unwrap_or(0).div_euclid(1_000_000_000) + 2) as f64;
            self.ctx.late_handed_back.lock().unwrap().extend(g.iter().map(|f| f.file_id));
            for f in g {
                self.results.push(json!({"file_id": f.file_id, "status": "queued"}));
                self.st.progress.push(FileProg {
                    file_id: f.file_id,
                    idx: u32::MAX,
                    records: 0,
                    done: true,
                    result: Some(json!({"file_id": f.file_id, "status": "queued"}).to_string()),
                });
            }
            eprintln!(
                "INFO - {}: late file(s) {:?}: re-parse window [{from}, {to}] requested after this batch",
                self.lease.stream,
                g.iter().map(|f| f.file_id).collect::<Vec<_>>()
            );
            self.st.late_windows.push((from, to));
            return Ok(());
        }
        if late {
            return self.late_group(g);
        }
        let cur = self.st.group.take();
        let resume = cur.as_ref().is_some_and(|gp| {
            let ids: HashSet<i64> = gp.file_ids.iter().copied().collect();
            g.iter().all(|f| ids.contains(&f.file_id)) && ids.len() == g.len()
        });
        let prog: HashMap<i64, FileProg> = self.st.progress.iter().map(|p| (p.file_id, p.clone())).collect();
        let mut inputs = vec![];
        let mut sections: HashMap<u32, Vec<reader::NgSection>> = HashMap::new();
        let storage = self.storage.clone().unwrap();
        for f in g {
            // Arkime 7: a multi-section pcapng in place is one files doc (engine file index) per section
            let (idx, skip, secs) = match (resume, prog.get(&f.file_id)) {
                (true, Some(p)) => {
                    let (info, secs) = writer::sniff_input_sections(&f.path, self.es.arkime7_files());
                    self.alloc.lock().unwrap().insert(p.idx, (f.file_id, f.nums.clone()));
                    let rewritten = storage.set_input(p.idx, info);
                    let secs = if rewritten || secs.len() < 2 { vec![] } else { secs };
                    for k in 1..secs.len() {
                        storage.set_input(p.idx + k as u32, info);
                    }
                    (p.idx, p.records, secs)
                }
                _ => {
                    let size = std::fs::metadata(&f.path).map(|m| m.len()).unwrap_or(f.size as u64);
                    let prov = esout::quick_fingerprint(&f.path).map_err(|e| Stop::Error(format!("{}: {e}", f.path)))?;
                    let e = self.engine.as_mut().unwrap();
                    let idx = e.provenance.read().unwrap().len() as u32;
                    self.alloc.lock().unwrap().insert(idx, (f.file_id, f.nums.clone()));
                    let (info, secs) = writer::sniff_input_sections(&f.path, self.es.arkime7_files());
                    let rewritten = storage.set_input(idx, info);
                    let secs = if rewritten { vec![] } else { secs };
                    let nslots = secs.len().max(1);
                    for k in 0..nslots {
                        e.add_provenance(prov);
                        if k > 0 {
                            storage.set_input(idx + k as u32, info);
                        }
                    }
                    let firsts = if nslots > 1 { reader::pcapng_section_first_ts(&f.path, &secs) } else { vec![] };
                    for k in 0..nslots {
                        // rewritten inputs: every output gets a keyed number (the allocator), no files doc
                        let num = if rewritten {
                            0
                        } else if k == 0 {
                            self.file_num(f)?
                        } else {
                            self.section_num(f, k)?
                        };
                        let offs = secs.get(k).map(|s| s.offsets.clone());
                        {
                            let mut t = self.files.lock().unwrap();
                            let i = idx as usize + k;
                            if t.files.len() <= i {
                                t.files.resize(i + 1, InputFile::default());
                            }
                            t.files[i] = InputFile { name: f.path.clone(), size, num, interface_offsets: offs.clone(), ..Default::default() };
                        }
                        if !rewritten && !self.fenced.load(Relaxed) {
                            // in place: the files doc names the input; created before any session refers to it
                            let first = f.first_ts.unwrap_or(0);
                            let (sec, usec) = match firsts.get(k).copied().flatten() {
                                Some(t) if k > 0 => t,
                                _ => (first.div_euclid(1_000_000_000), first.rem_euclid(1_000_000_000) / 1000),
                            };
                            create_files_doc(&self.es, num, &f.path, size, sec, usec, offs.as_deref()).map_err(Stop::Error)?;
                        }
                    }
                    (idx, 0, if nslots > 1 { secs } else { vec![] })
                }
            };
            let e = self.engine.as_ref().unwrap();
            for k in 0..secs.len().max(1) {
                e.set_input_name(idx + k as u32, &f.path);
            }
            let starts = secs.iter().map(|s| s.start).collect();
            let inp = Input::open(&f.path, f.file_id, idx, skip, e.cfg.read_truncated_packets, e.keep_oversize, starts)
                .map_err(|e| Stop::Error(format!("{}: {e}", f.path)))?;
            sections.insert(idx, secs);
            inputs.push(inp);
        }
        // drop stale progress entries of this group; they are rewritten on the next checkpoint
        let ids: HashSet<i64> = g.iter().map(|f| f.file_id).collect();
        self.st.progress.retain(|p| !ids.contains(&p.file_id));
        let (acc_start, dedup) = match (resume, cur) {
            (true, Some(gp)) => (gp.acc_start, gp.dedup),
            _ => (snap(self.engine.as_mut().unwrap(), &mut self.sink), DedupState::default()),
        };
        let mut merge = Merge::new(inputs, self.pol.dedup, dedup);
        let mut n = 0u64;
        let tick_every = 256;
        while let Some((k, rec)) = merge.next() {
            let idx = merge.inputs[k].file_idx(rec.pos);
            let ts_ns = rec.ts_sec * 1_000_000_000 + rec.ts_usec * 1000;
            if ts_ns > self.st.max_ts_ns {
                self.st.max_ts_ns = ts_ns;
            }
            self.bytes_since_ck += rec.data.len() as u64;
            let e = self.engine.as_mut().unwrap();
            e.totals.packets_read += 1;
            e.totals.bytes_read += rec.data.len() as u64;
            let mut p = Packet::new(rec.data, rec.ts_sec, rec.ts_usec, rec.pos, idx, rec.dlt);
            p.orig_len = rec.orig_len;
            p.oversize = rec.oversize;
            e.packet(p, &mut self.sink);
            n += 1;
            if n.is_multiple_of(tick_every) {
                self.check_fenced()?;
                self.push_metrics();
                if self.in_late {
                    continue;
                }
                if self.ctx.shutdown.load(Relaxed) {
                    self.st.group =
                        Some(GroupProg { file_ids: g.iter().map(|f| f.file_id).collect(), acc_start: acc_start.clone(), dedup: merge.state.clone() });
                    self.record_positions(&merge);
                    return Err(self.stop_and_release("shutdown").map_or_else(|e| e, Stop::Done));
                }
                if self.budget_stuck() {
                    self.st.group =
                        Some(GroupProg { file_ids: g.iter().map(|f| f.file_id).collect(), acc_start: acc_start.clone(), dedup: merge.state.clone() });
                    self.record_positions(&merge);
                    return Err(self.stop_and_release("budget_exhausted").map_or_else(|e| e, Stop::Done));
                }
                if self.last_ck.elapsed() >= self.pol.ck_every || self.bytes_since_ck >= self.pol.ck_bytes {
                    self.st.group =
                        Some(GroupProg { file_ids: g.iter().map(|f| f.file_id).collect(), acc_start: acc_start.clone(), dedup: merge.state.clone() });
                    self.record_positions(&merge);
                    self.progress_checkpoint()?;
                    self.st.group = None;
                }
            }
        }
        // end of the group: file results
        let e = self.engine.as_mut().unwrap();
        e.flush_batches(&mut self.sink);
        let mut totals = (0u64, 0u64, 0u64);
        for inp in &merge.inputs {
            let st = inp.reader_stats();
            totals.0 += st.truncated_tail_bytes;
            totals.1 += st.skipped_oversize;
            if st.error.is_some() {
                totals.2 += 1;
            }
        }
        e.totals.truncated_tail_bytes += totals.0;
        e.totals.skipped_oversize += totals.1;
        e.totals.read_errors += totals.2;
        let acc_end = snap(e, &mut self.sink);
        // rewritten outputs: every shard has written the group's packets (barrier above), then flush,
        // fsync and the files close update before the inputs count as done
        e.sync(&mut self.sink);
        let mut finish_err = HashMap::new();
        for inp in &merge.inputs {
            if let Err(x) = storage.finish_input(inp.idx) {
                eprintln!("ERROR - {}: {x}", inp.path);
                finish_err.insert(inp.idx, x);
            }
        }
        let outputs = storage.closed();
        let dups: u64 = merge.inputs.iter().map(|i| i.dups).sum();
        let group_acc = accounting(&acc_start, &acc_end, dups, self.part);
        for inp in &merge.inputs {
            let st = inp.reader_stats().clone();
            let b3 = inp.blake3_full().ok();
            let mut status = "done";
            if st.truncated_tail_bytes > 0 || st.error.is_some() {
                status = "done_with_warnings";
            }
            let mut acc = if merge.inputs.len() == 1 {
                group_acc.clone()
            } else {
                json!({"packets_read": inp.records, "bytes_read": inp.bytes, "duplicate_overlap": inp.dups,
                       "overlap_group": merge.inputs.iter().map(|i| i.file_id).collect::<Vec<_>>(), "group": group_acc})
            };
            let wf = self.files.lock().unwrap().files.get(inp.idx as usize).cloned().unwrap_or_default();
            let inplace = wf.num != 0 && wf.num != u32::MAX;
            let secs = sections.get(&inp.idx).cloned().unwrap_or_default();
            // the in-place files docs: one, or one per pcapng section (dev7 per-slot close updates)
            let fsize = std::fs::metadata(&inp.path).map(|m| m.len()).unwrap_or(0);
            let slots: Vec<(InputFile, u64, u64, Option<(i64, i64)>)> = if secs.len() > 1 {
                let t = self.files.lock().unwrap();
                reader::section_bytes(&secs, fsize)
                    .into_iter()
                    .enumerate()
                    .map(|(k, b)| {
                        let (n, last) = inp.sections.get(k).copied().unwrap_or_default();
                        (t.files.get(inp.idx as usize + k).cloned().unwrap_or_default(), b, n, last)
                    })
                    .collect()
            } else {
                vec![(wf.clone(), fsize, inp.records, inp.last_ts)]
            };
            // partitions: partition 0 closes the shared in-place files docs; the sessions counters of
            // all partitions are summed when the batch is merged
            if inplace && self.part.is_none_or(|p| p.0 == 0) && !self.fenced.load(Relaxed) {
                for (sf, bytes, n, last) in &slots {
                    if let Err(e) = self.es.update_file(sf, *bytes, *n, *last) {
                        eprintln!("ERROR - {e}");
                    }
                }
            }
            let rewritten: Vec<Value> = outputs
                .iter()
                .filter(|o| o.input_idx == inp.idx)
                .map(|o| json!({"num": o.num, "name": o.name, "packets": o.packets, "filesize": o.filesize}))
                .collect();
            let ledger_num =
                if wf.num != 0 && wf.num != u32::MAX { Some(wf.num) } else { rewritten.first().and_then(|o| o["num"].as_u64()).map(|n| n as u32) };
            if let Some(x) = finish_err.get(&inp.idx) {
                status = "done_with_errors";
                let _ = x;
            }
            if !rewritten.is_empty() {
                acc["rewritten"] = rewritten.into();
            }
            let last_ts = inp.last_ts.map(|(s, us)| s * 1_000_000_000 + us * 1000);
            let mut res = json!({"file_id": inp.file_id, "status": status, "accounting": acc, "blake3_full": b3,
                                 "packets": inp.records, "arkime_file_num": ledger_num});
            if let Some(x) = finish_err.get(&inp.idx) {
                res["error"] = x.clone().into();
            }
            if inplace && self.part.is_some_and(|p| p.1 > 1) {
                let docs: Vec<Value> =
                    slots.iter().map(|(sf, ..)| json!({"num": sf.num, "started": sf.sessions_started, "present": sf.sessions_present})).collect();
                res["files_doc"] = if docs.len() == 1 { docs[0].clone() } else { docs.into() };
            }
            if let Some(t) = last_ts {
                res["last_ts"] = t.into();
            }
            if let Some(err) = &st.error {
                res["error"] = err.clone().into();
            }
            self.st.progress.push(FileProg { file_id: inp.file_id, idx: inp.idx, records: inp.records, done: true, result: Some(res.to_string()) });
            self.results.push(res);
        }
        self.push_metrics();
        Ok(())
    }

    fn record_positions(&mut self, merge: &Merge) {
        for inp in &merge.inputs {
            self.st.progress.retain(|p| p.file_id != inp.file_id);
            self.st.progress.push(FileProg { file_id: inp.file_id, idx: inp.idx, records: inp.records, done: false, result: None });
        }
    }

    fn progress_checkpoint(&mut self) -> Result<(), Stop> {
        self.ctx.metrics.set_lease_state(&self.lease.stream, Some("checkpointing"));
        let r = self.write_checkpoint(CkKind::Progress).map_err(Stop::Error)?;
        self.wait_acks()?;
        self.flush_wise_retry()?;
        match self.ctx.coord.heartbeat(&self.lease.stream, self.lease.generation, self.part_idx, Some(&r)) {
            Ok(()) => eprintln!("INFO - {}: progress checkpoint {r} recorded", self.lease.stream),
            Err(CoordError::Stale(_)) => {
                self.fenced.store(true, Relaxed);
                return Err(Stop::Fenced);
            }
            Err(e) => eprintln!("WARNING - {}: progress checkpoint not recorded: {e}", self.lease.stream),
        }
        self.ctx.metrics.set_lease_state(&self.lease.stream, Some("processing"));
        Ok(())
    }

    /// Hand the `wise-failed` documents emitted so far to the coordinator before a progress checkpoint
    /// becomes the resume point (a resume would not emit them again). Batch ends carry them in `complete`.
    fn flush_wise_retry(&mut self) -> Result<(), Stop> {
        if self.sink.wise_failed.is_empty() {
            return Ok(());
        }
        let items = std::mem::take(&mut self.sink.wise_failed);
        match self.ctx.coord.wise_retry(&self.lease.interface, &items) {
            Ok(_) => Ok(()),
            Err(e) => {
                self.sink.wise_failed = items;
                Err(Stop::Error(format!("recording wise_retry: {e}")))
            }
        }
    }

    /// Stuck at 100 % of the budget with nothing spillable (the engine admitted input over budget).
    fn budget_stuck(&self) -> bool {
        let e = self.engine.as_ref().unwrap();
        e.over_budget_admits > self.admits0 && !self.ctx.budget_released.lock().unwrap().contains(&self.lease_key)
    }

    /// SIGTERM / budget: stop input, checkpoint, release the lease with the checkpoint.
    fn stop_and_release(&mut self, reason: &str) -> Result<Outcome, Stop> {
        self.ctx.metrics.set_lease_state(&self.lease.stream, Some("releasing"));
        let r = self.write_checkpoint(CkKind::Progress).map_err(Stop::Error)?;
        self.wait_acks()?;
        self.flush_wise_retry()?;
        if reason == "budget_exhausted" {
            self.ctx.budget_released.lock().unwrap().insert(self.lease_key.clone());
        }
        let wm = self.watermark();
        match self.ctx.coord.release(&self.lease.stream, self.lease.generation, self.part_idx, reason, Some(&r), wm) {
            Ok(v) => {
                eprintln!("INFO - {}: lease released ({reason}): {v}", self.lease.stream);
                self.ctx.metrics.event("arkworker_lease_events_total", &format!("event=\"released_{reason}\""));
                Ok(Outcome::Released(reason.into()))
            }
            Err(CoordError::Stale(_)) => Err(Stop::Fenced),
            Err(e) => Err(Stop::Error(e.to_string())),
        }
    }

    fn watermark(&self) -> Option<i64> {
        (self.st.max_ts_ns > 0).then(|| self.st.max_ts_ns - self.pol.late_slack_ns)
    }

    /// `lateFilePolicy=separate`: the group is an independent mini-stream tagged `late-data`.
    fn late_group(&mut self, g: &[LeaseFile]) -> Result<(), Stop> {
        let (_, cfg) = stream_config(self.ctx, self.lease, true).map_err(Stop::Error)?;
        // swap the main engine out while the late group is processed (its state is untouched)
        let main_files = std::mem::take(&mut self.files.lock().unwrap().files);
        let (late, late_storage) = self.new_engine(cfg).map_err(Stop::Error)?;
        let main = self.engine.replace(late);
        let main_storage = self.storage.replace(late_storage);
        let main_max = self.st.max_ts_ns;
        let saved_prog = std::mem::take(&mut self.st.progress);
        self.in_late = true;
        let r = self.group(g);
        self.in_late = false;
        if r.is_ok() {
            let mut e = self.engine.take().unwrap();
            e.finish(&mut self.sink);
            self.engine = Some(e);
            if let Some(st) = &self.storage
                && let Err(x) = st.finish()
            {
                eprintln!("ERROR - late data outputs: {x}");
            }
        }
        self.storage = main_storage;
        let late_prog = std::mem::replace(&mut self.st.progress, saved_prog);
        self.st.progress.extend(late_prog.into_iter().map(|mut p| {
            p.idx = u32::MAX;
            p
        }));
        self.st.max_ts_ns = main_max;
        let mut late_engine = std::mem::replace(&mut self.engine, main);
        if let Some(e) = late_engine.as_mut() {
            e.release_writers();
        }
        self.files.lock().unwrap().files = main_files;
        r
    }

    fn finish_batch(&mut self) -> Result<Outcome, Stop> {
        self.check_fenced()?;
        self.ctx.metrics.set_lease_state(&self.lease.stream, Some("completing"));
        let finalize = self.lease.finalize || self.lease.kind == "finalize";
        let mut ck_ref = None;
        if finalize {
            let mut e = self.engine.take().unwrap();
            e.finish(&mut self.sink);
            self.engine = Some(e);
            self.st.drafts.clear();
        } else {
            if self.pol.midsave {
                self.engine.as_mut().unwrap().midsave_all(&mut self.sink);
            }
            if let Some(after) = self.pol.drafts {
                let older = self.e().watermark() - after;
                let docs = self.engine.as_mut().unwrap().drafts(&mut self.sink, older);
                let n = docs.len();
                for d in docs {
                    if self.fenced.load(Relaxed) {
                        break;
                    }
                    if let Some(id) = &d.id {
                        if let Some((oi, oid)) = self.sink.drafts.get(id_hash(id))
                            && (oi != &d.index || oid != id)
                        {
                            self.sink.deletes.push((oi.clone(), oid.clone()));
                        }
                        self.sink.drafts.insert(id_hash(id).to_string(), (d.index.clone(), id.clone()));
                    }
                    self.es.submit_doc(Op { action: Action::Index, index: d.index, id: d.id, body: d.body, tag: 0 });
                }
                self.ctx.metrics.add(&self.ctx.metrics.drafts, n as u64);
            }
            self.st.progress.clear();
            self.st.group = None;
            ck_ref = Some(self.write_checkpoint(CkKind::Batch).map_err(Stop::Error)?);
        }
        if let Some(st) = &self.storage
            && let Err(x) = st.finish()
        {
            return Err(Stop::Error(format!("closing rewritten pcap files: {x}")));
        }
        self.wait_acks()?;
        if let Some(st) = self.stats.take() {
            self.push_metrics();
            st.finish();
        }
        let s = self.es.doc_stats();
        let dead = s.dead_lettered - self.dead0;
        let mut files = std::mem::take(&mut self.results);
        let mut deadletters = vec![];
        if dead > 0 {
            for f in files.iter_mut() {
                if f["status"].as_str().is_some_and(|x| x.starts_with("done")) {
                    f["status"] = "done_with_errors".into();
                    f["error"] = format!("{dead} documents dead-lettered in this batch").into();
                }
            }
            deadletters.push(json!({"path": self.dead_dir.clone(), "count": dead, "reason": "es item errors"}));
        }
        let state = if finalize { "finalized" } else { "waiting" };
        let body = json!({
            "gen": self.lease.generation, "worker_id": self.ctx.coord.worker_id, "files": files,
            "checkpoint_ref": ck_ref, "watermark": self.watermark(), "state": state, "deadletters": deadletters,
            "wise_retry": std::mem::take(&mut self.sink.wise_failed),
            "partition": self.part_idx,
            "cluster_db": if self.es.pg.is_some() { "postgres" } else { "elasticsearch" },
        });
        let merged;
        match self.ctx.coord.complete(&self.lease.stream, &body) {
            Ok(v) => {
                merged = self.part_idx.is_some() && v["partitions_pending"].as_i64() == Some(0);
                // partitioned batch merged: the summed sessions counters of the in-place files docs,
                // recorded by the coordinator; handed to us when it can't write them itself (a
                // Postgres cluster db without its clusterDbUrl). Unacknowledged ones come back with
                // a later lease answer (to any Postgres worker), so a crash here loses nothing.
                if let Some(rows) = v["files_counters"].as_array().filter(|r| !r.is_empty())
                    && let Some(cw) = &self.ctx.counters
                {
                    if std::env::var("ARK_WORKER_FAULT").is_ok_and(|f| f == "kill-after-merge") {
                        eprintln!("INFO - ARK_WORKER_FAULT=kill-after-merge: SIGKILL before writing the merged counters");
                        // SAFETY: plain syscall (testing hook)
                        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
                    }
                    let ids = cw.apply(rows);
                    if !ids.is_empty()
                        && let Err(e) = self.ctx.coord.counters_applied(&ids)
                    {
                        eprintln!("WARNING - acknowledging files doc counters: {e}");
                    }
                }
                eprintln!(
                    "INFO - {}: batch complete ({} files, state {state}, {} docs emitted): {v}",
                    self.lease.stream,
                    body["files"].as_array().map_or(0, |a| a.len()),
                    self.sink.emitted
                );
                self.ctx.metrics.event("arkworker_lease_events_total", "event=\"completed\"");
                for f in body["files"].as_array().into_iter().flatten() {
                    self.ctx.metrics.event("arkworker_files_total", &format!("status=\"{}\"", f["status"].as_str().unwrap_or("?")));
                }
            }
            Err(CoordError::Stale(_)) => return Err(Stop::Fenced),
            Err(e) => return Err(Stop::Error(format!("complete: {e}"))),
        }
        // committed: older checkpoints of the stream are garbage (re-parse leases keep the stream's)
        if self.lease.kind != "reparse" {
            let keep: Vec<&str> = ck_ref.iter().map(|s| s.as_str()).collect();
            self.ckdir.cleanup(&keep);
            let top = CkDir::new(&self.ctx.ckpt_root, &self.lease.stream);
            if merged {
                // the whole-stream checkpoint the partitions started from is no longer referenced
                top.cleanup(&[]);
            } else if self.part.is_none() {
                top.cleanup_partitions();
            }
        }
        if self.part.is_some_and(|p| p.0 != 0) {
            self.st.late_windows.clear(); // partition 0 asks for the re-parse windows
        }
        for (from, to) in std::mem::take(&mut self.st.late_windows) {
            match self.ctx.coord.reparse(&self.lease.interface, from, to, "late file (lateFilePolicy=reparse-window)") {
                Ok(v) => eprintln!("INFO - {}: re-parse job for late data: {v}", self.lease.stream),
                Err(e) => eprintln!("WARNING - {}: re-parse request for late data failed: {e}", self.lease.stream),
            }
        }
        Ok(Outcome::Completed)
    }
}

/// Session records of all parts of a checkpoint.
struct PartsIter {
    parts: std::vec::IntoIter<(PathBuf, u64)>,
    cur: Option<PartReader>,
}

impl PartsIter {
    fn new(dir: &CkDir, href: &str, parts: &[PartInfo]) -> Result<PartsIter, String> {
        let base = dir.path_of(href);
        let d = base.parent().unwrap().to_path_buf();
        Ok(PartsIter { parts: parts.iter().map(|p| (d.join(&p.name), p.sessions)).collect::<Vec<_>>().into_iter(), cur: None })
    }
}

impl Iterator for PartsIter {
    type Item = Result<crate::shard::SesRec, String>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(c) = self.cur.as_mut() {
                match c.next() {
                    Some(r) => return Some(r),
                    None => self.cur = None,
                }
            }
            let (p, n) = self.parts.next()?;
            match PartReader::open(&p, n) {
                Ok(r) => self.cur = Some(r),
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

/// Consecutive files of the same overlap group.
pub fn groups(files: &[LeaseFile]) -> Vec<Vec<&LeaseFile>> {
    let mut out: Vec<Vec<&LeaseFile>> = vec![];
    for f in files {
        match out.last_mut() {
            Some(g) if g[0].overlap_group == f.overlap_group => g.push(f),
            _ => out.push(vec![f]),
        }
    }
    out
}

/// Why processing stopped early.
#[derive(Debug)]
pub enum Stop {
    Fenced,
    Error(String),
    Done(Outcome),
}

/// Heartbeats every `every` until stopped; a 409 sets `fenced`.
pub struct Heartbeat {
    stop: Arc<AtomicBool>,
    h: Option<std::thread::JoinHandle<()>>,
}

impl Heartbeat {
    pub fn start(coord: Coordinator, stream: String, generation: i64, part: Option<i32>, every: Duration, fenced: Arc<AtomicBool>) -> Heartbeat {
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let h = std::thread::Builder::new()
            .name(format!("hb-{stream}"))
            .spawn(move || {
                let mut next = Instant::now() + every;
                while !s2.load(Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                    if Instant::now() < next {
                        continue;
                    }
                    next = Instant::now() + every;
                    match coord.heartbeat(&stream, generation, part, None) {
                        Ok(()) => {}
                        Err(CoordError::Stale(m)) => {
                            eprintln!("ERROR - {stream}: lease lost ({m}); stopping all writes");
                            fenced.store(true, Relaxed);
                            return;
                        }
                        Err(e) => eprintln!("WARNING - {stream}: heartbeat failed: {e}"),
                    }
                }
            })
            .expect("heartbeat thread");
        Heartbeat { stop, h: Some(h) }
    }
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(h) = self.h.take() {
            let _ = h.join();
        }
    }
}

/// Process one lease to its end. Never panics the worker: errors release the lease.
pub fn run_lease(ctx: &Ctx, lease: Lease) -> Outcome {
    let m = ctx.metrics;
    m.event("arkworker_lease_events_total", "event=\"granted\"");
    m.set_lease_state(&lease.stream, Some("starting"));
    eprintln!(
        "INFO - lease {}{} gen {} kind {} files {} checkpoint {:?} finalize {}",
        lease.stream,
        lease.partition.map(|p| format!(" partition {}/{}", p.index, p.count)).unwrap_or_default(),
        lease.generation,
        lease.kind,
        lease.files.len(),
        lease.checkpoint_ref,
        lease.finalize
    );
    let fenced = Arc::new(AtomicBool::new(false));
    let every = Duration::from_secs((lease.ttl_seconds as u64 / 6).clamp(1, 10));
    let part = lease.partition.map(|p| p.index);
    let hb = Heartbeat::start(ctx.coord.clone(), lease.stream.clone(), lease.generation, part, every, fenced.clone());
    let res = match Run::new(ctx, &lease, fenced.clone()) {
        Ok(mut run) => {
            let r = run.go();
            run.push_metrics();
            if let Some(s) = run.stats.take() {
                s.finish();
            }
            if let Some(e) = run.engine.as_mut() {
                e.release_writers();
            }
            r
        }
        Err(e) => Err(Stop::Error(e)),
    };
    drop(hb);
    let out = match res {
        Ok(o) | Err(Stop::Done(o)) => o,
        Err(Stop::Fenced) => {
            eprintln!(
                "ERROR - {}: lease generation {} fenced; work since the last checkpoint is replayed by the new holder",
                lease.stream, lease.generation
            );
            m.event("arkworker_lease_events_total", "event=\"fenced\"");
            Outcome::Fenced
        }
        Err(Stop::Error(e)) => {
            eprintln!("ERROR - {}: {e}", lease.stream);
            m.event("arkworker_lease_events_total", "event=\"error\"");
            let _ = ctx.coord.release(&lease.stream, lease.generation, part, "error", None, None);
            Outcome::Released(format!("error: {e}"))
        }
    };
    m.set_lease_state(&lease.stream, None);
    out
}
