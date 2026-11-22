//! Wires reader -> decoder -> shard -> document sink.

use std::io::Write;
use std::sync::Arc;

use crate::config::Config;
use crate::corefields;
use crate::db::Doc;
use crate::db::{DocCtx, Provenance};
use crate::decode::Decoder;
use crate::field::{self, FieldRegistry};
use crate::geo::{self, GeoDb};
use crate::mem;
use crate::packet::Packet;
use crate::parsers::{self, Classifiers, ParserInit};
use crate::reader::PcapReader;
use crate::shard::{PcapWriter, QEv, Shard, ShardLive, ShardTotals, SweepCmd};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};

mod ckpt;
pub mod strict;
pub use ckpt::EngineState;

/// Receives finished session documents.
pub trait DocSink {
    fn doc(&mut self, d: Doc);
}

/// Collects documents in memory (tests, embedding).
#[derive(Default)]
pub struct VecSink(pub Vec<Doc>);

impl DocSink for VecSink {
    fn doc(&mut self, d: Doc) {
        self.0.push(d);
    }
}

/// Arkime `--tests` output on a writer (stderr in the CLI).
pub struct TestsSink<W: Write> {
    w: W,
    n: usize,
}

impl<W: Write> TestsSink<W> {
    pub fn new(mut w: W) -> Self {
        let _ = w.write_all(b"{\"sessions3\": [\n");
        TestsSink { w, n: 0 }
    }
    pub fn finish(mut self) -> W {
        let _ = self.w.write_all(b"]}\n");
        let _ = self.w.flush();
        self.w
    }
}

impl<W: Write> DocSink for TestsSink<W> {
    fn doc(&mut self, d: Doc) {
        self.n += 1;
        let mut out = Vec::with_capacity(d.body.len() + 128);
        out.extend_from_slice(if self.n == 1 { b"  " } else { b"  ," });
        out.extend_from_slice(b"{\"header\":{\"index\":{\"_index\":\"");
        out.extend_from_slice(d.index.as_bytes());
        out.push(b'"');
        if let Some(id) = &d.id {
            out.extend_from_slice(b", \"_id\": \"");
            out.extend_from_slice(id.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"}},\n  \"body\":");
        out.extend_from_slice(&d.body);
        out.extend_from_slice(b"}\n");
        let _ = self.w.write_all(&out);
    }
}

/// One-time global initialisation (field registry, classifiers, geo). Idempotent.
pub fn init_globals(cfg: &Config) -> Result<(), String> {
    if field::try_registry().is_some() {
        return Ok(());
    }
    crate::config::set_arkime7(cfg.arkime7);
    let mut reg = FieldRegistry::new();
    if !cfg.parser_enabled("arp") {
        reg.no_count_groups.push("arp".into()); // arp fields are core here but come from arp.so in Arkime
    }
    let core = corefields::define_pre_parsers(&mut reg);
    let mut cls = Classifiers::default();
    #[cfg(feature = "python")]
    crate::python::init(cfg);
    {
        let mut ctx = ParserInit { fields: &mut reg, cfg, classifiers: &mut cls };
        parsers::init_all(&mut ctx);
        #[cfg(feature = "python")]
        crate::python::load_parsers_dir(&mut ctx);
    }
    let custom: Vec<(String, String)> =
        cfg.raw.section_keys("custom-fields").into_iter().filter_map(|k| cfg.raw.section_str("custom-fields", &k).map(|v| (k, v))).collect();
    corefields::define_post_parsers(&mut reg, core, &custom);
    #[cfg(feature = "python")]
    {
        let mut ctx = ParserInit { fields: &mut reg, cfg, classifiers: &mut cls };
        crate::python::load_plugins(&mut ctx);
    }
    reg.finalize();
    if std::env::var_os("ARK_DEBUG_INTERNALS").is_some() {
        for p in (0..1024).rev() {
            if let Some(e) = reg.internal_exp(p) {
                eprintln!("internal {p} {e}");
            }
        }
    }
    field::install(reg);
    parsers::install(cls);
    #[cfg(feature = "python")]
    crate::python::install_hooks();
    let g = GeoDb::load(&cfg.geo_country, &cfg.geo_asn, cfg.rir_file.as_deref(), cfg.oui_file.as_deref())?;
    geo::install(g);
    // plugins (WISE bootstraps its fields), extraOps/override/packet-drop tables, rules, then the remap table
    crate::wise::init(cfg)?;
    crate::ipconf::init(cfg, &cfg.extra_ops)?;
    crate::ipconf::init_filename_ops(cfg)?;
    crate::rules::init(cfg)?;
    crate::fieldops::load_remap(cfg);
    Ok(())
}

/// Bytes currently held by the embedded Python heap (0 without Python).
pub fn python_heap_bytes() -> u64 {
    #[cfg(feature = "python")]
    return crate::python::python_heap_bytes();
    #[cfg(not(feature = "python"))]
    0
}

/// One-line Python summary for the final stats (None when Python is off); flushes Python's stdio.
pub fn python_finish() -> Option<String> {
    #[cfg(feature = "python")]
    return crate::python::finish();
    #[cfg(not(feature = "python"))]
    None
}

/// Per input file results (Arkime `offlineInfo` lastPackets/lastBytes/lastPacketTime).
#[derive(Default, Debug, Clone)]
pub struct FileResult {
    pub records: u64,
    pub bytes: u64,
    pub last_ts: Option<(i64, i64)>,
    /// Per pcapng section when `section_starts` was set: (records, last record time).
    pub sections: Vec<(u64, Option<(i64, i64)>)>,
}

/// Totals over the whole stream.
#[derive(Default, Debug, Clone)]
pub struct StreamTotals {
    pub packets_read: u64,
    pub bytes_read: u64,
    pub skipped_oversize: u64,
    pub truncated_tail_bytes: u64,
    pub read_errors: u64,
}

/// Builds a pcap writer for each shard (ES / dry-run modes).
pub type WriterFactory = Arc<dyn Fn() -> Box<dyn PcapWriter> + Send + Sync>;

/// Messages from the dispatcher to a shard, in stream order.
pub enum Msg {
    /// A decoded packet with the stream watermark before/after it.
    Pkt(Packet, i64, i64),
    /// The watermark advanced (exact timeout mode).
    Tick(i64),
    /// End of input: save everything and stop.
    Flush,
    /// Run code on the shard (checkpoints, barriers); the returned closure runs after the documents
    /// it produced were handed to the output channel.
    Call(Box<dyn FnOnce(&mut Shard) -> Box<dyn FnOnce() + Send> + Send>),
    /// Barrier (`Engine::sync`): answer `Out::Synced` once everything before it is processed.
    Sync,
    /// Timeout decision of the dispatcher (`timeoutMode=arkime-strict`).
    Cmd(SweepCmd),
}

enum Out {
    Docs(Vec<Doc>),
    Done,
    Synced,
    /// `timeoutMode=arkime-strict`: shard, last packet processed, queue events since the last ack.
    Acks(usize, u64, Vec<(u64, QEv)>),
}

struct Worker {
    tx: Sender<Vec<Msg>>,
    batch: Vec<Msg>,
    join: Option<std::thread::JoinHandle<()>>,
}

const BATCH: usize = 256;

/// Observer of decoded packets that may emit its own documents (flow export decoding, `src/flows`).
pub trait PacketTap {
    fn packet(&mut self, p: &Packet, sink: &mut dyn DocSink);
    fn finish(&mut self, sink: &mut dyn DocSink);
    /// Documents emitted and their JSON bytes.
    fn docs(&self) -> (u64, u64);
    fn summary(&self) -> String;
}

pub struct Engine {
    /// Optional packet observer (None unless configured, e.g. `flowCollectorPorts`).
    pub tap: Option<Box<dyn PacketTap>>,
    pub cfg: Arc<Config>,
    pub decoder: Decoder,
    pending: Vec<Packet>,
    /// Dispatch sequence number of the last packet.
    seq: u64,
    /// Stream clock: second of the last dispatched packet.
    wm: i64,
    pub totals: StreamTotals,
    /// Called every few thousand packets and at the end of each file (stats publishing).
    pub tick: Option<Box<dyn FnMut(&Engine)>>,
    /// Read records with caplen > 0xffff (cut to 0xffff) instead of skipping them (rewrite storage).
    pub keep_oversize: bool,
    /// Arkime 7 per-section files docs: start offsets of the next input's pcapng sections
    /// (reader::NgSection::start); a record at or past start k gets file index `file_idx + k`.
    pub section_starts: Vec<u64>,
    synced: usize,
    /// Memory snapshot after init and at end of input (before the final flush).
    pub mem_start: MemSnap,
    pub mem_eof: MemSnap,
    /// Number of session shards.
    pub nshards: usize,
    /// The shard when `nshards == 1` (runs on the calling thread).
    inline: Option<Box<Shard>>,
    workers: Vec<Worker>,
    out_rx: Option<Receiver<Out>>,
    lives: Vec<Arc<ShardLive>>,
    writer_factory: Option<WriterFactory>,
    doc_ctx: DocCtx,
    /// Dispatcher-side writer: assigns file numbers in stream order (deterministic for any shard count).
    main_writer: Option<Box<dyn PcapWriter>>,
    file_seen: Vec<bool>,
    /// Input-file provenance (shared with every shard's DocCtx).
    pub provenance: Provenance,
    /// `filenameOps` per input file (shared with every shard's DocCtx).
    pub file_ops: crate::ipconf::FileOps,
    stuck_secs: u64,
    stuck_warned: bool,
    stuck_until: Option<std::time::Instant>,
    /// Times input was admitted over budget because nothing could be spilled.
    pub over_budget_admits: u64,
    /// Time spent with admission blocked by memory pressure.
    pub blocked_ms: u64,
    /// Hash partition `(index, count)` of a partitioned stream lease (PLAN §4.4): every packet is
    /// decoded and drives the stream clock, but only sessions with `fp[0] % count == index` are
    /// processed (`partition_of`). Packets that make no session (decode discards) are accounted by
    /// partition 0.
    pub partition: Option<(u32, u32)>,
    /// Decoded packets skipped because their session belongs to another partition.
    pub part_skipped: u64,
    /// `timeoutMode=arkime-strict` with shard threads: the global session queues.
    strict: Option<Box<strict::Strict>>,
    strict_out: Vec<(usize, SweepCmd)>,
}

/// Partition of a session fingerprint (see `Engine::partition`).
pub fn partition_of(fp: &[u64; 2], count: u32) -> u32 {
    (fp[0] % count.max(1) as u64) as u32
}

/// Heap/RSS/open sessions at one point in time.
#[derive(Default, Debug, Clone, Copy)]
pub struct MemSnap {
    pub heap: i64,
    pub rss: u64,
    pub sessions: usize,
}

impl MemSnap {
    pub fn take(sessions: usize) -> MemSnap {
        MemSnap { heap: crate::mem::heap(), rss: crate::mem::rss(), sessions }
    }
}

fn shard_main(k: usize, cfg: Arc<Config>, rx: Receiver<Vec<Msg>>, out: Sender<Out>, wf: Option<WriterFactory>, ctx: DocCtx, live: Arc<ShardLive>) {
    mem::set_tag(mem::Tag::Session);
    let mut sh = Shard::new(cfg);
    sh.index = k;
    sh.live = live;
    sh.writer = wf.map(|f| f());
    if let Some(w) = sh.writer.as_mut() {
        w.set_shard(k);
    }
    sh.doc_ctx = ctx.for_shard(k);
    // arkime-strict: every timeout is decided by the dispatcher
    sh.strict = sh.cfg_timeout_strict();
    let mut acked = 0u64;
    let send = |out: &Sender<Out>, docs: &mut Vec<Doc>| {
        if !docs.is_empty() {
            let _ = out.send(Out::Docs(std::mem::take(docs)));
        }
    };
    loop {
        let batch = match rx.recv_timeout(std::time::Duration::from_millis(5)) {
            Ok(b) => b,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                // idle (e.g. the dispatcher is blocked on memory pressure): spill
                sh.maybe_spill();
                continue;
            }
            Err(_) => return,
        };
        for m in batch {
            match m {
                Msg::Pkt(p, a, b) => sh.on_packet(p, a, b),
                Msg::Tick(w) => sh.on_tick(w),
                Msg::Call(f) => {
                    let done = f(&mut sh);
                    send(&out, &mut sh.docs);
                    done();
                }
                Msg::Sync => {
                    send(&out, &mut sh.docs);
                    let _ = out.send(Out::Synced);
                }
                Msg::Cmd(c) => sh.strict_cmd(c),
                Msg::Flush => {
                    sh.flush_with(|d| send(&out, d));
                    sh.publish();
                    sh.writer = None;
                    let _ = out.send(Out::Done);
                    return;
                }
            }
        }
        send(&out, &mut sh.docs);
        if sh.strict && (sh.last_seq != acked || !sh.qlog.is_empty()) {
            acked = sh.last_seq;
            let _ = out.send(Out::Acks(k, acked, std::mem::take(&mut sh.qlog)));
        }
    }
}


impl Engine {
    pub fn new(mut cfg: Config) -> Result<Engine, String> {
        init_globals(&cfg)?;
        // `hashPartition=i/k` (tests, CLI): process only the sessions of hash partition i of k
        let partition = match cfg.raw.str("hashPartition", None) {
            Some(v) if !v.is_empty() => {
                let (i, k) = v.split_once('/').ok_or("hashPartition must be i/k")?;
                let (i, k): (u32, u32) = (i.trim().parse().map_err(|_| "bad hashPartition")?, k.trim().parse().map_err(|_| "bad hashPartition")?);
                if k == 0 || i >= k {
                    return Err(format!("hashPartition {v}: need 0 <= i < k"));
                }
                cfg.timeout_exact = true;
                cfg.timeout_strict = false;
                (k > 1).then_some((i, k))
            }
            _ => None,
        };
        mem::set_external_heap(python_heap_bytes);
        let limit = mem::resolve_budget(&cfg.memory_budget);
        if let Some(m) = cfg.raw.str("memoryRssMargin", None).and_then(|v| v.trim().parse::<f64>().ok()) {
            mem::set_rss_margin(m);
        }
        mem::install_budget(limit);
        let mut n = cfg.packet_threads.max(1);
        #[cfg(feature = "python")]
        let python_one_shard = crate::python::enabled() && !crate::python::allows_shards();
        #[cfg(not(feature = "python"))]
        let python_one_shard = false;
        if n > 1 && python_one_shard {
            eprintln!("WARNING - Python parsers run with packetThreads=1 (pythonMode=single; use pythonMode=per-shard)");
            n = 1;
        }
        let cfg = Arc::new(cfg);
        let provenance: Provenance = Default::default();
        let file_ops: crate::ipconf::FileOps = Default::default();
        let mut doc_ctx = DocCtx::default();
        doc_ctx.provenance = provenance.clone();
        doc_ctx.file_ops = file_ops.clone();
        let mut e = Engine {
            decoder: Decoder::new(cfg.clone()),
            cfg: cfg.clone(),
            pending: Vec::new(),
            seq: 0,
            wm: 0,
            totals: StreamTotals::default(),
            tick: None,
            keep_oversize: false,
            section_starts: Vec::new(),
            synced: 0,
            mem_start: MemSnap::take(0),
            mem_eof: MemSnap::default(),
            nshards: n,
            inline: None,
            workers: Vec::new(),
            out_rx: None,
            lives: Vec::new(),
            writer_factory: None,
            doc_ctx,
            main_writer: None,
            file_seen: Vec::new(),
            provenance,
            file_ops,
            stuck_secs: cfg.raw.int("stuckSeconds", 30, 1, 86400) as u64,
            stuck_warned: false,
            stuck_until: None,
            over_budget_admits: 0,
            blocked_ms: 0,
            tap: None,
            partition,
            part_skipped: 0,
            strict: None,
            strict_out: Vec::new(),
        };
        if n == 1 {
            let mut sh = Box::new(Shard::new(cfg));
            sh.doc_ctx = e.doc_ctx.for_shard(0);
            e.lives.push(sh.live.clone());
            e.inline = Some(sh);
        }
        Ok(e)
    }

    /// ES / dry-run output: per-shard pcap writers and the document id context. Call before the first packet.
    pub fn set_output(&mut self, wf: Option<WriterFactory>, mut ctx: DocCtx) {
        ctx.provenance = self.provenance.clone();
        ctx.file_ops = self.file_ops.clone();
        self.main_writer = wf.as_ref().map(|f| f());
        if let Some(sh) = self.inline.as_mut() {
            sh.writer = wf.as_ref().map(|f| f());
            sh.doc_ctx = ctx.for_shard(0);
        }
        self.writer_factory = wf;
        self.doc_ctx = ctx;
    }

    /// Input file `idx` is `path` (selects its `filenameOps`). Call before its first packet.
    pub fn set_input_name(&self, idx: u32, path: &str) {
        crate::ipconf::set_input_file(&self.file_ops, idx, path);
    }

    /// Register the provenance (content fingerprint) of the next input file.
    pub fn add_provenance(&self, p: [u8; 32]) {
        self.provenance.write().unwrap().push(p);
    }

    /// Drop the pcap writers (they may hold ES client references).
    pub fn release_writers(&mut self) {
        self.main_writer = None;
        self.writer_factory = None;
        if let Some(sh) = self.inline.as_mut() {
            sh.writer = None;
        }
    }

    /// Counters summed over all shards.
    pub fn shard_totals(&self) -> ShardTotals {
        if let Some(sh) = &self.inline {
            sh.publish();
        }
        ShardLive::sum(self.lives.iter().map(|l| &**l))
    }

    fn start_workers(&mut self) {
        if self.inline.is_some() || !self.workers.is_empty() {
            return;
        }
        let (otx, orx) = bounded::<Out>(64);
        for k in 0..self.nshards {
            let (tx, rx) = bounded::<Vec<Msg>>(8);
            let live = Arc::new(ShardLive::default());
            self.lives.push(live.clone());
            let (cfg, out, wf, ctx) = (self.cfg.clone(), otx.clone(), self.writer_factory.clone(), self.doc_ctx.for_shard(0));
            let join = std::thread::Builder::new()
                .name(format!("shard{k}"))
                .spawn(move || shard_main(k, cfg, rx, out, wf, ctx, live))
                .expect("spawn shard thread");
            self.workers.push(Worker { tx, batch: Vec::with_capacity(BATCH), join: Some(join) });
        }
        self.out_rx = Some(orx);
        if self.cfg.timeout_strict {
            self.strict = Some(Box::new(strict::Strict::new(&self.cfg, self.nshards, self.seq, self.wm)));
        }
    }

    /// `timeoutMode=arkime-strict`: run the sweeps / replays possible now and queue their commands.
    fn strict_pump(&mut self) {
        let Some(st) = self.strict.as_mut() else { return };
        st.advance(&mut self.strict_out);
        for (k, c) in self.strict_out.drain(..) {
            self.workers[k].batch.push(Msg::Cmd(c));
        }
    }

    /// `timeoutMode=arkime-strict`: wait for the shards until the sweep before packet `target` ran
    /// (`all`: and every packet up to `target` is replayed).
    fn strict_resolve(&mut self, target: u64, all: bool, sink: &mut dyn DocSink) {
        loop {
            self.strict_pump();
            let Some(st) = self.strict.as_ref() else { return };
            if st.swept() >= target && (!all || st.applied() >= target) {
                return;
            }
            for k in 0..self.workers.len() {
                self.send(k, sink);
            }
            let o = self.out_rx.as_ref().unwrap().recv().expect("shard output channel");
            self.handle_out(o, sink);
        }
    }

    /// Everything dispatched is replayed and its sweeps ran (no-op unless arkime-strict).
    fn strict_settle(&mut self, sink: &mut dyn DocSink) {
        if self.strict.is_some() {
            self.strict_resolve(self.seq, true, sink);
        }
    }

    /// `timeoutMode=arkime-strict` counters: (barriers, sweep commands, packets dispatched, barrier
    /// causes: maxStreams, idle, closing, mid-save, timer).
    pub fn strict_stats(&self) -> Option<(u64, u64, u64, [u64; 5])> {
        self.strict.as_ref().map(|s| (s.barriers, s.commands, self.seq, s.reasons))
    }

    fn handle_out(&mut self, o: Out, sink: &mut dyn DocSink) -> bool {
        match o {
            Out::Docs(v) => {
                let old = mem::set_tag(mem::Tag::Output);
                for d in v {
                    sink.doc(d);
                }
                mem::set_tag(old);
                false
            }
            Out::Done => true,
            Out::Synced => {
                self.synced += 1;
                false
            }
            Out::Acks(k, upto, evs) => {
                if let Some(st) = self.strict.as_mut() {
                    st.on_acks(k, upto, evs);
                }
                self.strict_pump();
                false
            }
        }
    }

    /// Barrier: returns when every shard has processed every packet dispatched so far (so their pcap
    /// writes are done). Used before an input's rewritten files are closed. No-op without shard threads.
    pub fn sync(&mut self, sink: &mut dyn DocSink) {
        if self.workers.is_empty() {
            return;
        }
        self.strict_settle(sink);
        self.synced = 0;
        for k in 0..self.workers.len() {
            self.workers[k].batch.push(Msg::Sync);
            self.send(k, sink);
        }
        while self.synced < self.workers.len() {
            let o = self.out_rx.as_ref().unwrap().recv().expect("shard output channel");
            self.handle_out(o, sink);
        }
    }

    fn drain_out(&mut self, sink: &mut dyn DocSink) {
        while let Some(o) = self.out_rx.as_ref().and_then(|r| r.try_recv().ok()) {
            self.handle_out(o, sink);
        }
    }

    /// Send shard `k`'s pending batch, draining documents while its queue is full.
    fn send(&mut self, k: usize, sink: &mut dyn DocSink) {
        let mut b = std::mem::replace(&mut self.workers[k].batch, Vec::with_capacity(BATCH));
        if b.is_empty() {
            return;
        }
        loop {
            match self.workers[k].tx.try_send(b) {
                Ok(()) => return,
                Err(TrySendError::Full(x)) => {
                    b = x;
                    let r = self.out_rx.as_ref().unwrap().recv_timeout(std::time::Duration::from_millis(1));
                    if let Ok(o) = r {
                        self.handle_out(o, sink);
                    }
                }
                Err(TrySendError::Disconnected(_)) => panic!("shard thread {k} died"),
            }
        }
    }

    fn drain_inline(&mut self, sink: &mut dyn DocSink) {
        if let Some(sh) = self.inline.as_mut() {
            for d in sh.docs.drain(..) {
                sink.doc(d);
            }
        }
    }

    /// Session fingerprint of a decoded packet (shard: `fp[1]`, partition: `fp[0]`).
    fn fp_of(&self, p: &Packet) -> [u64; 2] {
        let id = crate::session::create_session_id(&self.cfg, p);
        crate::session::session_fp(p.m.mprotocol, &id)
    }

    /// Admission control (PLAN §4.6.1): while memory use is above the block threshold, stop reading and
    /// let the shards spill. Never drops anything; if nothing can be spilled for `stuckSeconds` the
    /// input is admitted anyway (with a warning) rather than deadlocking.
    fn admit(&mut self, sink: &mut dyn DocSink) {
        let Some(b) = mem::budget() else { return };
        if b.pressure() < mem::Pressure::Block {
            self.stuck_until = None;
            return;
        }
        if self.stuck_until.is_some_and(|t| std::time::Instant::now() < t) {
            return;
        }
        let t0 = std::time::Instant::now();
        let mut last_progress = t0;
        let mut last_used = b.used();
        while b.pressure() >= mem::Pressure::Block {
            if let Some(sh) = self.inline.as_mut() {
                if sh.maybe_spill() > 0 {
                    last_progress = std::time::Instant::now();
                } else if sh.spillable() == 0 {
                    // nothing left to spill: waiting cannot help
                    last_progress = t0 - std::time::Duration::from_secs(self.stuck_secs);
                }
                self.drain_inline(sink);
                b.sample();
            } else {
                for k in 0..self.workers.len() {
                    self.send(k, sink);
                }
                self.drain_out(sink);
                std::thread::sleep(std::time::Duration::from_millis(2));
                let u = b.used();
                if u + (1 << 20) < last_used {
                    last_progress = std::time::Instant::now();
                }
                last_used = last_used.min(u);
                if self.shard_totals().resident == 0 {
                    last_progress = t0 - std::time::Duration::from_secs(self.stuck_secs);
                }
            }
            if last_progress.elapsed().as_secs() >= self.stuck_secs {
                if !self.stuck_warned {
                    eprintln!(
                        "WARNING - memory budget {} MB exhausted and nothing left to spill ({} MB in use, {} unspillable sessions); continuing over budget",
                        b.limit >> 20,
                        b.used() >> 20,
                        self.shard_totals().unspillable
                    );
                    self.stuck_warned = true;
                }
                // admit freely for a while; re-check afterwards
                self.stuck_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(1));
                self.over_budget_admits += 1;
                break;
            }
        }
        self.blocked_ms += t0.elapsed().as_millis() as u64;
    }

    /// Feed one raw record.
    pub fn packet(&mut self, p: Packet, sink: &mut dyn DocSink) {
        // before the sequence number advances (arkime-strict starts its queues at the current one)
        self.start_workers();
        self.admit(sink);
        self.decoder.batch(p, &mut self.pending);
        let pend = std::mem::take(&mut self.pending);
        for mut p in pend {
            if let Some(t) = &mut self.tap
                && self.partition.is_none_or(|(i, _)| i == 0)
            {
                t.packet(&p, sink);
            }
            self.seq += 1;
            p.seq = self.seq;
            if let Some(w) = self.main_writer.as_mut() {
                let idx = p.file_idx as usize;
                if self.file_seen.len() <= idx {
                    self.file_seen.resize(idx + 1, false);
                }
                if !self.file_seen[idx] {
                    self.file_seen[idx] = true;
                    w.file_num(p.file_idx, p.ts_sec, p.ts_usec);
                }
            }
            let wprev = self.wm;
            // The stream clock is the last packet's second (like Arkime's lastPacketSecs, it may go back);
            // every change is broadcast so all shards see the same clock sequence.
            let w = p.ts_sec;
            self.wm = w;
            let tick = w != wprev && self.cfg.timeout_exact;
            let mut fp = None;
            if let Some((pi, pn)) = self.partition
                && pn > 1
            {
                let f = self.fp_of(&p);
                fp = Some(f);
                if partition_of(&f, pn) != pi {
                    // another partition's session: only the clock advances here
                    self.part_skipped += 1;
                    if tick {
                        if let Some(sh) = self.inline.as_mut() {
                            sh.on_tick(w);
                            self.drain_inline(sink);
                        } else {
                            self.start_workers();
                            for x in self.workers.iter_mut() {
                                x.batch.push(Msg::Tick(w));
                            }
                        }
                    }
                    continue;
                }
            }
            if let Some(sh) = self.inline.as_mut() {
                sh.on_packet(p, wprev, w);
                if tick {
                    sh.on_tick(w);
                }
                self.drain_inline(sink);
                continue;
            }
            self.start_workers();
            let fp = fp.unwrap_or_else(|| self.fp_of(&p));
            let k = (fp[1] % self.nshards as u64) as usize;
            if self.strict.is_some() {
                let (seq, ts, mp) = (p.seq, p.ts_sec, p.m.mprotocol);
                let e = self.strict.as_mut().unwrap().register(seq, ts, k, fp);
                self.strict_pump();
                let st = self.strict.as_mut().unwrap();
                if st.might_touch(e, mp, seq) {
                    st.barriers += 1;
                    self.strict_resolve(seq, false, sink);
                }
                self.strict.as_mut().unwrap().forwarded(e, ts);
            }
            self.workers[k].batch.push(Msg::Pkt(p, wprev, w));
            if tick {
                for x in self.workers.iter_mut() {
                    x.batch.push(Msg::Tick(w));
                }
            }
            for j in 0..self.workers.len() {
                if self.workers[j].batch.len() >= BATCH {
                    self.send(j, sink);
                }
            }
            self.drain_out(sink);
        }
    }

    /// Process a whole file as part of the current stream (sessions continue across files).
    pub fn file(&mut self, path: &str, file_idx: u32, sink: &mut dyn DocSink) -> Result<FileResult, String> {
        let mut r = PcapReader::open(path).map_err(|e| format!("{path}: {e}"))?;
        self.set_input_name(file_idx, path);
        let mut res = self.stream(&mut r, file_idx, sink);
        let st = &r.stats;
        if let Some(e) = &st.error {
            eprintln!("WARNING - {path}: {e}");
            self.totals.read_errors += 1;
        }
        if st.truncated_tail_bytes > 0 {
            eprintln!("WARNING - {path}: dropped {} bytes of truncated tail", st.truncated_tail_bytes);
        }
        self.totals.skipped_oversize += st.skipped_oversize;
        self.totals.truncated_tail_bytes += st.truncated_tail_bytes;
        res.bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        self.run_tick();
        Ok(res)
    }

    fn run_tick(&mut self) {
        if let Some(mut t) = self.tick.take() {
            t(self);
            self.tick = Some(t);
        }
    }

    /// Process every record of an already opened reader.
    pub fn stream(&mut self, r: &mut PcapReader, file_idx: u32, sink: &mut dyn DocSink) -> FileResult {
        let old = mem::set_tag(mem::Tag::Reader);
        r.read_truncated_packets = self.cfg.read_truncated_packets;
        r.keep_oversize = self.keep_oversize;
        let mut res = FileResult::default();
        let starts = std::mem::take(&mut self.section_starts);
        res.sections = vec![(0, None); starts.len()];
        while let Some(rec) = r.next_record() {
            res.records += 1;
            res.last_ts = Some((rec.ts_sec, rec.ts_usec));
            self.totals.packets_read += 1;
            self.totals.bytes_read += rec.data.len() as u64;
            let mut idx = file_idx;
            if !starts.is_empty() {
                let k = starts.partition_point(|&s| s <= rec.pos).saturating_sub(1);
                idx = file_idx + k as u32;
                res.sections[k].0 += 1;
                res.sections[k].1 = Some((rec.ts_sec, rec.ts_usec));
            }
            let mut p = Packet::new(rec.data, rec.ts_sec, rec.ts_usec, rec.pos, idx, rec.dlt);
            p.orig_len = rec.orig_len;
            p.oversize = rec.oversize;
            self.packet(p, sink);
            if res.records & 0xfff == 0 {
                self.run_tick();
            }
        }
        // hand partial batches to the shards at file boundaries
        for k in 0..self.workers.len() {
            self.send(k, sink);
        }
        mem::set_tag(old);
        res
    }

    /// End of stream: save all sessions.
    pub fn finish(&mut self, sink: &mut dyn DocSink) {
        self.mem_eof = MemSnap::take(self.shard_totals().sessions as usize);
        if let Some(sh) = self.inline.as_mut() {
            sh.flush_with(|docs| {
                for d in docs.drain(..) {
                    sink.doc(d);
                }
            });
            sh.publish();
            self.drain_inline(sink);
        } else if !self.workers.is_empty() {
            self.strict_settle(sink);
            for k in 0..self.workers.len() {
                self.workers[k].batch.push(Msg::Flush);
                self.send(k, sink);
            }
            let mut done = 0;
            while done < self.workers.len() {
                let o = self.out_rx.as_ref().unwrap().recv().expect("shard output channel");
                if self.handle_out(o, sink) {
                    done += 1;
                }
            }
            for w in self.workers.iter_mut() {
                if let Some(j) = w.join.take() {
                    let _ = j.join();
                }
            }
        }
        if let Some(t) = &mut self.tap {
            t.finish(sink);
        }
        self.run_tick();
    }
}
