//! A session shard: owns a session table, the idle/closing/long-open queues and the packet clock
//! (session.c + packet.c arkime_packet_process). One shard == one Arkime packet thread.
//! Nothing here is shared, so shards run on separate threads keyed by session hash.
//!
//! Memory layout (PLAN §4.6.2): the table maps a session fingerprint to a slot index; a slot is a small
//! always-resident stub (fingerprint, queue links, timeout bookkeeping) plus the session body, which is
//! either in RAM (`Box<Session>`) or spilled to the shard's spill file.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::config::Config;
use crate::corefields::core;
use crate::db::{self, Doc};
use crate::decode::{DLT_EN10MB, DLT_ETHERNET_MPACKET};
use crate::packet::*;
use crate::session::{NIL, RootId, Session, SessionId, TimeVal, create_session_id, session_fp};
use crate::{sctp, tcp};

mod ckpt;
pub use ckpt::{ExportInfo, ImportAcc, SesRec, ShardScalars};

#[derive(Default, Clone, Copy)]
struct List {
    head: u32,
    tail: u32,
    count: u32,
}

impl List {
    fn new() -> List {
        List { head: NIL, tail: NIL, count: 0 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QKind {
    Q,
    Tcp,
    Res,
}

/// Fixed-seed hasher: deterministic across runs (no time salt).
#[derive(Clone, Default)]
pub struct FixedState;

impl std::hash::BuildHasher for FixedState {
    type Hasher = ahash::AHasher;
    fn build_hasher(&self) -> ahash::AHasher {
        ahash::RandomState::with_seeds(0x41726b69, 0x6d65_5275, 0x7374_2121, 0x0102_0304).build_hasher()
    }
}

/// Pcap "writer" (Arkime `arkime_writer_write`): maps a packet to the file number its position refers to.
/// In-place mode creates the files doc for an input file on its first written packet.
pub trait PcapWriter: Send {
    /// File number for `file_idx` (creates the file record on first use, `first` = this packet's time).
    fn file_num(&mut self, file_idx: u32, ts_sec: i64, ts_usec: i64) -> u32;
    /// Store a packet (Arkime `arkime_writer_write`) and return where it lives. Default = in place:
    /// the input file's number and the record offset. Rewrite writers copy the bytes
    /// (`src/writer.rs`). `session_started`/`session_present` refer to the file of the last `write`.
    fn write(&mut self, p: &Packet) -> Written {
        Written { num: self.file_num(p.file_idx, p.ts_sec, p.ts_usec), pos: p.file_pos, truncated: false }
    }
    /// A session wrote its first packet (since its last save) into `file_idx`.
    fn session_started(&mut self, file_idx: u32);
    /// A session already present in another file wrote a packet into `file_idx`.
    fn session_present(&mut self, file_idx: u32);
    /// This writer belongs to shard `k` (called once on the shard's thread before any packet).
    fn set_shard(&mut self, _k: usize) {}
}

/// Result of [`PcapWriter::write`].
#[derive(Clone, Copy, Debug)]
pub struct Written {
    /// File number (`fileId`, `-num` marker in `packetPos`).
    pub num: u32,
    /// `packetPos` value.
    pub pos: u64,
    /// The stored copy was cut to 65535 bytes: tag the session `pcap-truncated-for-viewer`.
    pub truncated: bool,
}

/// Counters for the end-of-run accounting.
#[derive(Default, Debug, Clone)]
pub struct ShardStats {
    /// Packets that reached `process_packet`.
    pub packets_in: u64,
    /// Packets counted into a session (`session->packets[dir]++`).
    pub packets_in_sessions: u64,
    /// Bytes (pktlen) of packets whose position was recorded.
    pub written_bytes: u64,
    /// Packets of sessions stopped with `_dontSaveSPI` (configured discard).
    pub dont_save_spi_packets: u64,
    /// Packets dropped by `_dropBySrc/_dropByDst/_dropBySession` (configured discard).
    pub drop_by_rule_packets: u64,
}

/// Counters a shard publishes for other threads (stats, accounting, memory policy).
#[derive(Default, Debug)]
pub struct ShardLive {
    pub packets_in: AtomicU64,
    pub packets_in_sessions: AtomicU64,
    pub written_bytes: AtomicU64,
    pub saved: AtomicU64,
    pub saved_bytes: AtomicU64,
    pub sessions: AtomicU64,
    pub ses: [AtomicU64; 6],
    /// sessions whose body is on disk / bytes of live spill records
    pub spilled: AtomicU64,
    pub spill_bytes: AtomicU64,
    /// sessions that could not be spilled (parser/object/ext state without snapshot support)
    pub unspillable: AtomicU64,
    pub unspillable_bytes: AtomicU64,
    pub unspillable_total: AtomicU64,
    /// sessions in RAM that could be spilled
    pub resident: AtomicU64,
    pub dont_save_spi_packets: AtomicU64,
    pub drop_by_rule_packets: AtomicU64,
    /// documents held for WISE answers
    pub parked: AtomicU64,
    /// totals: spill writes / restores
    pub spill_writes: AtomicU64,
    pub spill_restores: AtomicU64,
}

impl ShardLive {
    /// Sum of several shards' counters.
    pub fn sum<'a>(it: impl IntoIterator<Item = &'a ShardLive>) -> ShardTotals {
        let mut t = ShardTotals::default();
        for l in it {
            let g = |a: &AtomicU64| a.load(Relaxed);
            t.packets_in += g(&l.packets_in);
            t.packets_in_sessions += g(&l.packets_in_sessions);
            t.written_bytes += g(&l.written_bytes);
            t.saved += g(&l.saved);
            t.saved_bytes += g(&l.saved_bytes);
            t.sessions += g(&l.sessions);
            for k in 0..6 {
                t.ses[k] += g(&l.ses[k]) as u32;
            }
            t.spilled += g(&l.spilled);
            t.spill_bytes += g(&l.spill_bytes);
            t.unspillable += g(&l.unspillable);
            t.unspillable_bytes += g(&l.unspillable_bytes);
            t.unspillable_total += g(&l.unspillable_total);
            t.resident += g(&l.resident);
            t.dont_save_spi_packets += g(&l.dont_save_spi_packets);
            t.drop_by_rule_packets += g(&l.drop_by_rule_packets);
            t.parked += g(&l.parked);
            t.spill_writes += g(&l.spill_writes);
            t.spill_restores += g(&l.spill_restores);
        }
        t
    }
}

/// Plain snapshot of [`ShardLive`] (summed over shards).
#[derive(Default, Debug, Clone)]
pub struct ShardTotals {
    pub packets_in: u64,
    pub packets_in_sessions: u64,
    pub written_bytes: u64,
    pub saved: u64,
    pub saved_bytes: u64,
    pub sessions: u64,
    pub ses: [u32; 6],
    pub spilled: u64,
    pub spill_bytes: u64,
    pub unspillable: u64,
    pub unspillable_bytes: u64,
    pub unspillable_total: u64,
    pub resident: u64,
    pub dont_save_spi_packets: u64,
    pub drop_by_rule_packets: u64,
    pub parked: u64,
    pub spill_writes: u64,
    pub spill_restores: u64,
}

/// Session-queue change made by a shard while it processed one packet (`timeoutMode=arkime-strict`):
/// the dispatcher replays them in packet order on its global copy of the queues (`engine/strict.rs`).
#[derive(Clone, Copy, Debug)]
pub enum QEv {
    /// A session was created (fingerprint, mprotocol, creation order).
    Create([u64; 2], MProto, u64),
    /// A session was saved and freed (its list removals come first).
    Free([u64; 2]),
    Push(QList, [u64; 2]),
    Remove(QList, [u64; 2]),
    SaveTime([u64; 2], i64),
    LastSec([u64; 2], i64),
    /// Timer queue `q` (re)armed: expire, uw (removed first when present, i.e. moved to the end).
    PqSet([u64; 2], u16, i64, u64),
    PqDel([u64; 2], u16),
}

/// The session queues mirrored by the dispatcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QList {
    Proto(MProto),
    Closing,
    Tcp,
}

/// Timeout sweep decision of the dispatcher (`timeoutMode=arkime-strict`), run by the owning shard.
#[derive(Clone, Copy, Debug)]
pub enum SweepCmd {
    /// `arkime_session_save` (idle, closing or maxStreams).
    Save([u64; 2]),
    /// `arkime_session_mid_save` at the given clock (long-open TCP queue).
    MidSave([u64; 2], i64),
    /// `arkime_pq_run` fired timer `q` of the session with `uw`.
    PqFire([u64; 2], u16, u64),
}

/// Where a session body lives.
enum Body {
    Free,
    Ram(Box<Session>),
    Spilled(crate::spill::SpillRef),
}

const F_IN_Q: u8 = 1;
const F_IN_TCPQ: u8 = 2;
const F_CLOSING: u8 = 4;
const F_IN_PQ: u8 = 8;
/// in the resident LRU list (candidates for spilling)
const F_RES: u8 = 16;
/// could not be spilled (counted as unspillable until its next packet)
const F_PINNED: u8 = 32;
/// was unspillable at least once (counted once in `pinned_total`)
const F_EVER_PINNED: u8 = 64;

/// Always-resident part of a session.
struct Slot {
    fp: [u64; 2],
    q_prev: u32,
    q_next: u32,
    tcp_prev: u32,
    tcp_next: u32,
    /// resident LRU links
    r_prev: u32,
    r_next: u32,
    /// `last_packet.sec` (idle timeout)
    last_sec: i64,
    /// closing / long-open queue deadline
    save_time: i64,
    /// creation order (flush order)
    created: u64,
    body: Body,
    mprotocol: MProto,
    flags: u8,
}

impl Slot {
    fn free() -> Slot {
        Slot {
            fp: [0; 2],
            q_prev: NIL,
            q_next: NIL,
            tcp_prev: NIL,
            tcp_next: NIL,
            r_prev: NIL,
            r_next: NIL,
            last_sec: 0,
            save_time: 0,
            created: 0,
            body: Body::Free,
            mprotocol: MProto::None,
            flags: 0,
        }
    }
    #[inline]
    fn has(&self, f: u8) -> bool {
        self.flags & f != 0
    }
    #[inline]
    fn set(&mut self, f: u8, on: bool) {
        if on {
            self.flags |= f;
        } else {
            self.flags &= !f;
        }
    }
}

const CHUNK_BITS: u32 = 12;
const CHUNK: usize = 1 << CHUNK_BITS;

/// Slots in fixed-size chunks (no big reallocations), with a free list.
struct Slab {
    chunks: Vec<Vec<Slot>>,
    free: Vec<u32>,
    len: usize,
}

impl Slab {
    fn new() -> Slab {
        Slab { chunks: Vec::new(), free: Vec::new(), len: 0 }
    }
    #[inline]
    fn get(&self, i: u32) -> &Slot {
        &self.chunks[(i >> CHUNK_BITS) as usize][i as usize & (CHUNK - 1)]
    }
    #[inline]
    fn get_mut(&mut self, i: u32) -> &mut Slot {
        &mut self.chunks[(i >> CHUNK_BITS) as usize][i as usize & (CHUNK - 1)]
    }
    fn alloc(&mut self, s: Slot) -> u32 {
        if let Some(i) = self.free.pop() {
            *self.get_mut(i) = s;
            return i;
        }
        if self.chunks.last().is_none_or(|c| c.len() == CHUNK) {
            self.chunks.push(Vec::with_capacity(CHUNK));
        }
        let i = self.len as u32;
        self.chunks.last_mut().unwrap().push(s);
        self.len += 1;
        i
    }
    fn release(&mut self, i: u32) {
        *self.get_mut(i) = Slot::free();
        self.free.push(i);
    }
}

pub struct Shard {
    cfg: Arc<Config>,
    slab: Slab,
    table: hashbrown::HashTable<u32>,
    queues: Vec<List>, // indexed by MProto as usize
    closing: List,
    tcpq: List,
    last_packet_secs: i64,
    pub docs: Vec<Doc>,
    /// Pcap writer (ES / dry-run modes). None = `--tests` behaviour (no file markers).
    pub writer: Option<Box<dyn PcapWriter>>,
    /// Document id / save options.
    pub doc_ctx: db::DocCtx,
    pub stats: ShardStats,
    /// per priority queue: slab idx -> (expire, uw), in expiry-list order
    pqs: Vec<indexmap::IndexMap<u32, (i64, u64)>>,
    pq_entries: usize,
    pq_last_run: i64,
    /// Open sessions per `SesType`.
    ses_counts: [u32; 6],
    pub live: Arc<ShardLive>,
    /// Resident sessions, least recently used first.
    resident: List,
    /// Shard index (spill file name).
    pub index: usize,
    spill: Option<crate::spill::SpillFile>,
    /// The spill file could not be created/written (disk full): treated as pressure, nothing is lost.
    spill_failed_at: Option<std::time::Instant>,
    spilled: u64,
    pinned: u64,
    pinned_bytes: u64,
    /// sessions that were found unspillable at least once
    pinned_total: u64,
    spill_writes: u64,
    spill_restores: u64,
    packets_since_check: u32,
    last_trim: Option<std::time::Instant>,
    /// WISE: (shard id, result channel)
    wise: Option<(usize, std::sync::mpsc::Receiver<crate::wise::Delivery>)>,
    /// live sessions (slab idx) with outstanding WISE lookups (mid-save lookups)
    wise_live: HashMap<u64, u32>,
    /// final-saved sessions whose document waits for WISE answers (detached from the table)
    parked: HashMap<u64, Session>,
    wise_ticks: u32,
    /// `wiseMaxParked`: documents held for WISE before the packet loop blocks (back-pressure)
    max_parked: usize,
    /// `timeoutMode=arkime-strict` with several shards: the dispatcher decides every timeout; this shard
    /// only logs its queue changes (`qlog`, per packet sequence number) and runs `SweepCmd`s.
    pub strict: bool,
    qlog_on: bool,
    cur_seq: u64,
    /// Queue events not yet sent to the dispatcher.
    pub qlog: Vec<(u64, QEv)>,
    /// Sequence number of the last packet processed.
    pub last_seq: u64,
}

/// (size of the resident slot stub, size of a session body) in bytes.
pub fn layout_sizes() -> (usize, usize) {
    (std::mem::size_of::<Slot>(), std::mem::size_of::<Session>())
}

impl Shard {
    pub fn new(cfg: Arc<Config>) -> Shard {
        let max_parked = cfg.raw.int("wiseMaxParked", 100_000, 1, 100_000_000) as usize;
        Shard {
            cfg,
            slab: Slab::new(),
            table: hashbrown::HashTable::new(),
            queues: vec![List::new(); 32],
            closing: List::new(),
            tcpq: List::new(),
            last_packet_secs: 0,
            docs: Vec::new(),
            writer: None,
            doc_ctx: db::DocCtx::default(),
            stats: ShardStats::default(),
            pqs: vec![indexmap::IndexMap::new(); crate::parsers::pqs().len()],
            pq_entries: 0,
            pq_last_run: 0,
            ses_counts: [0; 6],
            live: Arc::new(ShardLive::default()),
            resident: List::new(),
            index: 0,
            spill: None,
            spill_failed_at: None,
            spilled: 0,
            pinned: 0,
            pinned_bytes: 0,
            pinned_total: 0,
            spill_writes: 0,
            spill_restores: 0,
            packets_since_check: 0,
            last_trim: None,
            wise: crate::wise::client().map(|w| w.register_shard()),
            wise_live: HashMap::new(),
            parked: HashMap::new(),
            wise_ticks: 0,
            max_parked,
            strict: false,
            qlog_on: false,
            cur_seq: 0,
            qlog: Vec::new(),
            last_seq: 0,
        }
    }

    /// `timeoutMode=arkime-strict` is configured.
    pub fn cfg_timeout_strict(&self) -> bool {
        self.cfg.timeout_strict
    }

    /// Documents currently held for WISE answers.
    pub fn parked_count(&self) -> usize {
        self.parked.len()
    }

    /// Apply one WISE result (wise.c `wise_session_cmd_cb` + `arkime_session_decr_outstanding`).
    fn wise_deliver(&mut self, d: crate::wise::Delivery) {
        let apply = |s: &mut Session, d: &crate::wise::Delivery| {
            if d.failed {
                s.add_tag("wise-failed");
            } else if let Some(o) = &d.ops {
                o.run_match(s, d.match_pos);
            }
            s.wise_outstanding = s.wise_outstanding.saturating_sub(1);
            s.wise_outstanding == 0
        };
        if let Some(&i) = self.wise_live.get(&d.token) {
            if self.live(i) && self.s(i).wise_token == d.token {
                if apply(self.s(i), &d) {
                    self.wise_live.remove(&d.token);
                }
                self.apply_deferred(i);
                return;
            }
            self.wise_live.remove(&d.token);
        }
        if let Some(s) = self.parked.get_mut(&d.token)
            && apply(s, &d)
        {
            let s = self.parked.remove(&d.token).unwrap();
            self.release_hold(s);
        }
    }

    /// Poll WISE results; drive the 1 s batch timer; block while too many documents are parked.
    fn wise_poll(&mut self) {
        let Some((_, rx)) = &self.wise else { return };
        let mut got = Vec::new();
        while let Ok(d) = rx.try_recv() {
            got.push(d);
        }
        for d in got {
            self.wise_deliver(d);
        }
        self.wise_ticks = self.wise_ticks.wrapping_add(1);
        if self.wise_ticks & 63 == 0
            && let Some(w) = crate::wise::client()
        {
            w.tick();
        }
        if self.parked.len() > self.max_parked {
            self.wise_wait(self.max_parked / 2);
        }
    }

    /// Block until at most `target` documents are parked (and no live session waits when target == 0).
    fn wise_wait(&mut self, target: usize) {
        let Some(w) = crate::wise::client() else { return };
        loop {
            if self.parked.len() <= target && (target > 0 || self.wise_live.is_empty()) {
                return;
            }
            w.flush();
            let d = match &self.wise {
                Some((_, rx)) => rx.recv_timeout(std::time::Duration::from_millis(200)),
                None => return,
            };
            if let Ok(d) = d {
                self.wise_deliver(d);
            }
        }
    }

    /// Publish counters to `live`.
    pub fn publish(&self) {
        let l = &*self.live;
        l.packets_in.store(self.stats.packets_in, Relaxed);
        l.packets_in_sessions.store(self.stats.packets_in_sessions, Relaxed);
        l.written_bytes.store(self.stats.written_bytes, Relaxed);
        l.saved.store(self.doc_ctx.saved, Relaxed);
        l.saved_bytes.store(self.doc_ctx.saved_bytes, Relaxed);
        l.sessions.store(self.table.len() as u64, Relaxed);
        for k in 0..6 {
            l.ses[k].store(self.ses_counts[k] as u64, Relaxed);
        }
        l.spilled.store(self.spilled, Relaxed);
        l.spill_bytes.store(self.spill.as_ref().map_or(0, |f| f.live_bytes), Relaxed);
        l.unspillable.store(self.pinned, Relaxed);
        l.unspillable_bytes.store(self.pinned_bytes, Relaxed);
        l.unspillable_total.store(self.pinned_total, Relaxed);
        l.resident.store(self.resident.count as u64, Relaxed);
        l.dont_save_spi_packets.store(self.stats.dont_save_spi_packets, Relaxed);
        l.drop_by_rule_packets.store(self.stats.drop_by_rule_packets, Relaxed);
        l.parked.store(self.parked.len() as u64, Relaxed);
        l.spill_writes.store(self.spill_writes, Relaxed);
        l.spill_restores.store(self.spill_restores, Relaxed);
    }

    // ---- spilling (PLAN §4.6.3) ---------------------------------------------------------

    /// Bring a spilled session body back into RAM.
    fn ensure(&mut self, i: u32) {
        let Body::Spilled(r) = self.slab.get(i).body else { return };
        let f = self.spill.as_mut().expect("spill file");
        let b = f.take(r).unwrap_or_else(|e| panic!("FATAL - spill file read failed: {e}"));
        let sess = crate::spill::decode(&b).expect("FATAL - corrupt spill record");
        self.slab.get_mut(i).body = Body::Ram(Box::new(sess));
        self.spilled -= 1;
        self.spill_restores += 1;
        self.push_tail(ListRef::Res, i);
    }

    /// Rough RAM size of a session body (for the unspillable estimate).
    fn body_estimate(s: &Session) -> u64 {
        (std::mem::size_of::<Session>() + 64 * s.fields.len() + 256 * s.parsers.len()) as u64
    }

    fn unpin(&mut self, i: u32) {
        let st = self.slab.get(i);
        if !st.has(F_PINNED) {
            return;
        }
        let est = match &st.body {
            Body::Ram(b) => Self::body_estimate(b),
            _ => 0,
        };
        self.slab.get_mut(i).set(F_PINNED, false);
        self.pinned -= 1;
        self.pinned_bytes = self.pinned_bytes.saturating_sub(est);
        if matches!(self.slab.get(i).body, Body::Ram(_)) && !self.slab.get(i).has(F_RES) {
            self.push_tail(ListRef::Res, i);
        }
    }

    /// Spill one resident session. Returns false when it stays in RAM.
    fn spill_one(&mut self, i: u32) -> bool {
        if self.spill_failed_at.is_some_and(|t| t.elapsed().as_secs() < 5) {
            return false;
        }
        let st = self.slab.get(i);
        if st.has(F_PINNED) {
            return false;
        }
        let Body::Ram(sess) = &st.body else { return false };
        let data = match crate::spill::encode(sess) {
            Ok(d) if d.len() <= crate::spill::MAX_RECORD => d,
            _ => {
                let est = Self::body_estimate(sess);
                if !self.slab.get(i).has(F_EVER_PINNED) {
                    self.pinned_total += 1;
                }
                self.pinned += 1;
                self.pinned_bytes += est;
                if self.slab.get(i).has(F_RES) {
                    self.remove(ListRef::Res, i);
                }
                self.slab.get_mut(i).set(F_PINNED | F_EVER_PINNED, true);
                return false;
            }
        };
        if self.spill.is_none() {
            match crate::spill::SpillFile::create(&self.cfg.spill_dir, self.index, self.cfg.raw.int("spillCompressLevel", 1, 0, 19) as i32) {
                Ok(f) => self.spill = Some(f),
                Err(e) => {
                    eprintln!("WARNING - can't create spill file in {}: {e}", self.cfg.spill_dir);
                    self.spill_failed_at = Some(std::time::Instant::now());
                    return false;
                }
            }
        }
        let old = crate::mem::set_tag(crate::mem::Tag::Spill);
        let r = self.spill.as_mut().unwrap().write(&data);
        crate::mem::set_tag(old);
        match r {
            Ok(r) => {
                if self.slab.get(i).has(F_RES) {
                    self.remove(ListRef::Res, i);
                }
                self.slab.get_mut(i).body = Body::Spilled(r);
                self.spilled += 1;
                self.spill_writes += 1;
                self.spill_failed_at = None;
                true
            }
            Err(e) => {
                // disk full etc.: keep the session in RAM; memory pressure then blocks admission
                eprintln!("WARNING - spill write failed ({e}); sessions stay in memory");
                self.spill_failed_at = Some(std::time::Instant::now());
                false
            }
        }
    }

    /// Spill least recently used sessions according to the memory pressure. Returns sessions spilled.
    pub fn maybe_spill(&mut self) -> usize {
        let Some(b) = crate::mem::budget() else { return 0 };
        let n = self.resident.count as usize;
        let want = match b.pressure() {
            crate::mem::Pressure::Normal => return 0,
            crate::mem::Pressure::Spill => (n / 64).max(64),
            crate::mem::Pressure::Block => (n / 8).max(256),
            crate::mem::Pressure::Hard => (n / 4).max(1024),
        };
        let mut done = 0;
        let mut tries = 0;
        while done < want && tries < want * 2 {
            let h = self.resident.head;
            if h == NIL {
                break;
            }
            tries += 1;
            if self.spill_one(h) {
                done += 1;
            } else if self.slab.get(h).has(F_RES) {
                // write failure: stop for now
                break;
            }
        }
        if (done >= 1024 || (done > 0 && b.rss_bound())) && self.last_trim.is_none_or(|t| t.elapsed().as_millis() > 250) {
            crate::mem::trim();
            self.last_trim = Some(std::time::Instant::now());
        }
        if done > 0 {
            self.publish();
        }
        done
    }

    /// Resident sessions that could still be spilled.
    pub fn spillable(&self) -> usize {
        self.resident.count as usize
    }

    pub fn session_count(&self) -> usize {
        self.table.len()
    }

    /// Open sessions per `SesType` (tcp, udp, icmp, sctp, esp, other) — `arkime_session_watch_count`.
    pub fn ses_counts(&self) -> [u32; 6] {
        self.ses_counts
    }

    #[inline]
    fn s(&mut self, i: u32) -> &mut Session {
        self.ensure(i);
        match &mut self.slab.get_mut(i).body {
            Body::Ram(b) => b,
            _ => panic!("session slot {i} is free"),
        }
    }

    #[inline]
    fn live(&self, i: u32) -> bool {
        !matches!(self.slab.get(i).body, Body::Free)
    }

    // ---- intrusive lists -------------------------------------------------------------

    fn links(&mut self, i: u32, k: QKind) -> (&mut u32, &mut u32) {
        let s = self.slab.get_mut(i);
        match k {
            QKind::Q => (&mut s.q_prev, &mut s.q_next),
            QKind::Tcp => (&mut s.tcp_prev, &mut s.tcp_next),
            QKind::Res => (&mut s.r_prev, &mut s.r_next),
        }
    }

    fn list_mut(&mut self, which: ListRef) -> &mut List {
        match which {
            ListRef::Proto(m) => &mut self.queues[m as usize],
            ListRef::Closing => &mut self.closing,
            ListRef::Tcp => &mut self.tcpq,
            ListRef::Res => &mut self.resident,
        }
    }

    #[inline]
    fn qev(&mut self, e: impl FnOnce(&Self) -> QEv) {
        if self.qlog_on {
            let e = e(self);
            self.qlog.push((self.cur_seq, e));
        }
    }

    fn qev_list(&mut self, l: ListRef, i: u32, push: bool) {
        let ql = match l {
            ListRef::Proto(m) => QList::Proto(m),
            ListRef::Closing => QList::Closing,
            ListRef::Tcp => QList::Tcp,
            ListRef::Res => return,
        };
        self.qev(|sh| {
            let fp = sh.slab.get(i).fp;
            if push { QEv::Push(ql, fp) } else { QEv::Remove(ql, fp) }
        });
    }

    fn set_save_time(&mut self, i: u32, t: i64) {
        self.slab.get_mut(i).save_time = t;
        self.qev(|sh| QEv::SaveTime(sh.slab.get(i).fp, t));
    }

    fn set_last_sec(&mut self, i: u32, t: i64) {
        let st = self.slab.get_mut(i);
        if st.last_sec != t {
            st.last_sec = t;
            self.qev(|sh| QEv::LastSec(sh.slab.get(i).fp, t));
        }
    }

    fn push_tail(&mut self, l: ListRef, i: u32) {
        self.qev_list(l, i, true);
        let k = l.kind();
        let tail = self.list_mut(l).tail;
        {
            let (p, n) = self.links(i, k);
            *p = tail;
            *n = NIL;
        }
        if tail != NIL {
            *self.links(tail, k).1 = i;
        }
        let lst = self.list_mut(l);
        lst.tail = i;
        if lst.head == NIL {
            lst.head = i;
        }
        lst.count += 1;
        let s = self.slab.get_mut(i);
        match k {
            QKind::Q => s.set(F_IN_Q, true),
            QKind::Tcp => s.set(F_IN_TCPQ, true),
            QKind::Res => s.set(F_RES, true),
        }
    }

    fn remove(&mut self, l: ListRef, i: u32) {
        self.qev_list(l, i, false);
        let k = l.kind();
        let (prev, next) = {
            let (p, n) = self.links(i, k);
            let r = (*p, *n);
            *p = NIL;
            *n = NIL;
            r
        };
        if prev != NIL {
            *self.links(prev, k).1 = next;
        } else {
            self.list_mut(l).head = next;
        }
        if next != NIL {
            *self.links(next, k).0 = prev;
        } else {
            self.list_mut(l).tail = prev;
        }
        self.list_mut(l).count -= 1;
        let s = self.slab.get_mut(i);
        match k {
            QKind::Q => s.set(F_IN_Q, false),
            QKind::Tcp => s.set(F_IN_TCPQ, false),
            QKind::Res => s.set(F_RES, false),
        }
    }

    fn move_tail(&mut self, l: ListRef, i: u32) {
        self.remove(l, i);
        self.push_tail(l, i);
    }

    fn q_of(&self, i: u32) -> ListRef {
        let s = self.slab.get(i);
        if s.has(F_CLOSING) { ListRef::Closing } else { ListRef::Proto(s.mprotocol) }
    }

    // ---- session lifecycle -----------------------------------------------------------

    fn lookup(&self, fp: &[u64; 2]) -> Option<u32> {
        let slab = &self.slab;
        self.table.find(fp[0], |&j| slab.get(j).fp == *fp).copied()
    }

    fn find_or_create(&mut self, mp: MProto, id: SessionId, created: u64) -> (u32, bool) {
        let fp = session_fp(mp, &id);
        if let Some(i) = self.lookup(&fp) {
            if !self.slab.get(i).has(F_CLOSING) {
                let m = self.slab.get(i).mprotocol;
                self.move_tail(ListRef::Proto(m), i);
            }
            self.ensure(i);
            self.unpin(i);
            if self.slab.get(i).has(F_RES) {
                self.move_tail(ListRef::Res, i);
            }
            return (i, false);
        }
        let s = Session::new(id, mp, self.cfg.max_packets as u16, created);
        let mut slot = Slot::free();
        slot.fp = fp;
        slot.created = created;
        slot.mprotocol = mp;
        slot.body = Body::Ram(Box::new(s));
        let i = self.slab.alloc(slot);
        let slab = &self.slab;
        self.table.insert_unique(fp[0], i, |&j| slab.get(j).fp[0]);
        self.ses_counts[mp.ses() as usize] += 1;
        self.qev(|_| QEv::Create(fp, mp, created));
        self.push_tail(ListRef::Proto(mp), i);
        self.push_tail(ListRef::Res, i);
        (i, true)
    }

    fn mark_for_close(&mut self, i: u32) {
        let cto = self.cfg.tcp_closing_timeout as i64;
        let st = self.slab.get(i);
        if st.has(F_CLOSING) || !st.has(F_IN_Q) {
            return;
        }
        let m = st.mprotocol;
        let s = self.s(i);
        s.closing_q = true;
        let save_time = s.last_packet.sec + cto;
        self.slab.get_mut(i).set(F_CLOSING, true);
        self.set_save_time(i, save_time);
        self.remove(ListRef::Proto(m), i);
        self.push_tail(ListRef::Closing, i);
        if self.slab.get(i).has(F_IN_TCPQ) {
            self.remove(ListRef::Tcp, i);
        }
    }

    fn apply_deferred(&mut self, i: u32) {
        if !self.live(i) {
            return;
        }
        if !self.s(i).pq_ops.is_empty() {
            let ops = std::mem::take(&mut self.s(i).pq_ops);
            let lps = self.last_packet_secs;
            for &(q, op) in ops.iter() {
                let Some(map) = self.pqs.get_mut(q) else { continue };
                match op {
                    Some(uw) => {
                        let expire = lps + crate::parsers::pqs()[q].0 as i64;
                        if map.shift_remove(&i).is_none() {
                            self.pq_entries += 1;
                        }
                        map.insert(i, (expire, uw));
                        self.slab.get_mut(i).set(F_IN_PQ, true);
                        self.qev(|sh| QEv::PqSet(sh.slab.get(i).fp, q as u16, expire, uw));
                    }
                    None => {
                        if map.shift_remove(&i).is_some() {
                            self.pq_entries -= 1;
                            self.qev(|sh| QEv::PqDel(sh.slab.get(i).fp, q as u16));
                        }
                    }
                }
            }
        }
        if self.s(i).want_tcpq {
            self.s(i).want_tcpq = false;
            if !self.slab.get(i).has(F_IN_TCPQ) {
                self.push_tail(ListRef::Tcp, i);
            }
        }
        if self.s(i).pending_close {
            self.s(i).pending_close = false;
            self.mark_for_close(i);
        }
        let s = self.s(i);
        s.tcp.segs.shrink();
        let last = s.last_packet.sec;
        self.set_last_sec(i, last);
    }

    /// `arkime_session_save`
    pub fn save(&mut self, i: u32) {
        self.ensure(i);
        self.unpin(i);
        if self.slab.get(i).has(F_RES) {
            self.remove(ListRef::Res, i);
        }
        let fp = self.slab.get(i).fp;
        if let Ok(e) = self.table.find_entry(fp[0], |&j| j == i) {
            e.remove();
        }
        if self.slab.get(i).has(F_IN_Q) {
            let l = self.q_of(i);
            self.remove(l, i);
        }
        if self.slab.get(i).has(F_IN_TCPQ) {
            self.remove(ListRef::Tcp, i);
        }
        if self.slab.get(i).has(F_IN_PQ) {
            for q in 0..self.pqs.len() {
                if self.pqs[q].shift_remove(&i).is_some() {
                    self.pq_entries -= 1;
                    self.qev(|_| QEv::PqDel(fp, q as u16));
                }
            }
        }
        self.qev(|_| QEv::Free(fp));
        let body = std::mem::replace(&mut self.slab.get_mut(i).body, Body::Free);
        let mp = self.slab.get(i).mprotocol;
        self.ses_counts[mp.ses() as usize] -= 1;
        self.slab.release(i);
        let Body::Ram(mut s) = body else { panic!("saving a free slot") };
        if s.wise_token != 0 {
            self.wise_live.remove(&s.wise_token);
        }
        match s.mprotocol {
            MProto::Tcp => tcp::session_free(&mut s),
            MProto::Sctp => s.sctp.chunks.clear(),
            _ => {}
        }
        s.parsers_save(true);
        if let Some(h) = crate::parsers::session_hooks() {
            (h.pre_save)(&mut s, true);
        }
        if let (Some((sid, _)), Some(w)) = (&self.wise, crate::wise::client()) {
            w.pre_save(*sid, &mut s, true);
        }
        if s.wise_outstanding > 0 {
            // session.c: outstandingQueries > 0 -> needSave; the document is finished when the answers arrive
            self.parked.insert(s.wise_token, *s);
            return;
        }
        self.release_hold(*s);
    }

    /// Outstanding-query holds (`arkime_session_incr/decr_outstanding`): WISE lookups are counted on the
    /// session (`wise_outstanding`), Python `incref`s by the Python host. A final save completes only when
    /// both are zero: WISE first (parked here), then the Python hold, then `finish_save`.
    fn release_hold(&mut self, mut s: Session) {
        if let Some(h) = crate::parsers::session_hooks() {
            match (h.hold)(s) {
                Some(x) => s = x,
                None => return,
            }
        }
        self.finish_save(s);
    }

    /// Second half of `arkime_session_save` (also `arkime_session_decr_outstanding` reaching zero):
    /// beforeFinalSave rules, the document, then the parsers' free callbacks.
    fn finish_save(&mut self, mut s: Session) {
        crate::rules::run_before_save(&mut s, true);
        if let Some(d) = db::save_session(&self.cfg, &mut self.doc_ctx, &mut s, true) {
            self.docs.push(d);
        }
        s.parsers_free();
        if let Some(h) = crate::parsers::session_hooks() {
            (h.free)(&mut s);
        }
    }

    /// Save sessions that were held by outstanding references and have been released.
    fn save_released(&mut self, all: bool) {
        if let Some(h) = crate::parsers::session_hooks() {
            for s in (h.released)(all) {
                self.finish_save(s);
            }
        }
    }

    /// `arkime_session_mid_save`
    fn mid_save(&mut self, i: u32, tv_sec: i64) {
        let cfg = self.cfg.clone();
        self.ensure(i);
        {
            let Body::Ram(s) = &mut self.slab.get_mut(i).body else { panic!("mid-save of a free slot") };
            s.parsers_save(false);
            if let Some(h) = crate::parsers::session_hooks() {
                (h.pre_save)(s, false);
            }
            if let (Some((sid, _)), Some(w)) = (&self.wise, crate::wise::client()) {
                w.pre_save(*sid, s, false);
                if s.wise_outstanding > 0 {
                    self.wise_live.insert(s.wise_token, i);
                }
            }
            if s.root_id == RootId::None {
                s.root_id = RootId::Pending;
            }
            crate::rules::run_before_save(s, false);
            if let Some(d) = db::save_session(&cfg, &mut self.doc_ctx, s, false) {
                self.docs.push(d);
            }
            s.pos.clear();
            s.last_file_num = 0;
        }
        if self.slab.get(i).has(F_IN_TCPQ) {
            self.move_tail(ListRef::Tcp, i);
        }
        let closing = self.slab.get(i).has(F_CLOSING);
        if !closing {
            self.set_save_time(i, tv_sec + cfg.tcp_save_timeout as i64);
        }
        let s = self.s(i);
        s.bytes = [0; 2];
        s.databytes = [0; 2];
        s.packets = [0; 2];
        s.mid_save = false;
        if s.mprotocol == MProto::Tcp {
            tcp::mid_save(s);
        }
        let last = s.last_packet.sec;
        self.set_last_sec(i, last);
    }

    fn timeout(&self, m: MProto) -> i64 {
        mproto_timeout(&self.cfg, m)
    }

    /// A packet in stream order. `wprev`/`w`: the stream watermark (max packet second) before and after
    /// this packet (only used in exact timeout mode).
    pub fn on_packet(&mut self, p: Packet, wprev: i64, w: i64) {
        if self.strict {
            // the dispatcher ran the timeout sweep for this packet (SweepCmd messages before it)
            self.cur_seq = p.seq;
            self.last_seq = p.seq;
            self.qlog_on = true;
            if self.wise.is_some() {
                self.wise_poll();
            }
            self.save_released(false);
            self.last_packet_secs = p.ts_sec;
        } else if self.cfg.timeout_exact {
            self.last_packet_secs = wprev;
            self.process_commands();
            self.last_packet_secs = w;
        } else {
            self.process_commands();
            self.last_packet_secs = p.ts_sec;
        }
        let i = self.process_packet(p);
        self.qlog_on = false;
        if self.cfg.spill_force {
            // test mode: every session goes through the spill file between any two of its packets
            if let Some(i) = i
                && self.live(i)
            {
                self.spill_one(i);
            }
        }
        self.packets_since_check += 1;
        if self.packets_since_check >= 64 {
            self.packets_since_check = 0;
            self.maybe_spill();
            self.publish();
        }
    }

    /// Run a timeout decision of the dispatcher (`timeoutMode=arkime-strict`). The dispatcher applied
    /// the same change to its queues, so nothing is logged.
    pub fn strict_cmd(&mut self, c: SweepCmd) {
        let fp = match c {
            SweepCmd::Save(fp) | SweepCmd::MidSave(fp, _) | SweepCmd::PqFire(fp, _, _) => fp,
        };
        let Some(i) = self.lookup(&fp) else {
            eprintln!("WARNING - arkime-strict: {c:?} for a session this shard does not have");
            return;
        };
        match c {
            SweepCmd::Save(_) => self.save(i),
            SweepCmd::MidSave(_, tv) => self.mid_save(i, tv),
            SweepCmd::PqFire(_, q, uw) => {
                let q = q as usize;
                if self.pqs.get_mut(q).and_then(|m| m.shift_remove(&i)).is_some() {
                    self.pq_entries -= 1;
                }
                let cb = crate::parsers::pqs()[q].1;
                cb(self.s(i), uw);
            }
        }
    }

    /// The stream watermark advanced to `w` (exact timeout mode; broadcast to every shard).
    pub fn on_tick(&mut self, w: i64) {
        if !self.cfg.timeout_exact {
            return;
        }
        self.last_packet_secs = w;
        self.process_commands();
        self.pq_run(usize::MAX);
    }

    /// `arkime_session_process_commands` (timeouts driven by packet time).
    pub fn process_commands(&mut self) {
        if self.wise.is_some() {
            self.wise_poll();
        }
        self.save_released(false);
        let lps = self.last_packet_secs;
        let exact = self.cfg.timeout_exact;
        let (cap_q, cap_tcp) = if exact { (usize::MAX, usize::MAX) } else { (10, 50) };
        for _ in 0..cap_q {
            let h = self.closing.head;
            if h != NIL && self.slab.get(h).save_time < lps {
                self.save(h);
            } else {
                break;
            }
        }
        for m in MPROTO_ALL {
            let to = self.timeout(m);
            for _ in 0..cap_q {
                let l = self.queues[m as usize];
                if l.head == NIL {
                    break;
                }
                let h = l.head;
                let ses = m.ses() as usize;
                if l.count > self.cfg.max_streams[ses] || self.slab.get(h).last_sec + to < lps {
                    self.save(h);
                } else {
                    break;
                }
            }
        }
        for _ in 0..cap_tcp {
            let h = self.tcpq.head;
            if h != NIL && self.slab.get(h).save_time < lps {
                self.mid_save(h, lps);
            } else {
                break;
            }
        }
    }

    /// End of input: save everything still open (in creation order).
    pub fn flush(&mut self) {
        self.flush_with(|_| {});
    }

    /// `flush`, handing the documents to `emit` every few hundred sessions (bounded memory).
    pub fn flush_with(&mut self, mut emit: impl FnMut(&mut Vec<Doc>)) {
        let mut idx: Vec<(u64, u32)> = self.table.iter().map(|&i| (self.slab.get(i).created, i)).collect();
        idx.sort_unstable();
        for (k, (_, i)) in idx.into_iter().enumerate() {
            self.save(i);
            if k % 256 == 255 {
                emit(&mut self.docs);
            }
        }
        self.wise_wait(0);
        self.save_released(true);
        emit(&mut self.docs);
    }

    /// `arkime_pq_run`
    fn pq_run(&mut self, max: usize) {
        let lps = self.last_packet_secs;
        if self.pq_entries == 0 || lps == self.pq_last_run {
            return;
        }
        self.pq_last_run = lps;
        for q in 0..self.pqs.len() {
            let mut cnt = max;
            while cnt > 0 {
                let Some((&i, &(expire, uw))) = self.pqs[q].first() else { break };
                if expire >= lps {
                    break;
                }
                self.pqs[q].shift_remove_index(0);
                self.pq_entries -= 1;
                let cb = crate::parsers::pqs()[q].1;
                cb(self.s(i), uw);
                cnt -= 1;
            }
            if !self.pqs[q].is_empty() {
                self.pq_last_run = 0;
            }
        }
    }

    /// packet.c drophash checks for TCP packets (`_dropBySrc/_dropByDst/_dropBySession`).
    fn drop_by_rule(&mut self, p: &Packet, id: &SessionId) -> bool {
        let ipo = p.m.ip_offset as usize;
        let po = p.m.payload_offset as usize;
        let (src, dst) = if p.m.v6 {
            let mut a = [0u8; 16];
            let mut b = [0u8; 16];
            for k in 0..16 {
                a[k] = p.at(ipo + 8 + k);
                b[k] = p.at(ipo + 24 + k);
            }
            (a, b)
        } else {
            (
                crate::iptrie::v4mapped([p.at(ipo + 12), p.at(ipo + 13), p.at(ipo + 14), p.at(ipo + 15)]),
                crate::iptrie::v4mapped([p.at(ipo + 16), p.at(ipo + 17), p.at(ipo + 18), p.at(ipo + 19)]),
            )
        };
        if crate::fieldops::drop_tcp_packet(src, p.be16(po), dst, p.be16(po + 2), id, p.ts_sec) {
            self.stats.drop_by_rule_packets += 1;
            return true;
        }
        false
    }

    /// `arkime_packet_process` (the clock was set by `on_packet`)
    fn process_packet(&mut self, mut p: Packet) -> Option<u32> {
        let cfg = self.cfg.clone();
        self.stats.packets_in += 1;
        if !self.strict {
            self.pq_run(if cfg.timeout_exact { usize::MAX } else { 10 });
        }
        let id = create_session_id(&cfg, &p);
        let ipo = p.m.ip_offset as usize;
        if p.m.mprotocol == MProto::Tcp && self.drop_by_rule(&p, &id) {
            return None;
        }
        let mut i = 0;
        let mut is_new = false;
        for attempt in 0..2 {
            let (si, n) = self.find_or_create(p.m.mprotocol, id, p.seq * 2 + attempt);
            i = si;
            is_new = n;
            if is_new {
                let save_time = p.ts_sec + cfg.tcp_save_timeout as i64;
                self.set_save_time(i, save_time);
                let s = self.s(i);
                s.first_packet = TimeVal { sec: p.ts_sec, usec: p.ts_usec };
                s.first_file_idx = p.file_idx;
                s.first_file_pos = p.file_pos;
                if p.m.ip_protocol != 0 {
                    s.ip_protocol = p.m.ip_protocol;
                    if p.at(ipo) >> 4 == 4 {
                        s.addr1 = [0; 16];
                        s.addr1[10] = 0xff;
                        s.addr1[11] = 0xff;
                        s.addr2 = s.addr1;
                        for k in 0..4 {
                            s.addr1[12 + k] = p.at(ipo + 12 + k);
                            s.addr2[12 + k] = p.at(ipo + 16 + k);
                        }
                        s.ip_tos = p.at(ipo + 1);
                    } else {
                        for k in 0..16 {
                            s.addr1[k] = p.at(ipo + 8 + k);
                            s.addr2[k] = p.at(ipo + 24 + k);
                        }
                        s.ip_tos = 0;
                        s.v6 = true;
                    }
                }
            }
            let close = self.pre_process(i, &mut p, is_new);
            if close {
                self.save(i);
                continue;
            }
            break;
        }
        if !self.live(i) {
            return None;
        }
        if self.s(i).stop_spi {
            self.stats.dont_save_spi_packets += 1;
            return None;
        }
        let fops = (is_new && crate::ipconf::has_filename_ops()).then(|| self.doc_ctx.file_ops.clone());
        let s = self.s(i);
        s.last_packet = TimeVal { sec: p.ts_sec, usec: p.ts_usec };
        let dir = p.m.direction as usize;
        if is_new {
            // arkime_parsers_initial_tag
            if let Some(c) = &cfg.raw.node_class {
                s.add_tag(&format!("class:{c}"));
            }
            for t in &cfg.extra_tags {
                s.add_tag(t);
            }
            crate::ipconf::run_extra_ops(s);
            if let Some(f) = &fops {
                crate::ipconf::run_filename_ops(s, f, p.file_idx);
            }
            crate::rules::session_create(s);
        }
        // Check if the stop saving bpf filters match
        if s.packets[dir] == 0 && s.stop_saving == 0xffff && crate::rules::has_session_setup() {
            let n = (p.m.pktlen as usize).min(p.buf.len());
            crate::rules::run_session_setup(s, p.dlt, &p.buf[..n]);
        }
        if crate::rules::has_every_packet() {
            let n = (p.m.pktlen as usize).min(p.buf.len());
            crate::rules::run_every_packet(s, p.dlt, &p.buf[..n]);
        }
        s.packets[dir] += 1;
        s.bytes[dir] += p.m.pktlen as u64;
        self.stats.packets_in_sessions += 1;
        let Body::Ram(s) = &mut self.slab.get_mut(i).body else { unreachable!() };
        let packets = s.packets[0] + s.packets[1];
        let plen = |l: u16| if cfg.enable_packet_len { Some(l) } else { None };
        if packets <= s.stop_saving as u32 {
            self.stats.written_bytes += p.m.pktlen as u64;
            let mut pos = p.file_pos as i64;
            if let Some(w) = self.writer.as_mut() {
                // writer-inplace.c / writer-simple.c + packet.c: file markers (-fileNum) and fileId
                let wr = w.write(&p);
                let num = wr.num;
                pos = wr.pos as i64;
                if wr.truncated {
                    s.add_tag("pcap-truncated-for-viewer");
                }
                if s.last_file_num == 0 {
                    w.session_started(p.file_idx);
                    w.session_present(p.file_idx);
                } else if s.last_file_num != num {
                    w.session_present(p.file_idx);
                }
                if s.last_file_num != num {
                    s.last_file_num = num;
                    s.pos.push(-(num as i64), plen(0));
                }
            }
            // without a writer (--tests): writerFileNum is always 0, so no fileId/negative markers
            s.pos.push(pos, plen(16u16.saturating_add(p.m.pktlen)));
            if packets >= s.max_packets as u32 || s.mid_save {
                self.mid_save(i, p.ts_sec);
            }
        } else {
            if s.stop_saving != 0 && packets - 1 == s.stop_saving as u32 {
                s.add_tag("truncated-pcap");
            }
            if packets >= s.max_packets as u32 || s.mid_save {
                self.mid_save(i, p.ts_sec);
                self.s(i).stop_saving = 0;
            }
        }
        if self.s(i).packets[dir] <= 10 {
            self.first_packets(i, &p);
        }
        self.process(i, &p);
        self.apply_deferred(i);
        Some(i)
    }

    fn first_packets(&mut self, i: u32, p: &Packet) {
        let cf = core();
        let s = self.s(i);
        let dir = p.m.direction as usize;
        let ipo = p.m.ip_offset as usize;
        if p.m.ip_protocol != 0 {
            let v4 = p.at(ipo) >> 4 == 4;
            let tc = if v4 { (p.at(ipo + 1) >> 2) as i32 } else { ((p.be32(ipo) >> 22) & 0x3f) as i32 };
            if tc != 0 {
                s.add_int(cf.dscp[dir], tc);
            }
            let ttl = if v4 { p.at(ipo + 8) } else { p.at(ipo + 7) };
            s.add_int(cf.ttl[dir], ttl as i32);
        }
        let mac_vlan = |s: &mut Session, base: usize, avail: i32| {
            let eo = p.m.ether_offset as usize;
            let mac = |o: usize| p.bytes(eo + o, 6);
            if dir == 1 {
                s.add_mac_oui(cf.mac1, cf.oui1, &mac(0));
                s.add_mac_oui(cf.mac2, cf.oui2, &mac(6));
            } else {
                s.add_mac_oui(cf.mac1, cf.oui1, &mac(6));
                s.add_mac_oui(cf.mac2, cf.oui2, &mac(0));
            }
            let mut n: i32 = 12;
            let b = |k: i32| p.at(base + k as usize);
            while n + 3 < avail && ((b(n) == 0x81 && b(n + 1) == 0x00) || (b(n) == 0x88 && b(n + 1) == 0xa8)) {
                let vlan = ((((b(n + 2) as u16) << 8) | b(n + 3) as u16) & 0xfff) as i32;
                s.add_int(cf.vlan, vlan);
                if b(n) == 0x81 {
                    s.add_int(cf.dot1q, vlan);
                } else {
                    s.add_int(cf.dot1ad, vlan);
                }
                n += 4;
            }
            if s.ethertype == 0 && n + 1 < avail {
                s.ethertype = ((b(n) as u16) << 8) | b(n + 1) as u16;
            }
        };
        if p.dlt == DLT_EN10MB {
            mac_vlan(s, 0, p.m.pktlen as i32);
        } else if p.dlt == DLT_ETHERNET_MPACKET {
            let eo = p.m.ether_offset as usize;
            mac_vlan(s, eo, p.m.pktlen as i32 - eo as i32);
        }
        if p.m.vlan != 0 {
            s.add_int(cf.vlan, p.m.vlan as i32);
            if !p.m.vlan_copy {
                s.add_int(cf.dot1q, p.m.vlan as i32);
            }
        }
        if p.m.vni != 0 {
            s.add_int(cf.vni, p.m.vni as i32);
        }
        if p.m.ether_offset != 0 && p.m.outer_ether_offset != p.m.ether_offset {
            let o = p.m.outer_ether_offset as usize;
            s.add_mac_oui(cf.outermac1, cf.outeroui1, &p.bytes(o, 6));
            s.add_mac_oui(cf.outermac2, cf.outeroui2, &p.bytes(o + 6, 6));
        }
        if p.m.outer_ip_offset != 0 && p.m.outer_ip_offset != p.m.ip_offset {
            let o = p.m.outer_ip_offset as usize;
            if !p.m.outerv6 {
                let a = [p.at(o + 12), p.at(o + 13), p.at(o + 14), p.at(o + 15)];
                let b = [p.at(o + 16), p.at(o + 17), p.at(o + 18), p.at(o + 19)];
                s.add_ip4(cf.outerip1, a);
                s.add_ip4(cf.outerip2, b);
            } else {
                let mut a = [0u8; 16];
                let mut b = [0u8; 16];
                for k in 0..16 {
                    a[k] = p.at(o + 8 + k);
                    b[k] = p.at(o + 24 + k);
                }
                s.add_ip6(cf.outerip1, a);
                s.add_ip6(cf.outerip2, b);
            }
        }
        let t = p.m.tunnel;
        for (bit, name) in [
            (TUNNEL_GRE, "gre"),
            (TUNNEL_PPPOE, "pppoe"),
            (TUNNEL_PPP, "ppp"),
            (TUNNEL_MPLS, "mpls"),
            (TUNNEL_GTP, "gtp"),
            (TUNNEL_VXLAN, "vxlan"),
            (TUNNEL_VXLAN_GPE, "vxlan-gpe"),
            (TUNNEL_GENEVE, "geneve"),
        ] {
            if t & bit != 0 {
                s.add_protocol(name);
            }
        }
        if p.m.tunnel2 & crate::packet::TUNNEL2_AH != 0 {
            s.add_protocol("ah");
        }
        if p.m.tunnel2 & crate::packet::TUNNEL2_ERSPAN != 0 {
            s.add_protocol("erspan");
        }
    }

    fn ip_dir(s: &Session, p: &Packet) -> bool {
        let ipo = p.m.ip_offset as usize;
        if p.at(ipo) >> 4 == 4 {
            s.addr1[12..16] == p.bytes(ipo + 12, 4)[..] && s.addr2[12..16] == p.bytes(ipo + 16, 4)[..]
        } else {
            s.addr1[..] == p.bytes(ipo + 8, 16)[..] && s.addr2[..] == p.bytes(ipo + 24, 16)[..]
        }
    }

    /// mProtocols[packet->mProtocol].preProcess; true => close old session and retry.
    fn pre_process(&mut self, i: u32, p: &mut Packet, is_new: bool) -> bool {
        let cfg = self.cfg.clone();
        let cf = core();
        let s = self.s(i);
        match p.m.mprotocol {
            MProto::Tcp => return tcp::pre_process(s, p, is_new),
            MProto::Udp => {
                let o = p.m.payload_offset as usize;
                let (sp, dp) = (p.be16(o), p.be16(o + 2));
                if is_new {
                    s.port1 = sp;
                    s.port2 = dp;
                    s.add_protocol("udp");
                }
                let dir = Self::ip_dir(s, p);
                p.m.direction = if dir && s.port1 == sp && s.port2 == dp { 0 } else { 1 };
                let dblen = (p.be16(o + 4) as i32).min(p.m.pktlen as i32 - o as i32) - 8;
                if dblen > 0 {
                    s.databytes[p.m.direction as usize] += dblen as u64;
                }
            }
            MProto::Icmp | MProto::Icmpv6 => {
                if is_new {
                    s.add_protocol("icmp");
                }
                let dir = if p.m.mprotocol == MProto::Icmpv6 {
                    let ipo = p.m.ip_offset as usize;
                    s.addr1[..] == p.bytes(ipo + 8, 16)[..] && s.addr2[..] == p.bytes(ipo + 24, 16)[..]
                } else {
                    Self::ip_dir(s, p)
                };
                p.m.direction = if dir { 0 } else { 1 };
                s.databytes[p.m.direction as usize] =
                    s.databytes[p.m.direction as usize].wrapping_add((p.m.pktlen as i64 - p.m.payload_offset as i64) as u64);
            }
            MProto::Esp => {
                if is_new {
                    s.add_protocol("esp");
                    if !cfg.esp_save_packets {
                        s.stop_saving = 1;
                    }
                }
                p.m.direction = if Self::ip_dir(s, p) { 0 } else { 1 };
                if p.m.pktlen as u32 >= p.m.payload_offset as u32 + 8 {
                    s.databytes[p.m.direction as usize] += (p.m.pktlen as u64) - p.m.payload_offset as u64 - 8;
                }
            }
            MProto::Sctp => sctp::pre_process(s, p, is_new),
            MProto::Dhcp => crate::parsers::dhcp::pre_process(s, p, is_new, false),
            MProto::Dhcpv6 => crate::parsers::dhcp::pre_process(s, p, is_new, true),
            MProto::Arp => {
                if is_new {
                    s.add_protocol("arp");
                }
                let o = p.m.payload_offset as usize;
                let op = p.at(o + 7);
                s.add_int(cf.arp_opcode, op as i32);
                if op == 2 {
                    s.add_ip4(cf.arp_ip, [p.at(o + 14), p.at(o + 15), p.at(o + 16), p.at(o + 17)]);
                    s.add_mac_oui(cf.arp_mac, cf.arp_oui, &p.bytes(o + 8, 6));
                }
            }
            MProto::Esis => {
                if is_new {
                    s.add_protocol("esis");
                }
                if p.m.payload_len >= 1 {
                    let t = p.at(p.m.payload_offset as usize);
                    let v = match t {
                        2 => "esh".to_string(),
                        4 => "ish".to_string(),
                        6 => "rd".to_string(),
                        o => format!("unknown-{o}"),
                    };
                    s.add_str(cf.esis_type, &v);
                }
            }
            MProto::Isis => {
                if is_new {
                    s.add_protocol("isis");
                }
                if p.m.payload_len < 4 {
                    s.add_str(cf.isis_type, &format!("err-len-{}", p.m.payload_len));
                } else {
                    let t = p.at(p.m.payload_offset as usize + 3) & 0x1f;
                    let v = match t {
                        15 => "lan-l1-hello".to_string(),
                        16 => "lan-l2-hello".to_string(),
                        17 => "p2p-hello".to_string(),
                        18 => "l1-lsp".to_string(),
                        20 => "l2-lsp".to_string(),
                        24 => "l1-csnp".to_string(),
                        25 => "l2-csnp".to_string(),
                        26 => "l1-psnp".to_string(),
                        27 => "l2-psnp".to_string(),
                        o => format!("unk-{o}"),
                    };
                    s.add_str(cf.isis_type, &v);
                }
            }
            MProto::Ospf => {
                if is_new {
                    s.add_protocol("ospf");
                }
                if s.packets[0] + s.packets[1] <= 10 && p.m.payload_len >= 12 {
                    let o = p.m.payload_offset as usize;
                    let ver = p.at(o);
                    if ver == 2 || ver == 3 {
                        let t = match p.at(o + 1) {
                            1 => "Hello".to_string(),
                            2 => "DBDesc".to_string(),
                            3 => "LSReq".to_string(),
                            4 => "LSUpdate".to_string(),
                            5 => "LSAck".to_string(),
                            x => format!("unk-{x}"),
                        };
                        s.add_str(cf.ospf_msg_type, &t);
                        let ip = |k: usize| format!("{}.{}.{}.{}", p.at(o + k), p.at(o + k + 1), p.at(o + k + 2), p.at(o + k + 3));
                        s.add_str(cf.ospf_router_id, &ip(4));
                        s.add_str(cf.ospf_area_id, &ip(8));
                        if ver == 2 && p.m.payload_len >= 16 {
                            let au = p.be16(o + 14);
                            if au == 0 {
                                s.add_tag("ospf:auth-null");
                            } else if au == 1 {
                                s.add_tag("ospf:auth-simple");
                            }
                        }
                    }
                }
            }
            MProto::Igmp | MProto::Pim | MProto::Lldp | MProto::Xid => {
                if is_new {
                    s.add_protocol(match p.m.mprotocol {
                        MProto::Igmp => "igmp",
                        MProto::Pim => "pim",
                        MProto::Lldp => "lldp",
                        _ => "xid",
                    });
                }
            }
            MProto::CorruptEther => {
                if is_new {
                    s.add_protocol("corrupt-ether");
                }
            }
            MProto::CorruptIp => {
                if is_new {
                    s.add_protocol("corrupt-ip");
                }
            }
            MProto::UnknownEther => {
                if is_new {
                    s.add_protocol("unknown-ether");
                }
            }
            MProto::UnknownIp => {
                if is_new {
                    s.add_protocol("unknown-ip");
                }
            }
            MProto::None => {}
        }
        false
    }

    /// mProtocols[packet->mProtocol].process
    fn process(&mut self, i: u32, p: &Packet) {
        let cfg = self.cfg.clone();
        let cf = core();
        let s = self.s(i);
        match p.m.mprotocol {
            MProto::Tcp => tcp::process(&cfg, s, p),
            MProto::Sctp => sctp::process(&cfg, s, p),
            MProto::Udp => {
                let o = p.m.payload_offset as usize;
                let len = (p.be16(o + 4) as i32).min(p.m.payload_len as i32) - 8;
                if len <= 0 {
                    return;
                }
                let data = p.bytes(o + 8, len as usize);
                let dir = p.m.direction as usize;
                if s.first_bytes_len[dir] == 0 {
                    let n = data.len().min(8);
                    s.first_bytes_len[dir] = n as u8;
                    s.first_bytes[dir][..n].copy_from_slice(&data[..n]);
                    crate::parsers::classify_udp(s, &data, dir);
                }
                s.process_data(&data, dir);
            }
            MProto::Icmp | MProto::Icmpv6 => {
                if p.m.payload_len >= 2 {
                    let o = p.m.payload_offset as usize;
                    let (t, c) = (p.at(o), p.at(o + 1));
                    if s.icmp_info == [0, 0] {
                        s.icmp_info = [t, c];
                    }
                    s.add_int(cf.icmp_type, t as i32);
                    s.add_int(cf.icmp_code, c as i32);
                }
            }
            MProto::Dhcp => crate::parsers::dhcp::process_v4(s, p),
            MProto::Dhcpv6 => crate::parsers::dhcp::process_v6(s, p),
            _ => {}
        }
    }
}

/// Idle timeout of an mprotocol's queue in seconds.
pub(crate) fn mproto_timeout(c: &Config, m: MProto) -> i64 {
    (match m {
        MProto::Tcp => c.tcp_timeout,
        MProto::Udp => c.udp_timeout,
        MProto::Icmp | MProto::Icmpv6 => c.icmp_timeout,
        MProto::Sctp => c.sctp_timeout,
        MProto::Esp => c.esp_timeout,
        MProto::Dhcp | MProto::Dhcpv6 => c.dhcp_timeout,
        MProto::CorruptEther | MProto::CorruptIp | MProto::UnknownEther | MProto::UnknownIp => 60,
        _ => 600,
    }) as i64
}

#[derive(Clone, Copy)]
enum ListRef {
    Proto(MProto),
    Closing,
    Tcp,
    Res,
}

impl ListRef {
    fn kind(self) -> QKind {
        match self {
            ListRef::Tcp => QKind::Tcp,
            ListRef::Res => QKind::Res,
            _ => QKind::Q,
        }
    }
}
