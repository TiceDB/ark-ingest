//! A session shard: owns a session table, the idle/closing/long-open queues and the packet clock
//! (session.c + packet.c arkime_packet_process). One shard == one Arkime packet thread.
//! Nothing here is shared, so shards can later run on separate threads keyed by session hash.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::Arc;

use crate::config::Config;
use crate::corefields::core;
use crate::db::{self, Doc};
use crate::decode::{DLT_EN10MB, DLT_ETHERNET_MPACKET};
use crate::packet::*;
use crate::session::{create_session_id, RootId, Session, SessionId, TimeVal, NIL};
use crate::{sctp, tcp};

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
}

/// Fixed-seed hasher: deterministic across runs (no time salt).
#[derive(Clone, Default)]
pub struct FixedState;

impl BuildHasher for FixedState {
    type Hasher = ahash::AHasher;
    fn build_hasher(&self) -> ahash::AHasher {
        ahash::RandomState::with_seeds(0x41726b69, 0x6d65_5275, 0x7374_2121, 0x0102_0304).build_hasher()
    }
}

type Key = (u8, SessionId);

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

pub struct Shard {
    cfg: Arc<Config>,
    slab: Vec<Option<Session>>,
    free: Vec<u32>,
    table: HashMap<Key, u32, FixedState>,
    queues: Vec<List>, // indexed by MProto as usize
    closing: List,
    tcpq: List,
    last_packet_secs: i64,
    created: u64,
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
    /// WISE: (shard id, result channel)
    wise: Option<(usize, std::sync::mpsc::Receiver<crate::wise::Delivery>)>,
    /// live sessions (slab idx) with outstanding WISE lookups (mid-save lookups)
    wise_live: HashMap<u64, u32>,
    /// final-saved sessions whose document waits for WISE answers (detached from the table)
    parked: HashMap<u64, Session>,
    wise_ticks: u32,
    /// `wiseMaxParked`: documents held for WISE before the packet loop blocks (back-pressure)
    max_parked: usize,
}

impl Shard {
    pub fn new(cfg: Arc<Config>) -> Shard {
        let max_parked = cfg.raw.int("wiseMaxParked", 100_000, 1, 100_000_000) as usize;
        Shard {
            slab: Vec::new(),
            free: Vec::new(),
            table: HashMap::with_hasher(FixedState),
            queues: vec![List::new(); 32],
            closing: List::new(),
            tcpq: List::new(),
            last_packet_secs: 0,
            created: 0,
            docs: Vec::new(),
            writer: None,
            doc_ctx: db::DocCtx::default(),
            stats: ShardStats::default(),
            pqs: vec![indexmap::IndexMap::new(); crate::parsers::pqs().len()],
            pq_entries: 0,
            pq_last_run: 0,
            wise: crate::wise::client().map(|w| w.register_shard()),
            wise_live: HashMap::new(),
            parked: HashMap::new(),
            wise_ticks: 0,
            max_parked,
            cfg,
        }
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
            if self.slab.get(i as usize).and_then(|x| x.as_ref()).is_some_and(|s| s.wise_token == d.token) {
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

    pub fn session_count(&self) -> usize {
        self.table.len()
    }

    /// Open sessions per `SesType` (tcp, udp, icmp, sctp, esp, other) — `arkime_session_watch_count`.
    pub fn ses_counts(&self) -> [u32; 6] {
        let mut c = [0u32; 6];
        for k in self.table.keys() {
            if let Some(x) = c.get_mut(k.0 as usize) {
                *x += 1;
            }
        }
        c
    }

    #[inline]
    fn s(&mut self, i: u32) -> &mut Session {
        self.slab[i as usize].as_mut().expect("live session")
    }

    // ---- intrusive lists -------------------------------------------------------------

    fn links(&mut self, i: u32, k: QKind) -> (&mut u32, &mut u32) {
        let s = self.slab[i as usize].as_mut().unwrap();
        match k {
            QKind::Q => (&mut s.q_prev, &mut s.q_next),
            QKind::Tcp => (&mut s.tcp_prev, &mut s.tcp_next),
        }
    }

    fn list_mut(&mut self, which: ListRef) -> &mut List {
        match which {
            ListRef::Proto(m) => &mut self.queues[m as usize],
            ListRef::Closing => &mut self.closing,
            ListRef::Tcp => &mut self.tcpq,
        }
    }

    fn push_tail(&mut self, l: ListRef, i: u32) {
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
        let s = self.s(i);
        match k {
            QKind::Q => s.in_q = true,
            QKind::Tcp => s.in_tcp_q = true,
        }
    }

    fn remove(&mut self, l: ListRef, i: u32) {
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
        let s = self.s(i);
        match k {
            QKind::Q => s.in_q = false,
            QKind::Tcp => s.in_tcp_q = false,
        }
    }

    fn move_tail(&mut self, l: ListRef, i: u32) {
        self.remove(l, i);
        self.push_tail(l, i);
    }

    fn q_of(&mut self, i: u32) -> ListRef {
        let s = self.s(i);
        if s.closing_q { ListRef::Closing } else { ListRef::Proto(s.mprotocol) }
    }

    // ---- session lifecycle -----------------------------------------------------------

    fn find_or_create(&mut self, mp: MProto, id: SessionId) -> (u32, bool) {
        let key = (mp.ses() as u8, id);
        if let Some(&i) = self.table.get(&key) {
            if !self.s(i).closing_q {
                let m = self.s(i).mprotocol;
                self.move_tail(ListRef::Proto(m), i);
            }
            return (i, false);
        }
        self.created += 1;
        let s = Session::new(id, mp, self.cfg.max_packets as u16, self.created);
        let i = match self.free.pop() {
            Some(i) => {
                self.slab[i as usize] = Some(s);
                i
            }
            None => {
                self.slab.push(Some(s));
                (self.slab.len() - 1) as u32
            }
        };
        self.table.insert(key, i);
        self.push_tail(ListRef::Proto(mp), i);
        (i, true)
    }

    fn mark_for_close(&mut self, i: u32) {
        let cto = self.cfg.tcp_closing_timeout as i64;
        let s = self.s(i);
        if s.closing_q || !s.in_q {
            return;
        }
        let m = s.mprotocol;
        s.closing_q = true;
        s.save_time = (s.last_packet.sec + cto) as u64;
        self.remove(ListRef::Proto(m), i);
        self.push_tail(ListRef::Closing, i);
        if self.s(i).in_tcp_q {
            self.remove(ListRef::Tcp, i);
        }
    }

    fn apply_deferred(&mut self, i: u32) {
        if self.slab[i as usize].is_none() {
            return;
        }
        if !self.s(i).pq_ops.is_empty() {
            let ops = std::mem::take(&mut self.s(i).pq_ops);
            let lps = self.last_packet_secs;
            for (q, op) in ops {
                let Some(map) = self.pqs.get_mut(q) else { continue };
                match op {
                    Some(uw) => {
                        let expire = lps + crate::parsers::pqs()[q].0 as i64;
                        if map.shift_remove(&i).is_none() {
                            self.pq_entries += 1;
                        }
                        map.insert(i, (expire, uw));
                        self.s(i).in_pq = true;
                    }
                    None => {
                        if map.shift_remove(&i).is_some() {
                            self.pq_entries -= 1;
                        }
                    }
                }
            }
        }
        if self.s(i).want_tcpq {
            self.s(i).want_tcpq = false;
            if !self.s(i).in_tcp_q {
                self.push_tail(ListRef::Tcp, i);
            }
        }
        if self.s(i).pending_close {
            self.s(i).pending_close = false;
            self.mark_for_close(i);
        }
    }

    /// `arkime_session_save`
    pub fn save(&mut self, i: u32) {
        let key = {
            let s = self.s(i);
            (s.ses as u8, s.session_id)
        };
        self.table.remove(&key);
        if self.s(i).in_q {
            let l = self.q_of(i);
            self.remove(l, i);
        }
        if self.s(i).in_tcp_q {
            self.remove(ListRef::Tcp, i);
        }
        if self.s(i).in_pq {
            for map in self.pqs.iter_mut() {
                if map.shift_remove(&i).is_some() {
                    self.pq_entries -= 1;
                }
            }
        }
        let mut s = self.slab[i as usize].take().unwrap();
        self.free.push(i);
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
            self.parked.insert(s.wise_token, s);
            return;
        }
        self.release_hold(s);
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
        {
            let s = self.slab[i as usize].as_mut().expect("live session");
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
            let s = self.s(i);
            s.file_pos.clear();
            s.file_len.clear();
            s.file_num.clear();
            s.last_file_num = 0;
        }
        if self.s(i).in_tcp_q {
            self.move_tail(ListRef::Tcp, i);
        }
        let s = self.s(i);
        if !s.closing_q {
            s.save_time = (tv_sec + cfg.tcp_save_timeout as i64) as u64;
        }
        s.bytes = [0; 2];
        s.databytes = [0; 2];
        s.packets = [0; 2];
        s.mid_save = false;
        if s.mprotocol == MProto::Tcp {
            tcp::mid_save(s);
        }
    }

    fn timeout(&self, m: MProto) -> i64 {
        let c = &self.cfg;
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

    /// `arkime_session_process_commands` (timeouts driven by packet time).
    pub fn process_commands(&mut self) {
        if self.wise.is_some() {
            self.wise_poll();
        }
        self.save_released(false);
        let lps = self.last_packet_secs;
        for _ in 0..10 {
            let h = self.closing.head;
            if h != NIL && (self.s(h).save_time as i64) < lps {
                self.save(h);
            } else {
                break;
            }
        }
        for m in MPROTO_ALL {
            let to = self.timeout(m);
            for _ in 0..10 {
                let l = self.queues[m as usize];
                if l.head == NIL {
                    break;
                }
                let h = l.head;
                let ses = self.s(h).ses as usize;
                if l.count > self.cfg.max_streams[ses] {
                    self.save(h);
                } else if self.s(h).last_packet.sec + to < lps {
                    self.save(h);
                } else {
                    break;
                }
            }
        }
        for _ in 0..50 {
            let h = self.tcpq.head;
            if h != NIL && (self.s(h).save_time as i64) < lps {
                self.mid_save(h, lps);
            } else {
                break;
            }
        }
    }

    /// End of input: save everything still open.
    pub fn flush(&mut self) {
        let mut idx: Vec<(u64, u32)> = self.table.values().map(|&i| (self.slab[i as usize].as_ref().unwrap().created, i)).collect();
        idx.sort();
        for (_, i) in idx {
            self.save(i);
        }
        self.wise_wait(0);
        self.save_released(true);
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

    /// `arkime_packet_process`
    pub fn process_packet(&mut self, mut p: Packet) {
        let cfg = self.cfg.clone();
        self.stats.packets_in += 1;
        self.last_packet_secs = p.ts_sec;
        self.pq_run(10);
        let id = create_session_id(&cfg, &p);
        let ipo = p.m.ip_offset as usize;
        if p.m.mprotocol == MProto::Tcp && self.drop_by_rule(&p, &id) {
            return;
        }
        let mut i = 0;
        let mut is_new = false;
        for _ in 0..2 {
            let (si, n) = self.find_or_create(p.m.mprotocol, id);
            i = si;
            is_new = n;
            if is_new {
                let s = self.s(i);
                s.save_time = (p.ts_sec + cfg.tcp_save_timeout as i64) as u64;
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
        if self.slab[i as usize].is_none() {
            return;
        }
        if self.s(i).stop_spi {
            self.stats.dont_save_spi_packets += 1;
            return;
        }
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
        let s = self.slab[i as usize].as_mut().expect("live session");
        let packets = s.packets[0] + s.packets[1];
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
                    s.file_num.push(num);
                    s.file_pos.push(-(num as i64));
                    if cfg.enable_packet_len {
                        s.file_len.push(0);
                    }
                }
            }
            // without a writer (--tests): writerFileNum is always 0, so no fileId/negative markers
            s.file_pos.push(pos);
            if cfg.enable_packet_len {
                s.file_len.push(16u16.wrapping_add(p.m.pktlen));
            }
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

#[derive(Clone, Copy)]
enum ListRef {
    Proto(MProto),
    Closing,
    Tcp,
}

impl ListRef {
    fn kind(self) -> QKind {
        match self {
            ListRef::Tcp => QKind::Tcp,
            _ => QKind::Q,
        }
    }
}
