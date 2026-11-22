//! `timeoutMode=arkime-strict`: Arkime's single packet thread timeout sweep with several shards.
//!
//! Upstream with `packetThreads=1` runs, before every packet, `arkime_session_process_commands` (at most
//! 10 heads of the closing queue and of each mprotocol idle queue, `maxStreams`, at most 50 mid-saves of
//! the long-open TCP queue, clock = previous packet's second) and `arkime_pq_run` (at most 10 timers per
//! queue, clock = this packet's second). The result depends on the global order of those queues.
//!
//! Here the dispatcher owns a copy of every session queue ([`Strict`]): the shards log each queue
//! change they make while processing a packet ([`QEv`], sent back as `Out::Acks`), and the dispatcher
//! replays them in packet order. The sweep "before packet t" is computed on that copy once the events
//! of every packet before t are replayed, with Arkime's caps, and its decisions go to the owning shards
//! as [`SweepCmd`]s. So the copy always holds exactly the single-thread state of packet t.
//!
//! The replay lags behind dispatching (packets in flight). That is harmless for a session as long as
//! no pending sweep (times `swept+1 ..= m`) can touch it, because a sweep only acts on the sessions it
//! saves / mid-saves / fires, and a command reaches its shard before that session's next packet. Before
//! a packet of session X is forwarded, [`Strict::might_touch`] checks conservatively whether a pending
//! sweep could act on X (its idle, closing, mid-save or timer deadline is below the largest clock of
//! the pending sweeps, or its queue could exceed `maxStreams`); only then the dispatcher waits for the
//! shards (a barrier) and runs the sweeps up to X's packet first.

use std::collections::{HashMap, HashSet, VecDeque};

use indexmap::IndexMap;

use crate::config::Config;
use crate::packet::{MPROTO_ALL, MProto};
use crate::shard::{QEv, QList, SesRec, SweepCmd, mproto_timeout};

const NIL: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct L {
    head: u32,
    tail: u32,
    count: u32,
}

const EMPTY: L = L { head: NIL, tail: NIL, count: 0 };

#[derive(Clone)]
struct Ent {
    fp: [u64; 2],
    live: bool,
    created: u64,
    /// idle (`Proto`) or closing queue membership
    q: Option<QList>,
    in_tcp: bool,
    q_prev: u32,
    q_next: u32,
    t_prev: u32,
    t_next: u32,
    last_sec: i64,
    save_time: i64,
    /// packets forwarded to the shard whose events are not replayed yet
    inflight: u32,
    /// smallest packet second among them
    min_ts: i64,
    /// timer queues it is in
    pq: u8,
    /// value of `pushes` of its idle queue when it was appended (bounds the entries behind it)
    qstamp: u64,
}

impl Ent {
    fn new(fp: [u64; 2]) -> Ent {
        Ent {
            fp,
            live: false,
            created: 0,
            q: None,
            in_tcp: false,
            q_prev: NIL,
            q_next: NIL,
            t_prev: NIL,
            t_next: NIL,
            last_sec: 0,
            save_time: 0,
            inflight: 0,
            min_ts: i64::MAX,
            pq: 0,
            qstamp: 0,
        }
    }
}

/// A forwarded packet whose events are not replayed yet.
struct Pend {
    seq: u64,
    ts: i64,
    shard: usize,
    ent: u32,
    evs: Vec<QEv>,
}

/// Global session queues of `timeoutMode=arkime-strict` (see the module doc).
pub struct Strict {
    nshards: usize,
    ents: Vec<Ent>,
    free: Vec<u32>,
    table: hashbrown::HashTable<u32>,
    queues: [L; 32],
    /// appends per idle queue
    pushes: [u64; 32],
    closing: L,
    tcpq: L,
    pqs: Vec<IndexMap<u32, (i64, u64)>>,
    pq_entries: usize,
    pq_last_run: i64,
    /// forwarded packets after `applied`, in sequence order
    fifo: VecDeque<Pend>,
    /// last packet whose events are replayed
    applied: u64,
    /// last packet whose sweep ran (`applied <= swept <= applied + 1`)
    swept: u64,
    /// second of packet `applied` (the clock of the next sweep)
    prev_ts: i64,
    /// per shard: last packet sequence it acknowledged
    acked: Vec<u64>,
    /// (seq, second) with decreasing seconds: maximum of the clocks of the pending sweeps
    wmax: VecDeque<(u64, i64)>,
    to: [i64; 32],
    cto: i64,
    tst: i64,
    max_streams: [u32; 6],
    min_pq_to: i64,
    /// Times the dispatcher had to wait for the shards before forwarding a packet.
    pub barriers: u64,
    /// Sweep decisions sent to shards.
    pub commands: u64,
    /// Barrier causes: maxStreams, idle, closing, mid-save, timer.
    pub reasons: [u64; 5],
}

impl Strict {
    /// `seq`/`ts`: last packet dispatched so far (0/0 for a new stream, the checkpoint's otherwise).
    pub fn new(cfg: &Config, nshards: usize, seq: u64, ts: i64) -> Strict {
        let mut to = [600i64; 32];
        for m in MPROTO_ALL {
            to[m as usize] = mproto_timeout(cfg, m);
        }
        let pqs = crate::parsers::pqs();
        let mut wmax = VecDeque::new();
        wmax.push_back((seq, ts));
        Strict {
            nshards,
            ents: Vec::new(),
            free: Vec::new(),
            table: hashbrown::HashTable::new(),
            queues: [EMPTY; 32],
            pushes: [0; 32],
            closing: EMPTY,
            tcpq: EMPTY,
            pqs: vec![IndexMap::new(); pqs.len()],
            pq_entries: 0,
            pq_last_run: 0,
            fifo: VecDeque::new(),
            applied: seq,
            swept: seq,
            prev_ts: ts,
            acked: vec![seq; nshards],
            wmax,
            to,
            cto: cfg.tcp_closing_timeout as i64,
            tst: cfg.tcp_save_timeout as i64,
            max_streams: cfg.max_streams,
            min_pq_to: pqs.iter().map(|p| p.0 as i64).min().unwrap_or(i64::MAX / 4),
            barriers: 0,
            commands: 0,
            reasons: [0; 5],
        }
    }

    pub fn swept(&self) -> u64 {
        self.swept
    }

    pub fn applied(&self) -> u64 {
        self.applied
    }

    fn shard_of(&self, fp: &[u64; 2]) -> usize {
        (fp[1] % self.nshards as u64) as usize
    }

    // ---- entries ------------------------------------------------------------------------

    fn find(&self, fp: &[u64; 2]) -> Option<u32> {
        let ents = &self.ents;
        self.table.find(fp[0], |&j| ents[j as usize].fp == *fp).copied()
    }

    fn ent(&mut self, fp: [u64; 2]) -> u32 {
        if let Some(e) = self.find(&fp) {
            return e;
        }
        let e = match self.free.pop() {
            Some(e) => {
                self.ents[e as usize] = Ent::new(fp);
                e
            }
            None => {
                self.ents.push(Ent::new(fp));
                (self.ents.len() - 1) as u32
            }
        };
        let ents = &self.ents;
        self.table.insert_unique(fp[0], e, |&j| ents[j as usize].fp[0]);
        e
    }

    fn maybe_free(&mut self, e: u32) {
        let en = &self.ents[e as usize];
        if en.live || en.inflight > 0 || en.pq > 0 || en.q.is_some() || en.in_tcp {
            return;
        }
        let fp = en.fp;
        if let Ok(o) = self.table.find_entry(fp[0], |&j| j == e) {
            o.remove();
        }
        self.free.push(e);
    }

    // ---- lists --------------------------------------------------------------------------

    fn list(&mut self, l: QList) -> &mut L {
        match l {
            QList::Proto(m) => &mut self.queues[m as usize],
            QList::Closing => &mut self.closing,
            QList::Tcp => &mut self.tcpq,
        }
    }

    fn links(&mut self, e: u32, tcp: bool) -> (&mut u32, &mut u32) {
        let en = &mut self.ents[e as usize];
        if tcp { (&mut en.t_prev, &mut en.t_next) } else { (&mut en.q_prev, &mut en.q_next) }
    }

    fn push_tail(&mut self, l: QList, e: u32) {
        let tcp = l == QList::Tcp;
        let member = if tcp { self.ents[e as usize].in_tcp } else { self.ents[e as usize].q.is_some() };
        if member {
            // defensive: never link an entry twice
            let old = if tcp { QList::Tcp } else { self.ents[e as usize].q.unwrap() };
            self.remove(old, e);
        }
        let tail = self.list(l).tail;
        {
            let (p, n) = self.links(e, tcp);
            *p = tail;
            *n = NIL;
        }
        if tail != NIL {
            *self.links(tail, tcp).1 = e;
        }
        let lst = self.list(l);
        lst.tail = e;
        if lst.head == NIL {
            lst.head = e;
        }
        lst.count += 1;
        if let QList::Proto(m) = l {
            self.pushes[m as usize] += 1;
            self.ents[e as usize].qstamp = self.pushes[m as usize];
        }
        let en = &mut self.ents[e as usize];
        if tcp {
            en.in_tcp = true;
        } else {
            en.q = Some(l);
        }
    }

    fn remove(&mut self, l: QList, e: u32) {
        let tcp = l == QList::Tcp;
        let member = if tcp { self.ents[e as usize].in_tcp } else { self.ents[e as usize].q == Some(l) };
        if !member {
            return;
        }
        let (prev, next) = {
            let (p, n) = self.links(e, tcp);
            let r = (*p, *n);
            *p = NIL;
            *n = NIL;
            r
        };
        if prev != NIL {
            *self.links(prev, tcp).1 = next;
        } else {
            self.list(l).head = next;
        }
        if next != NIL {
            *self.links(next, tcp).0 = prev;
        } else {
            self.list(l).tail = prev;
        }
        self.list(l).count -= 1;
        let en = &mut self.ents[e as usize];
        if tcp {
            en.in_tcp = false;
        } else {
            en.q = None;
        }
    }

    fn pq_del(&mut self, e: u32, q: usize) -> bool {
        if self.pqs.get_mut(q).and_then(|m| m.shift_remove(&e)).is_some() {
            self.pq_entries -= 1;
            self.ents[e as usize].pq -= 1;
            return true;
        }
        false
    }

    // ---- dispatch side ------------------------------------------------------------------

    /// Packet `seq` (second `ts`) of session `fp` goes to `shard`. Call before `might_touch`.
    pub fn register(&mut self, seq: u64, ts: i64, shard: usize, fp: [u64; 2]) -> u32 {
        let e = self.ent(fp);
        self.fifo.push_back(Pend { seq, ts, shard, ent: e, evs: Vec::new() });
        while self.wmax.back().is_some_and(|&(_, t)| t <= ts) {
            self.wmax.pop_back();
        }
        self.wmax.push_back((seq, ts));
        e
    }

    /// The packet was forwarded (after `might_touch` / the barrier).
    pub fn forwarded(&mut self, e: u32, ts: i64) {
        let en = &mut self.ents[e as usize];
        en.inflight += 1;
        en.min_ts = en.min_ts.min(ts);
    }

    /// Could a sweep not run yet (before packets `swept+1 ..= m`) act on session `e` (mprotocol `mp`)?
    /// Conservative: false only when no pending sweep can save, mid-save or fire a timer of it.
    pub fn might_touch(&mut self, e: u32, mp: MProto, m: u64) -> bool {
        if self.swept >= m {
            return false;
        }
        while self.wmax.front().is_some_and(|&(s, _)| s < self.swept) {
            self.wmax.pop_front();
        }
        let maxl = self.wmax.front().map_or(i64::MIN, |x| x.1);
        let en = &self.ents[e as usize];
        let infl = en.inflight > 0;
        if !en.live && !infl {
            return false;
        }
        // maxStreams: heads are saved whatever their age while the queue is over the limit
        let unapplied = m.saturating_sub(self.applied + 1);
        let count = self.queues[mp as usize].count as u64;
        if count + unapplied > self.max_streams[mp.ses() as usize] as u64 {
            // X is only reached once every entry ahead of it is gone: each pending sweep removes at most
            // 10 heads of a queue, each in-flight packet moves or removes at most one entry
            let removable = 10 * (m - self.swept) + unapplied;
            let safe = !infl && en.q == Some(QList::Proto(mp)) && {
                let behind = self.pushes[mp as usize] - en.qstamp;
                count.saturating_sub(1 + behind) >= removable
            };
            if !safe {
                self.reasons[0] += 1;
                return true;
            }
        }
        let mut base = if en.live { en.last_sec } else { i64::MAX };
        if infl {
            base = base.min(en.min_ts);
        }
        let to = self.to[mp as usize];
        // idle queue
        if (infl || en.q.is_some_and(|q| q != QList::Closing)) && base.saturating_add(to) < maxl {
            self.reasons[1] += 1;
            return true;
        }
        // closing queue (an in-flight packet can close it: save_time = that packet's second +
        // tcpClosingTimeout)
        if en.live && en.q == Some(QList::Closing) && en.save_time < maxl {
            self.reasons[2] += 1;
            return true;
        }
        if infl && en.min_ts.saturating_add(self.cto) < maxl {
            self.reasons[2] += 1;
            return true;
        }
        // long-open (mid-save) queue
        if en.live && en.in_tcp && en.save_time < maxl {
            self.reasons[3] += 1;
            return true;
        }
        if infl && mp == MProto::Tcp {
            let mut st = en.min_ts.saturating_add(self.tst);
            if en.live {
                st = st.min(en.save_time);
            }
            if st < maxl {
                self.reasons[3] += 1;
                return true;
            }
        }
        // parser timers
        if en.pq > 0 && self.pqs.iter().any(|m| m.get(&e).is_some_and(|x| x.0 < maxl)) {
            self.reasons[4] += 1;
            return true;
        }
        if infl && en.min_ts.saturating_add(self.min_pq_to) < maxl {
            self.reasons[4] += 1;
            return true;
        }
        false
    }

    /// Shard `k` processed every packet up to `upto`; `evs` are its queue events since its last ack.
    pub fn on_acks(&mut self, k: usize, upto: u64, evs: Vec<(u64, QEv)>) {
        if let Some(front) = self.fifo.front().map(|p| p.seq) {
            for (seq, ev) in evs {
                if seq >= front
                    && let Some(p) = self.fifo.get_mut((seq - front) as usize)
                {
                    debug_assert_eq!(p.seq, seq);
                    p.evs.push(ev);
                }
            }
        }
        self.acked[k] = self.acked[k].max(upto);
    }

    /// Run every sweep and replay every acknowledged packet that is possible now.
    pub fn advance(&mut self, out: &mut Vec<(usize, SweepCmd)>) {
        loop {
            if self.swept == self.applied {
                let Some(ts) = self.fifo.front().map(|p| p.ts) else { break };
                self.sweep(ts, out);
                self.swept = self.applied + 1;
                while self.wmax.front().is_some_and(|&(s, _)| s < self.swept) {
                    self.wmax.pop_front();
                }
            }
            let Some(p) = self.fifo.front() else { break };
            if self.acked[p.shard] < p.seq {
                break;
            }
            let p = self.fifo.pop_front().unwrap();
            for ev in p.evs {
                self.apply(ev);
            }
            let en = &mut self.ents[p.ent as usize];
            en.inflight -= 1;
            if en.inflight == 0 {
                en.min_ts = i64::MAX;
            }
            self.maybe_free(p.ent);
            self.applied = p.seq;
            self.prev_ts = p.ts;
        }
    }

    // ---- replay -------------------------------------------------------------------------

    fn apply(&mut self, ev: QEv) {
        match ev {
            QEv::Create(fp, _mp, created) => {
                let e = self.ent(fp);
                let en = &mut self.ents[e as usize];
                en.live = true;
                en.created = created;
                en.last_sec = 0;
                en.save_time = 0;
            }
            QEv::Free(fp) => {
                let e = self.ent(fp);
                self.ents[e as usize].live = false;
                self.maybe_free(e);
            }
            QEv::Push(l, fp) => {
                let e = self.ent(fp);
                self.push_tail(l, e);
            }
            QEv::Remove(l, fp) => {
                let e = self.ent(fp);
                self.remove(l, e);
                self.maybe_free(e);
            }
            QEv::SaveTime(fp, t) => {
                let e = self.ent(fp);
                self.ents[e as usize].save_time = t;
            }
            QEv::LastSec(fp, t) => {
                let e = self.ent(fp);
                self.ents[e as usize].last_sec = t;
            }
            QEv::PqSet(fp, q, exp, uw) => {
                let e = self.ent(fp);
                let q = q as usize;
                if q < self.pqs.len() {
                    if self.pqs[q].shift_remove(&e).is_none() {
                        self.pq_entries += 1;
                        self.ents[e as usize].pq += 1;
                    }
                    self.pqs[q].insert(e, (exp, uw));
                }
            }
            QEv::PqDel(fp, q) => {
                let e = self.ent(fp);
                self.pq_del(e, q as usize);
                self.maybe_free(e);
            }
        }
    }

    // ---- the sweep (shard.rs process_commands + pq_run, timeoutMode=arkime) ---------------

    fn sweep(&mut self, ts: i64, out: &mut Vec<(usize, SweepCmd)>) {
        let lps = self.prev_ts;
        for _ in 0..10 {
            let h = self.closing.head;
            if h != NIL && self.ents[h as usize].save_time < lps {
                self.save(h, out);
            } else {
                break;
            }
        }
        for m in MPROTO_ALL {
            let to = self.to[m as usize];
            let max = self.max_streams[m.ses() as usize];
            for _ in 0..10 {
                let l = self.queues[m as usize];
                if l.head == NIL {
                    break;
                }
                if l.count > max || self.ents[l.head as usize].last_sec + to < lps {
                    self.save(l.head, out);
                } else {
                    break;
                }
            }
        }
        for _ in 0..50 {
            let h = self.tcpq.head;
            if h != NIL && self.ents[h as usize].save_time < lps {
                self.mid_save(h, lps, out);
            } else {
                break;
            }
        }
        self.pq_run(ts, out);
    }

    fn cmd(&mut self, fp: [u64; 2], c: SweepCmd, out: &mut Vec<(usize, SweepCmd)>) {
        self.commands += 1;
        out.push((self.shard_of(&fp), c));
    }

    fn save(&mut self, e: u32, out: &mut Vec<(usize, SweepCmd)>) {
        self.drop_ent(e);
        let fp = self.ents[e as usize].fp;
        self.cmd(fp, SweepCmd::Save(fp), out);
        self.maybe_free(e);
    }

    /// Remove a session from every queue (it was saved).
    fn drop_ent(&mut self, e: u32) {
        if let Some(l) = self.ents[e as usize].q {
            self.remove(l, e);
        }
        if self.ents[e as usize].in_tcp {
            self.remove(QList::Tcp, e);
        }
        for q in 0..self.pqs.len() {
            if self.ents[e as usize].pq == 0 {
                break;
            }
            self.pq_del(e, q);
        }
        self.ents[e as usize].live = false;
    }

    fn mid_save(&mut self, e: u32, tv: i64, out: &mut Vec<(usize, SweepCmd)>) {
        if self.ents[e as usize].in_tcp {
            self.remove(QList::Tcp, e);
            self.push_tail(QList::Tcp, e);
        }
        if self.ents[e as usize].q != Some(QList::Closing) {
            self.ents[e as usize].save_time = tv + self.tst;
        }
        let fp = self.ents[e as usize].fp;
        self.cmd(fp, SweepCmd::MidSave(fp, tv), out);
    }

    fn pq_run(&mut self, lps: i64, out: &mut Vec<(usize, SweepCmd)>) {
        if self.pq_entries == 0 || lps == self.pq_last_run {
            return;
        }
        self.pq_last_run = lps;
        for q in 0..self.pqs.len() {
            let mut cnt = 10;
            while cnt > 0 {
                let Some((&e, &(expire, uw))) = self.pqs[q].first() else { break };
                if expire >= lps {
                    break;
                }
                self.pq_del(e, q);
                let fp = self.ents[e as usize].fp;
                self.cmd(fp, SweepCmd::PqFire(fp, q as u16, uw), out);
                cnt -= 1;
            }
            if !self.pqs[q].is_empty() {
                self.pq_last_run = 0;
            }
        }
    }

    // ---- checkpoints and file boundaries -----------------------------------------------

    /// `fileBoundaryPolicy=midsave`: mid-save every open session in creation order at the clock of the
    /// last packet (call when everything is replayed).
    pub fn midsave_all(&mut self, out: &mut Vec<(usize, SweepCmd)>) {
        let mut live: Vec<(u64, u32)> =
            self.table.iter().filter(|&&e| self.ents[e as usize].live).map(|&e| (self.ents[e as usize].created, e)).collect();
        live.sort_unstable();
        let lps = self.prev_ts;
        for (_, e) in live {
            self.mid_save(e, lps, out);
        }
    }

    /// Global queue positions for a checkpoint: fp -> (idle/closing rank, mid-save rank, timer ranks).
    pub fn positions(&self) -> HashMap<[u64; 2], (Option<u64>, Option<u64>, Vec<(u16, u64)>)> {
        let mut m: HashMap<[u64; 2], (Option<u64>, Option<u64>, Vec<(u16, u64)>)> = HashMap::new();
        for l in self.queues.iter().chain(std::iter::once(&self.closing)) {
            let (mut e, mut n) = (l.head, 0u64);
            while e != NIL {
                m.entry(self.ents[e as usize].fp).or_default().0 = Some(n);
                n += 1;
                e = self.ents[e as usize].q_next;
            }
        }
        let (mut e, mut n) = (self.tcpq.head, 0u64);
        while e != NIL {
            m.entry(self.ents[e as usize].fp).or_default().1 = Some(n);
            n += 1;
            e = self.ents[e as usize].t_next;
        }
        for (q, map) in self.pqs.iter().enumerate() {
            for (pos, &e) in map.keys().enumerate() {
                m.entry(self.ents[e as usize].fp).or_default().2.push((q as u16, pos as u64));
            }
        }
        m
    }

    /// After a checkpoint export: sessions the shards closed instead of exporting are gone.
    pub fn retain_live(&mut self, exported: &HashSet<[u64; 2]>) {
        let gone: Vec<u32> =
            self.table.iter().copied().filter(|&e| self.ents[e as usize].live && !exported.contains(&self.ents[e as usize].fp)).collect();
        for e in gone {
            self.drop_ent(e);
            self.maybe_free(e);
        }
    }

    /// Rebuild the queues from checkpoint records (sorted like `Shard::ckpt_import_finish`).
    pub fn import(&mut self, recs: &[(SesRec, MProto)]) {
        let mut lists: Vec<(u16, (u16, u64), u32)> = Vec::new();
        let mut pqs: Vec<(u16, i64, u16, u64, u32, u64)> = Vec::new();
        for (r, mp) in recs {
            let e = self.ent(r.fp);
            let en = &mut self.ents[e as usize];
            en.live = true;
            en.created = r.created;
            en.last_sec = r.last_sec;
            en.save_time = r.save_time;
            if let Some(p) = r.q_pos {
                lists.push((if r.closing { 100 } else { *mp as u16 }, (r.shard, p), e));
            }
            if let Some(p) = r.tcp_pos {
                lists.push((101, (r.shard, p), e));
            }
            for &(q, pos, exp, uw) in &r.pq {
                pqs.push((q, exp, r.shard, pos, e, uw));
            }
        }
        lists.sort_unstable();
        for (l, _, e) in lists {
            let ql = match l {
                100 => QList::Closing,
                101 => QList::Tcp,
                m => QList::Proto(MPROTO_ALL.iter().copied().find(|x| *x as u16 == m).unwrap_or(MProto::None)),
            };
            self.push_tail(ql, e);
        }
        pqs.sort_unstable();
        for (q, exp, _, _, e, uw) in pqs {
            let q = q as usize;
            if q < self.pqs.len() && self.pqs[q].insert(e, (exp, uw)).is_none() {
                self.pq_entries += 1;
                self.ents[e as usize].pq += 1;
            }
        }
    }
}
