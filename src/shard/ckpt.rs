//! Stream checkpoints of a shard (PLAN §4.6.4): export every open session (body in spill format plus
//! the slot bookkeeping: timeouts, queue positions, timers) and rebuild an identical shard from it,
//! possibly with a different number of shards. Also the file-boundary helpers of the worker: draft
//! documents and `fileBoundaryPolicy=midsave`.

use serde::{Deserialize, Serialize};

use super::*;

/// One open session in a checkpoint.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SesRec {
    /// Shard that exported it (queue order is kept per old shard).
    pub shard: u16,
    pub fp: [u64; 2],
    pub created: u64,
    pub last_sec: i64,
    pub save_time: i64,
    pub closing: bool,
    /// Position in its idle (or closing) queue.
    pub q_pos: Option<u64>,
    /// Position in the long-open (mid-save) queue.
    pub tcp_pos: Option<u64>,
    /// Priority-queue timers: (queue, position, expire, uw).
    pub pq: Vec<(u16, u64, i64, u64)>,
    /// `spill::encode` of the session body.
    pub body: Vec<u8>,
}

/// Shard scalars (counters continue across a restore).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ShardScalars {
    pub last_packet_secs: i64,
    pub packets_in: u64,
    pub packets_in_sessions: u64,
    pub written_bytes: u64,
    pub dont_save_spi_packets: u64,
    pub drop_by_rule_packets: u64,
    pub saved: u64,
    pub saved_bytes: u64,
    pub pinned_total: u64,
}

impl ShardScalars {
    /// Sum of counters (clock: max).
    pub fn merge(&mut self, o: &ShardScalars) {
        self.last_packet_secs = self.last_packet_secs.max(o.last_packet_secs);
        self.packets_in += o.packets_in;
        self.packets_in_sessions += o.packets_in_sessions;
        self.written_bytes += o.written_bytes;
        self.dont_save_spi_packets += o.dont_save_spi_packets;
        self.drop_by_rule_packets += o.drop_by_rule_packets;
        self.saved += o.saved;
        self.saved_bytes += o.saved_bytes;
        self.pinned_total += o.pinned_total;
    }
}

/// Export result of one shard.
#[derive(Debug, Default)]
pub struct ExportInfo {
    pub sessions: u64,
    /// Sessions that could not be serialised (Python state, unregistered parser types): they were
    /// saved (closed) at the checkpoint instead.
    pub closed_unspillable: u64,
}

/// Accumulates list memberships while records are imported; applied by `ckpt_import_finish`.
#[derive(Default)]
pub struct ImportAcc {
    /// (list, (old shard, pos), slab idx); list 0..32 = proto queues, 100 = closing, 101 = tcp
    lists: Vec<(u16, (u16, u64), u32)>,
    /// (pq, expire, old shard, pos, slab idx, uw)
    pqs: Vec<(u16, i64, u16, u64, u32, u64)>,
    pub sessions: u64,
}

const L_CLOSING: u16 = 100;
const L_TCP: u16 = 101;

fn mproto_from(v: u8) -> MProto {
    MPROTO_ALL.iter().copied().find(|m| *m as u8 == v).unwrap_or(MProto::None)
}

impl Shard {
    fn list_positions(&self, l: &List, k: QKind, out: &mut HashMap<u32, u64>) {
        let mut i = l.head;
        let mut n = 0u64;
        while i != NIL {
            out.insert(i, n);
            n += 1;
            let s = self.slab.get(i);
            i = match k {
                QKind::Q => s.q_next,
                QKind::Tcp => s.tcp_next,
                QKind::Res => s.r_next,
            };
        }
    }

    /// Fingerprint and mprotocol of every open session (arkime-strict checkpoint import).
    pub fn ckpt_mprotos(&self) -> Vec<([u64; 2], MProto)> {
        self.table.iter().map(|&i| (self.slab.get(i).fp, self.slab.get(i).mprotocol)).collect()
    }

    /// Live sessions in creation order.
    fn live_by_created(&self) -> Vec<u32> {
        let mut idx: Vec<(u64, u32)> = self.table.iter().map(|&i| (self.slab.get(i).created, i)).collect();
        idx.sort_unstable();
        idx.into_iter().map(|x| x.1).collect()
    }

    /// Serialise every open session to `emit` (in creation order). Outstanding WISE answers are waited
    /// for first; sessions that cannot be serialised are saved (their documents go to `self.docs`).
    /// The shard keeps working afterwards (periodic checkpoints).
    pub fn ckpt_export(&mut self, shard_no: u16, emit: &mut dyn FnMut(SesRec) -> std::io::Result<()>) -> std::io::Result<(ShardScalars, ExportInfo)> {
        self.wise_wait(0);
        self.save_released(false);
        let mut qpos: HashMap<u32, u64> = HashMap::new();
        let mut tpos: HashMap<u32, u64> = HashMap::new();
        for l in self.queues.iter().chain(std::iter::once(&self.closing)) {
            self.list_positions(l, QKind::Q, &mut qpos);
        }
        self.list_positions(&self.tcpq, QKind::Tcp, &mut tpos);
        let mut pqs: HashMap<u32, Vec<(u16, u64, i64, u64)>> = HashMap::new();
        for (q, map) in self.pqs.iter().enumerate() {
            for (pos, (&i, &(exp, uw))) in map.iter().enumerate() {
                pqs.entry(i).or_default().push((q as u16, pos as u64, exp, uw));
            }
        }
        let mut info = ExportInfo::default();
        let mut close = Vec::new();
        for i in self.live_by_created() {
            let was_spilled = matches!(self.slab.get(i).body, Body::Spilled(_));
            self.ensure(i);
            let enc = match &self.slab.get(i).body {
                Body::Ram(s) => crate::spill::encode(s),
                _ => unreachable!(),
            };
            match enc {
                Ok(body) => {
                    let st = self.slab.get(i);
                    let rec = SesRec {
                        shard: shard_no,
                        fp: st.fp,
                        created: st.created,
                        last_sec: st.last_sec,
                        save_time: st.save_time,
                        closing: st.has(F_CLOSING),
                        q_pos: qpos.get(&i).copied(),
                        tcp_pos: tpos.get(&i).copied(),
                        pq: pqs.remove(&i).unwrap_or_default(),
                        body,
                    };
                    emit(rec)?;
                    info.sessions += 1;
                    if was_spilled {
                        self.spill_one(i);
                    }
                }
                Err(_) => close.push(i),
            }
        }
        for i in close {
            self.save(i);
            info.closed_unspillable += 1;
        }
        self.wise_wait(0);
        Ok((self.ckpt_scalars(), info))
    }

    pub fn ckpt_scalars(&self) -> ShardScalars {
        ShardScalars {
            last_packet_secs: self.last_packet_secs,
            packets_in: self.stats.packets_in,
            packets_in_sessions: self.stats.packets_in_sessions,
            written_bytes: self.stats.written_bytes,
            dont_save_spi_packets: self.stats.dont_save_spi_packets,
            drop_by_rule_packets: self.stats.drop_by_rule_packets,
            saved: self.doc_ctx.saved,
            saved_bytes: self.doc_ctx.saved_bytes,
            pinned_total: self.pinned_total,
        }
    }

    /// Set the scalars of a restored shard (counters: only on one shard, the clock on all).
    pub fn ckpt_set_scalars(&mut self, sc: &ShardScalars, counters: bool) {
        self.last_packet_secs = sc.last_packet_secs;
        self.pq_last_run = 0;
        if counters {
            self.stats.packets_in = sc.packets_in;
            self.stats.packets_in_sessions = sc.packets_in_sessions;
            self.stats.written_bytes = sc.written_bytes;
            self.stats.dont_save_spi_packets = sc.dont_save_spi_packets;
            self.stats.drop_by_rule_packets = sc.drop_by_rule_packets;
            self.doc_ctx.saved = sc.saved;
            self.doc_ctx.saved_bytes = sc.saved_bytes;
            self.pinned_total = sc.pinned_total;
        }
        self.publish();
    }

    /// Re-create one session from a checkpoint record.
    pub fn ckpt_import_rec(&mut self, acc: &mut ImportAcc, r: SesRec) -> Result<(), String> {
        let s = crate::spill::decode(&r.body).ok_or("checkpoint: undecodable session record")?;
        let mp = s.mprotocol;
        let fp = session_fp(mp, &s.session_id);
        if self.lookup(&fp).is_some() {
            return Err("checkpoint: duplicate session".into());
        }
        let mut slot = Slot::free();
        slot.fp = fp;
        slot.created = r.created;
        slot.mprotocol = mp;
        slot.last_sec = r.last_sec;
        slot.save_time = r.save_time;
        slot.set(F_CLOSING, r.closing);
        slot.body = Body::Ram(Box::new(s));
        let i = self.slab.alloc(slot);
        let slab = &self.slab;
        self.table.insert_unique(fp[0], i, |&j| slab.get(j).fp[0]);
        self.ses_counts[mp.ses() as usize] += 1;
        if let Some(p) = r.q_pos {
            let l = if r.closing { L_CLOSING } else { mp as u16 };
            acc.lists.push((l, (r.shard, p), i));
        }
        if let Some(p) = r.tcp_pos {
            acc.lists.push((L_TCP, (r.shard, p), i));
        }
        for (q, pos, exp, uw) in r.pq {
            acc.pqs.push((q, exp, r.shard, pos, i, uw));
        }
        self.push_tail(ListRef::Res, i);
        acc.sessions += 1;
        if acc.sessions.is_multiple_of(1024) {
            self.maybe_spill();
        }
        Ok(())
    }

    /// Link the imported sessions into their queues in checkpoint order.
    pub fn ckpt_import_finish(&mut self, mut acc: ImportAcc) {
        acc.lists.sort_unstable();
        for (l, _, i) in acc.lists {
            let lr = match l {
                L_CLOSING => ListRef::Closing,
                L_TCP => ListRef::Tcp,
                m => ListRef::Proto(mproto_from(m as u8)),
            };
            self.push_tail(lr, i);
        }
        acc.pqs.sort_unstable();
        for (q, exp, _, _, i, uw) in acc.pqs {
            let Some(map) = self.pqs.get_mut(q as usize) else { continue };
            if map.insert(i, (exp, uw)).is_none() {
                self.pq_entries += 1;
            }
            self.slab.get_mut(i).set(F_IN_PQ, true);
        }
        self.maybe_spill();
        self.publish();
    }

    /// Draft documents (PLAN §4.3) for open sessions whose first packet is at or before `older_than`
    /// (packet seconds): the document the session would get if it were saved now, tagged
    /// `ingest-draft`, with the id of its next save. The sessions themselves are not changed.
    pub fn ckpt_drafts(&mut self, older_than: i64) -> Vec<Doc> {
        let mut out = Vec::new();
        let mut ctx = self.doc_ctx.for_shard(self.index);
        for i in self.live_by_created() {
            self.ensure(i);
            let Body::Ram(s) = &self.slab.get(i).body else { continue };
            if s.first_packet.sec > older_than {
                continue;
            }
            let Ok(b) = crate::spill::encode(s) else { continue };
            let Some(mut c) = crate::spill::decode(&b) else { continue };
            c.add_tag("ingest-draft");
            c.parsers_save(true);
            if let Some(d) = db::save_session(&self.cfg, &mut ctx, &mut c, true) {
                out.push(d);
            }
            c.parsers_free();
        }
        out
    }

    /// `fileBoundaryPolicy=midsave`: mid-save every open session now (Arkime segments with rootId).
    pub fn ckpt_midsave_all(&mut self) {
        let lps = self.last_packet_secs;
        for i in self.live_by_created() {
            if self.live(i) {
                self.mid_save(i, lps);
            }
        }
    }
}
