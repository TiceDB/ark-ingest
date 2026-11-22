//! Bidirectional combining and optional de-duplication (netflow2arkime.pl `combine_or_queue` /
//! `flow_key` semantics, but on the export/packet clock instead of wall clock, so results are
//! deterministic for files).
//!
//! - A unidirectional record waits up to `flowCombineTimeout` (default 30 s, measured on the collector
//!   clock = receive time of the export datagram) for its reverse record from the same exporter.
//! - Reverse record found -> one session (`source` = first record's direction). Same-direction record
//!   with the same key -> the waiting one is emitted, the new one waits (never dropped).
//! - Records that are already bidirectional (RFC 5103 biflow, NSEL) are emitted directly.
//! - `flowDedup=true`: records with the same 5-tuple and first/last time and exporter are emitted
//!   once (exact key; netflow2arkime.pl used the start minute, which merges distinct flows).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::{FlowOptions, FlowRecord, FlowStats};

/// Direction-independent key: exporter, domain, proto, (lower ip,port), (higher ip,port).
type Key = ([u8; 16], u32, u8, [u8; 16], u16, [u8; 16], u16);

fn key(r: &FlowRecord) -> Key {
    let a = (r.src, r.sport);
    let b = (r.dst, r.dport);
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    (r.exporter, r.domain, r.proto, lo.0, lo.1, hi.0, hi.1)
}

fn is_reverse(a: &FlowRecord, b: &FlowRecord) -> bool {
    a.src == b.dst && a.dst == b.src && a.sport == b.dport && a.dport == b.sport && a.proto == b.proto
}

struct Pending {
    rec: FlowRecord,
    seq: u64,
    at_ms: i64,
}

pub struct Merger {
    opt: FlowOptions,
    pending: HashMap<Key, Pending>,
    /// seq -> key, arrival order (for timeouts, the memory cap and deterministic final flush).
    order: BTreeMap<u64, Key>,
    seq: u64,
    seen: HashSet<(Key, i64, i64, bool)>,
    seen_order: VecDeque<((Key, i64, i64, bool), i64)>,
}

impl Merger {
    pub fn new(opt: FlowOptions) -> Merger {
        Merger { opt, pending: HashMap::new(), order: BTreeMap::new(), seq: 0, seen: HashSet::new(), seen_order: VecDeque::new() }
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    pub fn add(&mut self, r: FlowRecord, clock_ms: i64, out: &mut Vec<FlowRecord>, st: &mut FlowStats) {
        if self.opt.dedup {
            let k = (key(&r), r.first_ms, r.last_ms, r.src <= r.dst);
            if self.seen.contains(&k) {
                st.dedup_dropped += 1;
                return;
            }
            self.seen.insert(k);
            self.seen_order.push_back((k, clock_ms));
            // keep 10 minutes of history (like netflow2arkime.pl SEEN_FLOWS_TTL), bounded
            while let Some((k0, t0)) = self.seen_order.front().copied() {
                if self.seen_order.len() > self.opt.max_pending || clock_ms.saturating_sub(t0) > 600_000 {
                    self.seen.remove(&k0);
                    self.seen_order.pop_front();
                } else {
                    break;
                }
            }
        }
        if !self.opt.combine || r.has_rev {
            out.push(r);
            return;
        }
        let k = key(&r);
        if let Some(p) = self.pending.get_mut(&k) {
            if is_reverse(&r, &p.rec) {
                let mut f = self.pending.remove(&k).unwrap();
                self.order.remove(&f.seq);
                merge_into(&mut f.rec, &r);
                st.merged += 1;
                out.push(f.rec);
                return;
            }
            // same direction again: emit the waiting one, queue the new one
            let old = std::mem::replace(&mut p.rec, r);
            self.order.remove(&p.seq);
            self.seq += 1;
            p.seq = self.seq;
            p.at_ms = clock_ms;
            self.order.insert(self.seq, k);
            out.push(old);
            return;
        }
        self.seq += 1;
        self.order.insert(self.seq, k);
        self.pending.insert(k, Pending { rec: r, seq: self.seq, at_ms: clock_ms });
        while self.pending.len() > self.opt.max_pending {
            let (_, k) = self.order.pop_first().unwrap();
            out.push(self.pending.remove(&k).unwrap().rec);
        }
    }

    /// Emit records that waited longer than the combine timeout.
    pub fn expire(&mut self, clock_ms: i64, out: &mut Vec<FlowRecord>) {
        if clock_ms == i64::MIN {
            return;
        }
        while let Some((&seq, k)) = self.order.first_key_value() {
            let p = &self.pending[k];
            if clock_ms.saturating_sub(p.at_ms) <= self.opt.combine_timeout_ms {
                break;
            }
            let k = *k;
            self.order.remove(&seq);
            out.push(self.pending.remove(&k).unwrap().rec);
        }
    }

    /// End of input: everything still waiting, in arrival order.
    pub fn flush(&mut self, out: &mut Vec<FlowRecord>) {
        while let Some((_, k)) = self.order.pop_first() {
            out.push(self.pending.remove(&k).unwrap().rec);
        }
    }
}

fn merge_into(f: &mut FlowRecord, r: &FlowRecord) {
    f.rev_packets += r.packets;
    f.rev_bytes += r.bytes;
    f.rev_tcp_flags |= r.tcp_flags;
    f.has_rev = true;
    f.first_ms = f.first_ms.min(r.first_ms);
    f.last_ms = f.last_ms.max(r.last_ms);
    if f.vlan.is_none() {
        f.vlan = r.vlan;
    }
    if f.src_mac.is_none() {
        f.src_mac = r.dst_mac;
    }
    if f.dst_mac.is_none() {
        f.dst_mac = r.src_mac;
    }
    super::merge_extra(&mut f.extra, &r.extra);
    super::merge_ff(&mut f.ff, &r.ff, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(s: u8, d: u8, sp: u16, dp: u16, pk: u64) -> FlowRecord {
        FlowRecord {
            src: super::super::v4([10, 0, 0, s]),
            dst: super::super::v4([10, 0, 0, d]),
            sport: sp,
            dport: dp,
            proto: 6,
            packets: pk,
            bytes: pk * 100,
            first_ms: 1000,
            last_ms: 2000,
            ..Default::default()
        }
    }

    fn opt() -> FlowOptions {
        let cfg = crate::config::Config::from_text("[default]\n", "t").unwrap();
        FlowOptions::from_config(&cfg)
    }

    #[test]
    fn combine_reverse_and_same_direction() {
        let mut m = Merger::new(opt());
        let mut out = Vec::new();
        let mut st = FlowStats::default();
        m.add(rec(1, 2, 1000, 80, 3), 0, &mut out, &mut st);
        assert!(out.is_empty());
        let mut r = rec(2, 1, 80, 1000, 5);
        let mut x = super::super::FlowFields::default();
        x.int(super::super::ff::IN_IF, 7);
        x.int(super::super::ff::SRC_AS, 65001);
        x.int(super::super::ff::TOS, 8);
        r.ff = Some(Box::new(x));
        m.add(r, 10, &mut out, &mut st);
        assert_eq!(out.len(), 1);
        // the reverse record's input interface / source AS describe the other direction
        let f = out[0].ff.as_ref().unwrap();
        use super::super::{FfVal, ff};
        assert_eq!(f.get(ff::OUT_IF).collect::<Vec<_>>(), vec![&FfVal::Int(7)]);
        assert_eq!(f.get(ff::DST_AS).collect::<Vec<_>>(), vec![&FfVal::Int(65001)]);
        assert_eq!(f.get(ff::TOS).collect::<Vec<_>>(), vec![&FfVal::Int(8)]);
        assert_eq!(f.get(ff::IN_IF).count() + f.get(ff::SRC_AS).count(), 0);
        assert_eq!((out[0].packets, out[0].rev_packets, out[0].rev_bytes), (3, 5, 500));
        out.clear();
        m.add(rec(1, 2, 1000, 80, 1), 20, &mut out, &mut st);
        m.add(rec(1, 2, 1000, 80, 2), 30, &mut out, &mut st);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].packets, 1);
        out.clear();
        m.expire(30 + 30_001, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].packets, 2);
        assert_eq!(m.pending(), 0);
    }
}
