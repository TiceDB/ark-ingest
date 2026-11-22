//! Checkpoint of the decoder's IPv4 fragment table and counters (PLAN §4.6.4).

use serde::{Deserialize, Serialize};

use super::*;

/// A packet in a checkpoint (pending fragments).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PktRec {
    pub buf: Vec<u8>,
    pub ts: (i64, i64),
    pub file_pos: u64,
    pub file_idx: u32,
    pub dlt: u32,
    pub seq: u64,
    /// Meta: pktlen, payload_len, payload_offset, vlan, ether_offset, outer_ether_offset, ip_offset, outer_ip_offset
    pub m16: [u16; 8],
    /// Meta: ip_protocol, mprotocol, tunnel, direction, tunnel_depth, flags (v6, outerv6, wasfrag, vlan_copy)
    pub m8: [u8; 6],
    pub vni: u32,
    #[serde(default)]
    pub orig_len: u32,
    #[serde(default)]
    pub oversize: bool,
}

impl PktRec {
    pub fn from_packet(p: &Packet) -> PktRec {
        let m = &p.m;
        PktRec {
            buf: p.buf.clone(),
            ts: (p.ts_sec, p.ts_usec),
            file_pos: p.file_pos,
            file_idx: p.file_idx,
            dlt: p.dlt,
            seq: p.seq,
            m16: [m.pktlen, m.payload_len, m.payload_offset, m.vlan, m.ether_offset, m.outer_ether_offset, m.ip_offset, m.outer_ip_offset],
            m8: [
                m.ip_protocol,
                m.mprotocol as u8,
                m.tunnel,
                m.direction,
                m.tunnel_depth,
                (m.v6 as u8) | (m.outerv6 as u8) << 1 | (m.wasfrag as u8) << 2 | (m.vlan_copy as u8) << 3 | (m.tunnel2 & 3) << 4,
            ],
            vni: m.vni,
            orig_len: p.orig_len,
            oversize: p.oversize,
        }
    }

    pub fn to_packet(&self) -> Packet {
        let mut p = Packet::new(self.buf.clone(), self.ts.0, self.ts.1, self.file_pos, self.file_idx, self.dlt);
        p.seq = self.seq;
        p.orig_len = self.orig_len;
        p.oversize = self.oversize;
        let m = &mut p.m;
        [m.pktlen, m.payload_len, m.payload_offset, m.vlan, m.ether_offset, m.outer_ether_offset, m.ip_offset, m.outer_ip_offset] = self.m16;
        m.ip_protocol = self.m8[0];
        m.mprotocol = MPROTO_ALL.iter().copied().find(|x| *x as u8 == self.m8[1]).unwrap_or(MProto::None);
        m.tunnel = self.m8[2];
        m.direction = self.m8[3];
        m.tunnel_depth = self.m8[4];
        let f = self.m8[5];
        m.v6 = f & 1 != 0;
        m.outerv6 = f & 2 != 0;
        m.wasfrag = f & 4 != 0;
        m.vlan_copy = f & 8 != 0;
        m.tunnel2 = (f >> 4) & 3;
        m.vni = self.vni;
        p
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FragRec {
    pub key: [u8; 10],
    pub secs: i64,
    pub have_no_flags: bool,
    pub seq: u64,
    pub packets: Vec<PktRec>,
}

/// Decoder state: fragment table, LRU sequence and counters.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DecoderState {
    pub frags: Vec<FragRec>,
    pub frag_seq: u64,
    pub counts: Vec<u64>,
    pub dropped_frags: u64,
    pub discards: Vec<u64>,
    pub emitted: u64,
    /// `enablePacketDedup` window.
    #[serde(default)]
    pub dedup: Option<crate::dedup::DedupState>,
    /// Arkime 7 profile fragment table (key = `FRAG7_KEY_LEN` bytes).
    #[serde(default)]
    pub frags7: Vec<FragRec7>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct FragRec7 {
    pub key: Vec<u8>,
    pub secs: i64,
    pub have_no_flags: bool,
    pub seq: u64,
    pub packets: Vec<PktRec>,
}

impl Decoder {
    pub fn ckpt_export(&self) -> DecoderState {
        let mut frags: Vec<FragRec> = self
            .frags
            .iter()
            .map(|(k, e)| FragRec {
                key: *k,
                secs: e.secs,
                have_no_flags: e.have_no_flags,
                seq: e.seq,
                packets: e.packets.iter().map(PktRec::from_packet).collect(),
            })
            .collect();
        frags.sort_by_key(|f| f.seq);
        let mut frags7: Vec<FragRec7> = self
            .frags7
            .iter()
            .map(|(k, e)| FragRec7 {
                key: k.to_vec(),
                secs: e.secs,
                have_no_flags: e.have_no_flags,
                seq: e.seq,
                packets: e.packets.iter().map(PktRec::from_packet).collect(),
            })
            .collect();
        frags7.sort_by_key(|f| f.seq);
        DecoderState {
            frags7,
            frags,
            frag_seq: self.frag_seq,
            counts: self.stats.counts.to_vec(),
            dropped_frags: self.stats.dropped_frags,
            discards: self.stats.discards.to_vec(),
            emitted: self.stats.emitted,
            dedup: self.dedup.as_ref().map(|d| d.export()),
        }
    }

    pub fn ckpt_import(&mut self, st: &DecoderState) {
        self.frags.clear();
        self.frag_lru.clear();
        for f in &st.frags {
            self.frags.insert(
                f.key,
                FragEntry { packets: f.packets.iter().map(PktRec::to_packet).collect(), secs: f.secs, have_no_flags: f.have_no_flags, seq: f.seq },
            );
            self.frag_lru.insert(f.seq, f.key);
        }
        self.frags7.clear();
        self.frag7_lru.clear();
        self.frags7_packets = 0;
        for f in &st.frags7 {
            let Ok(key) = <[u8; super::FRAG7_KEY_LEN]>::try_from(f.key.as_slice()) else { continue };
            self.frags7_packets += f.packets.len() as u64;
            self.frags7.insert(
                key,
                FragEntry { packets: f.packets.iter().map(PktRec::to_packet).collect(), secs: f.secs, have_no_flags: f.have_no_flags, seq: f.seq },
            );
            self.frag7_lru.insert(f.seq, key);
        }
        self.frag_seq = st.frag_seq;
        for (a, b) in self.stats.counts.iter_mut().zip(&st.counts) {
            *a = *b;
        }
        for (a, b) in self.stats.discards.iter_mut().zip(&st.discards) {
            *a = *b;
        }
        self.stats.dropped_frags = st.dropped_frags;
        self.stats.emitted = st.emitted;
        if let (Some(d), Some(ds)) = (&mut self.dedup, &st.dedup) {
            d.import(ds);
        }
    }
}
