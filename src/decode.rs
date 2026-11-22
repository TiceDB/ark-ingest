//! L2-L4 decoding (capture/packet.c, mprotocol.c and the tunnel/ip-callback parsers).
//!
//! The decoder classifies each packet into an `MProto` and fills the offsets in `Meta`.
//! IPv4 fragments are reassembled here (Arkime does it on the reader thread).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::config::Config;
use crate::packet::*;

mod ckpt;
pub use ckpt::{DecoderState, FragRec, PktRec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rc {
    DoProcess,
    IpDropped,
    OverloadDropped,
    Corrupt,
    UnknownEther,
    UnknownIp,
    IpPortDropped,
    DontProcess,
    DontProcessOrFree,
    DuplicateDropped,
    /// Internal: the packet is an IPv4 fragment that must go to the frag table.
    Frag,
}

impl Rc {
    /// `ArkimePacketRC` value -> `Rc` (None for out-of-range values).
    pub fn from_i64(v: i64) -> Option<Rc> {
        Some(match v {
            0 => Rc::DoProcess,
            1 => Rc::IpDropped,
            2 => Rc::OverloadDropped,
            3 => Rc::Corrupt,
            4 => Rc::UnknownEther,
            5 => Rc::UnknownIp,
            6 => Rc::IpPortDropped,
            7 => Rc::DontProcess,
            8 => Rc::DontProcessOrFree,
            9 => Rc::DuplicateDropped,
            _ => return None,
        })
    }
}

/// Extension packet callbacks (`arkime_packet_set_ethernet_cb2` / `arkime_packet_set_ip_cb2`), used by the
/// Python host. A registered type overrides the built-in decoder for that ethertype / IP protocol.
pub struct PacketHooks {
    pub ether: Box<[bool; 65536]>,
    pub ip: [bool; 256],
    /// `(decoder, packet, offset, len, is_ip, type)`
    pub run: fn(&mut Decoder, &mut Packet, usize, i32, bool, u16) -> Rc,
}

static PACKET_HOOKS: std::sync::OnceLock<PacketHooks> = std::sync::OnceLock::new();

pub fn set_packet_hooks(h: PacketHooks) {
    let _ = PACKET_HOOKS.set(h);
}

fn decap_failed(rc: Rc) -> bool {
    matches!(rc, Rc::UnknownIp | Rc::UnknownEther | Rc::Corrupt)
}

pub const ETHERTYPE_ETHER: u16 = 0;
pub const ETHERTYPE_UNKNOWN: u16 = 1;
pub const ETHERTYPE_DETECT: u16 = 2;
pub const ETHERTYPE_CORRUPT: u16 = 3;
pub const ETHERTYPE_XID: u16 = 4;
const ETHERTYPE_TEB: u16 = 0x6558;
const ETHERTYPE_RAWFR: u16 = 0x6559;
const ETHERTYPE_NSH: u16 = 0x894F;
const ETHERTYPE_MPLS: u16 = 0x8847;
const ETHERTYPE_QINQ: u16 = 0x88a8;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_IP: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const IPPROTO_UNKNOWN: u16 = 255;
const MAX_TUNNEL_DEPTH: u8 = 12;

pub const DLT_NULL: u32 = 0;
pub const DLT_EN10MB: u32 = 1;
pub const DLT_RAW: u32 = 12;
pub const DLT_FRELAY: u32 = 107;
pub const DLT_LINUX_SLL: u32 = 113;
pub const DLT_IEEE802_11_RADIO: u32 = 127;
pub const DLT_IPV4: u32 = 228;
pub const DLT_IPV6: u32 = 229;
pub const DLT_NFLOG: u32 = 239;
pub const DLT_ETHERNET_MPACKET: u32 = 274;
pub const DLT_LINUX_SLL2: u32 = 276;

/// Which optional decoders ("parsers" in Arkime) are loaded.
#[derive(Clone, Debug)]
struct Enabled {
    arp: bool,
    lldp: bool,
    xid: bool,
    esis: bool,
    isis: bool,
    mpls: bool,
    nsh: bool,
    ppp: bool,
    erspan: bool,
    cmd: bool,
    gre: bool,
    icmp: bool,
    esp: bool,
    ah: bool,
    igmp: bool,
    pim: bool,
    ospf: bool,
    sctp: bool,
    dhcp: bool,
    vxlan: bool,
    geneve: bool,
    gtp: bool,
}

struct FragEntry {
    packets: Vec<Packet>,
    secs: i64,
    have_no_flags: bool,
    seq: u64,
}

/// Arkime 7 (dev7 packet.c) fragment key: 4|src|dst|id (ip4) or 6|src|dst|id (ip6).
pub const FRAG7_KEY_LEN: usize = 37;
/// dev7: same as the BSD stacks
const FRAG7_MAX_PER_DATAGRAM: usize = 128;

#[derive(Default, Debug, Clone)]
pub struct DecodeStats {
    pub counts: [u64; 11],
    pub dropped_frags: u64,
    /// Packets not handed on to session processing, by final `Rc` (fragments excluded).
    pub discards: [u64; 11],
    /// Packets handed on to session processing (reassembled datagrams count once).
    pub emitted: u64,
}

pub struct Decoder {
    cfg: Arc<Config>,
    en: Enabled,
    frags: HashMap<[u8; 10], FragEntry>,
    frag_lru: BTreeMap<u64, [u8; 10]>,
    frag_seq: u64,
    /// Arkime 7 profile: ip4 and ip6 datagrams (dev7 reassembly rules), LRU, packets held.
    frags7: HashMap<[u8; FRAG7_KEY_LEN], FragEntry>,
    frag7_lru: BTreeMap<u64, [u8; FRAG7_KEY_LEN]>,
    frags7_packets: u64,
    /// ip6: offset in the packet of the next header byte that points at the fragment header.
    frag_nxt_pos: Option<usize>,
    pub stats: DecodeStats,
    /// `enablePacketDedup` (src/dedup.rs).
    pub dedup: Option<crate::dedup::Dedup>,
}

impl Decoder {
    pub fn new(cfg: Arc<Config>) -> Decoder {
        let e = |n: &str| cfg.parser_enabled(n);
        let en = Enabled {
            arp: e("arp"),
            lldp: e("lldp"),
            xid: e("xid"),
            esis: e("esis"),
            isis: e("isis"),
            mpls: e("mpls"),
            nsh: e("nsh"),
            ppp: e("ppp"),
            erspan: e("erspan"),
            cmd: e("ciscometadata"),
            gre: e("gre"),
            icmp: e("icmp"),
            esp: e("esp") && cfg.track_esp,
            ah: e("ah"),
            igmp: e("igmp"),
            pim: e("pim"),
            ospf: e("ospf"),
            sctp: e("sctp"),
            dhcp: e("dhcp"),
            vxlan: e("vxlan"),
            geneve: e("geneve"),
            gtp: e("gtp"),
        };
        let dedup = crate::dedup::Dedup::from_config(&cfg);
        Decoder {
            cfg,
            en,
            frags: HashMap::new(),
            frag_lru: BTreeMap::new(),
            frag_seq: 0,
            frags7: HashMap::new(),
            frag7_lru: BTreeMap::new(),
            frags7_packets: 0,
            frag_nxt_pos: None,
            stats: DecodeStats::default(),
            dedup,
        }
    }

    /// `arkime_packet_batch`: decode one packet; packets ready for session processing are pushed to `out`.
    pub fn batch(&mut self, mut p: Packet, out: &mut Vec<Packet>) {
        let mut rc;
        if p.m.pktlen <= 4 {
            rc = Rc::Corrupt;
        } else {
            let len = p.m.pktlen as i32;
            rc = match p.dlt {
                DLT_NULL => {
                    if p.at(0) == 30 {
                        self.ip6(&mut p, 4, len - 4)
                    } else {
                        self.ip4(&mut p, 4, len - 4)
                    }
                }
                DLT_EN10MB => self.ether(&mut p, 0, len),
                DLT_RAW | 14 | 101 => {
                    if p.at(0) & 0xf0 == 0x60 {
                        self.ip6(&mut p, 0, len)
                    } else {
                        self.ip4(&mut p, 0, len)
                    }
                }
                DLT_FRELAY => self.frame_relay(&mut p, 0, len),
                DLT_LINUX_SLL => {
                    if p.at(0) == 0 && p.at(1) <= 4 {
                        self.sll(&mut p, 0, len)
                    } else {
                        self.ip4(&mut p, 0, len)
                    }
                }
                DLT_LINUX_SLL2 => self.sll2(&mut p, 0, len),
                DLT_IEEE802_11_RADIO => self.radiotap(&mut p, 0, len),
                DLT_IPV4 => self.ip4(&mut p, 0, len),
                DLT_IPV6 => self.ip6(&mut p, 0, len),
                DLT_NFLOG => self.nflog(&mut p, 0, len),
                DLT_ETHERNET_MPACKET => self.mpacket(&mut p, 0, len),
                _ => Rc::Corrupt,
            };
            if rc == Rc::DoProcess && p.m.mprotocol == MProto::None {
                rc = Rc::Corrupt;
            }
        }
        if rc == Rc::Frag {
            self.stats.counts[Rc::DontProcessOrFree as usize] += 1;
            let nxt = self.frag_nxt_pos.take();
            if crate::config::arkime7() {
                self.frags7(p, nxt, out);
            } else {
                self.frags4(p, out);
            }
            return;
        }
        if rc == Rc::Corrupt && self.cfg.corrupt_save_pcap && p.m.pktlen as u32 >= p.m.ether_offset as u32 + 14 {
            self.stats.counts[Rc::Corrupt as usize] += 1;
            p.m.tunnel_depth = 0;
            let len = p.m.pktlen as i32;
            rc = self.run_ethernet_cb(&mut p, 0, len, ETHERTYPE_CORRUPT);
            if rc != Rc::DoProcess {
                self.stats.discards[rc as usize] += 1;
                return;
            }
        } else {
            self.stats.counts[rc as usize] += 1;
            if rc != Rc::DoProcess {
                self.stats.discards[rc as usize] += 1;
                return;
            }
        }
        self.stats.emitted += 1;
        out.push(p);
    }

    /// IPv4 fragments still waiting for reassembly.
    pub fn frags_pending(&self) -> u64 {
        self.frags.values().map(|e| e.packets.len() as u64).sum::<u64>() + self.frags7_packets
    }

    fn frag7_remove(&mut self, key: &[u8; FRAG7_KEY_LEN]) -> Option<FragEntry> {
        let e = self.frags7.remove(key)?;
        self.frag7_lru.remove(&e.seq);
        self.frags7_packets -= e.packets.len() as u64;
        Some(e)
    }

    fn frag7_oldest(&self) -> Option<[u8; FRAG7_KEY_LEN]> {
        self.frag7_lru.iter().next().map(|(_, k)| *k)
    }

    /// dev7 arkime_packet_frags: expire, bound the packets held, then reassemble.
    fn frags7(&mut self, packet: Packet, nxt_pos: Option<usize>, out: &mut Vec<Packet>) {
        while let Some(k) = self.frag7_oldest() {
            if self.frags7[&k].secs + (self.cfg.frags_timeout as i64) < packet.ts_sec {
                self.stats.dropped_frags += 1;
                self.frag7_remove(&k);
            } else {
                break;
            }
        }
        // bound the memory many tiny fragments can hold, oldest datagrams go first
        while self.frags7_packets >= self.cfg.max_frags as u64 * 5
            && let Some(k) = self.frag7_oldest()
        {
            self.stats.dropped_frags += 1;
            self.frag7_remove(&k);
        }
        if let Some(p) = self.frags7_process(packet, nxt_pos) {
            self.batch(p, out);
        }
    }

    /// dev7 arkime_packet_frag_info: offset in 8 byte units and the more fragments flag.
    fn frag7_info(p: &Packet, v6: bool) -> (u16, bool) {
        if v6 {
            let o = p.be16(p.m.payload_offset as usize - 8 + 2);
            (o >> 3, o & 1 != 0)
        } else {
            let o = p.be16(p.m.ip_offset as usize + 6);
            (o & 0x1fff, o & 0x2000 != 0)
        }
    }

    /// dev7 arkime_packet_frags_process: overlapping ip6 fragments (RFC 5722) and ip4 ones whose bytes
    /// differ drop the datagram, an exact duplicate is ignored.
    fn frags7_process(&mut self, packet: Packet, nxt_pos: Option<usize>) -> Option<Packet> {
        let v6 = nxt_pos.is_some();
        let ipo = packet.m.ip_offset as usize;
        let mut key = [0u8; FRAG7_KEY_LEN];
        if v6 {
            key[0] = 6;
            key[1..33].copy_from_slice(&packet.bytes(ipo + 8, 32));
            key[33..37].copy_from_slice(&packet.bytes(packet.m.payload_offset as usize - 4, 4));
        } else {
            key[0] = 4;
            key[1..9].copy_from_slice(&packet.bytes(ipo + 12, 8));
            key[9..11].copy_from_slice(&packet.bytes(ipo + 4, 2));
        }
        let (ip_off, more) = Self::frag7_info(&packet, v6);
        self.frag_seq += 1;
        let seq = self.frag_seq;
        #[allow(clippy::map_entry)] // the new entry is built from `packet`, which the else branch also needs
        if !self.frags7.contains_key(&key) {
            let secs = packet.ts_sec;
            self.frags7.insert(key, FragEntry { packets: vec![packet], secs, have_no_flags: !more, seq });
            self.frag7_lru.insert(seq, key);
            self.frags7_packets += 1;
            if self.frags7.len() as u32 > self.cfg.max_frags {
                self.stats.dropped_frags += 1;
                if let Some(k) = self.frag7_oldest() {
                    self.frag7_remove(&k);
                }
            }
            return None;
        }
        {
            let e = self.frags7.get_mut(&key).unwrap();
            self.frag7_lru.remove(&e.seq);
            e.seq = seq;
            self.frag7_lru.insert(seq, key);
        }
        let plen = packet.m.payload_len as usize;
        let start = ip_off as usize * 8;
        let end = start + plen;
        let pay = |p: &Packet| p.bytes(p.m.payload_offset as usize, p.m.payload_len as usize);
        let mine = pay(&packet);
        let mut drop_all = false;
        for fp in &self.frags7[&key].packets {
            let (fo, _) = Self::frag7_info(fp, v6);
            let fstart = fo as usize * 8;
            let flen = fp.m.payload_len as usize;
            if start >= fstart + flen || fstart >= end {
                continue;
            }
            let theirs = pay(fp);
            // an exact duplicate is a retransmit, it doesn't count against the datagram
            if start == fstart && plen == flen && mine == theirs {
                return None;
            }
            let ostart = start.max(fstart);
            let olen = end.min(fstart + flen) - ostart;
            if v6 || mine[ostart - start..ostart - start + olen] != theirs[ostart - fstart..ostart - fstart + olen] {
                drop_all = true;
                break;
            }
        }
        if drop_all {
            self.stats.dropped_frags += 1;
            self.frag7_remove(&key);
            return None;
        }
        let e = self.frags7.get_mut(&key).unwrap();
        if !more {
            e.have_no_flags = true;
        }
        let mut ins = 0;
        for i in (0..e.packets.len()).rev() {
            if ip_off >= Self::frag7_info(&e.packets[i], v6).0 {
                ins = i + 1;
                break;
            }
        }
        e.packets.insert(ins, packet);
        self.frags7_packets += 1;
        let my_idx = ins;
        if e.packets.len() > FRAG7_MAX_PER_DATAGRAM {
            self.stats.dropped_frags += 1;
            self.frag7_remove(&key);
            return None;
        }
        if !e.have_no_flags {
            return None;
        }
        // any overlaps left have the same bytes, only a gap is a hole
        let (mut off, mut payload_len) = (0u32, 0u32);
        for fp in &e.packets {
            let fo = Self::frag7_info(fp, v6).0 as u32;
            if fo > off {
                return None;
            }
            off = off.max(fo + fp.m.payload_len as u32 / 8);
            payload_len = payload_len.max(fo * 8 + fp.m.payload_len as u32);
        }
        let cur = &e.packets[my_idx];
        // the ip6 fragment header isn't part of the reassembled packet
        let hdr_len = if v6 { cur.m.payload_offset as u32 - 8 } else { cur.m.payload_offset as u32 };
        if payload_len + hdr_len > 0xffff {
            self.stats.dropped_frags += 1;
            self.frag7_remove(&key);
            return None;
        }
        let e = self.frag7_remove(&key).unwrap();
        let mut packet = e.packets[my_idx].clone();
        let total = (hdr_len + payload_len) as usize;
        let mut pkt = vec![0u8; total];
        pkt[..hdr_len as usize].copy_from_slice(&packet.bytes(0, hdr_len as usize));
        if let Some(np) = nxt_pos {
            let plen6 = (hdr_len as usize - ipo - 40 + payload_len as usize) as u16;
            pkt[ipo + 4..ipo + 6].copy_from_slice(&plen6.to_be_bytes());
            // the upper layer protocol comes from the first fragment's fragment header (RFC 8200)
            let first = &e.packets[0];
            if np < pkt.len() {
                pkt[np] = first.at(first.m.payload_offset as usize - 8);
            }
        } else {
            let hl = (packet.at(ipo) & 0x0f) as u32 * 4;
            pkt[ipo + 2..ipo + 4].copy_from_slice(&((payload_len + hl) as u16).to_be_bytes());
            pkt[ipo + 6] = 0;
            pkt[ipo + 7] = 0;
        }
        for fp in &e.packets {
            let fo = Self::frag7_info(fp, v6).0 as usize;
            let dst = hdr_len as usize + fo * 8;
            let n = fp.m.payload_len as usize;
            if dst + n <= total {
                pkt[dst..dst + n].copy_from_slice(&pay(fp));
            }
        }
        packet.m.pktlen = total as u16;
        packet.buf = pkt;
        packet.m.wasfrag = true;
        packet.m.payload_offset = hdr_len as u16;
        packet.m.payload_len = payload_len as u16;
        Some(packet)
    }

    fn frag_remove(&mut self, key: &[u8; 10]) -> Option<FragEntry> {
        let e = self.frags.remove(key)?;
        self.frag_lru.remove(&e.seq);
        Some(e)
    }

    fn frags4(&mut self, packet: Packet, out: &mut Vec<Packet>) {
        // Remove expired entries
        while let Some((_, k)) = self.frag_lru.iter().next().map(|(s, k)| (*s, *k)) {
            let secs = self.frags[&k].secs;
            if secs + (self.cfg.frags_timeout as i64) < packet.ts_sec {
                self.stats.dropped_frags += 1;
                self.frag_remove(&k);
            } else {
                break;
            }
        }
        if let Some(p) = self.frags_process(packet) {
            self.batch(p, out);
        }
    }

    fn frags_process(&mut self, packet: Packet) -> Option<Packet> {
        let ipo = packet.m.ip_offset as usize;
        let mut key = [0u8; 10];
        key[..8].copy_from_slice(&packet.bytes(ipo + 12, 8));
        key[8] = packet.at(ipo + 4);
        key[9] = packet.at(ipo + 5);
        let off_raw = packet.be16(ipo + 6);
        let ip_flags = off_raw & !0x1fff;
        let ip_off = off_raw & 0x1fff;
        let mf = ip_flags & 0x2000 != 0;

        self.frag_seq += 1;
        let seq = self.frag_seq;
        #[allow(clippy::map_entry)] // the new entry is built from `packet`, which the else branch also needs
        if !self.frags.contains_key(&key) {
            let e = FragEntry { packets: vec![packet], secs: 0, have_no_flags: !mf, seq };
            let secs = e.packets[0].ts_sec;
            self.frags.insert(key, FragEntry { secs, ..e });
            self.frag_lru.insert(seq, key);
            if self.frags.len() as u32 > self.cfg.max_frags {
                self.stats.dropped_frags += 1;
                if let Some((_, k)) = self.frag_lru.iter().next().map(|(s, k)| (*s, *k)) {
                    self.frag_remove(&k);
                }
            }
            return None;
        }
        // move to tail of LRU
        {
            let e = self.frags.get_mut(&key).unwrap();
            self.frag_lru.remove(&e.seq);
            e.seq = seq;
            self.frag_lru.insert(seq, key);
        }
        let e = self.frags.get_mut(&key).unwrap();
        if !mf {
            e.have_no_flags = true;
        }
        let fip_off = |p: &Packet| p.be16(p.m.ip_offset as usize + 6) & 0x1fff;
        // insert sorted by offset (search from tail)
        let mut ins = 0;
        for i in (0..e.packets.len()).rev() {
            if ip_off >= fip_off(&e.packets[i]) {
                ins = i + 1;
                break;
            }
        }
        e.packets.insert(ins, packet);
        let my_idx = ins;
        if e.packets.len() > 50 {
            self.stats.dropped_frags += 1;
            self.frag_remove(&key);
            return None;
        }
        if !e.have_no_flags {
            return None;
        }
        let mut off: u32 = 0;
        let mut payload_len: u32 = 0;
        let mut complete = true;
        for fp in &e.packets {
            let fo = fip_off(fp) as u32;
            if fo != off {
                complete = false;
                break;
            }
            off += fp.m.payload_len as u32 / 8;
            payload_len = payload_len.max(fo * 8 + fp.m.payload_len as u32);
        }
        if !complete {
            return None;
        }
        let cur = &e.packets[my_idx];
        let poff = cur.m.payload_offset as u32;
        if payload_len + poff > 0xffff {
            self.stats.dropped_frags += 1;
            self.frag_remove(&key);
            return None;
        }
        let mut e = self.frag_remove(&key).unwrap();
        let mut packet = e.packets.remove(my_idx);
        let total = (poff + payload_len) as usize;
        let mut pkt = vec![0u8; total];
        for (i, b) in pkt.iter_mut().enumerate().take(poff as usize) {
            *b = packet.at(i);
        }
        let ipo = packet.m.ip_offset as usize;
        let hl = (packet.at(ipo) & 0x0f) as u32 * 4;
        let new_len = (payload_len + hl) as u16;
        if ipo + 8 <= pkt.len() {
            pkt[ipo + 2..ipo + 4].copy_from_slice(&new_len.to_be_bytes());
            pkt[ipo + 6] = 0;
            pkt[ipo + 7] = 0;
        }
        // copy payloads (including this packet's)
        e.packets.insert(my_idx, packet.clone());
        for fp in &e.packets {
            let fo = fip_off(fp) as usize;
            let dst = poff as usize + fo * 8;
            let n = fp.m.payload_len as usize;
            if dst + n <= total {
                let src = fp.m.payload_offset as usize;
                for k in 0..n {
                    pkt[dst + k] = fp.at(src + k);
                }
            }
        }
        packet.m.pktlen = total as u16;
        packet.buf = pkt;
        packet.m.wasfrag = true;
        packet.m.payload_len = payload_len as u16;
        Some(packet)
    }

    pub fn run_ethernet_cb(&mut self, p: &mut Packet, off: usize, len: i32, mut t: u16) -> Rc {
        p.m.tunnel_depth += 1;
        if p.m.tunnel_depth > MAX_TUNNEL_DEPTH {
            return Rc::Corrupt;
        }
        let (mut off, mut len) = (off, len);
        if t == ETHERTYPE_DETECT {
            if len < 2 {
                return Rc::Corrupt;
            }
            t = p.be16(off);
            off += 2;
            len -= 2;
        }
        if let Some(h) = PACKET_HOOKS.get()
            && h.ether[t as usize]
        {
            return (h.run)(self, p, off, len, false, t);
        }
        let en = &self.en;
        match t {
            ETHERTYPE_ETHER | ETHERTYPE_TEB => return self.ether(p, off, len),
            ETHERTYPE_RAWFR => return self.frame_relay(p, off, len),
            ETHERTYPE_IP => return self.ip4(p, off, len),
            ETHERTYPE_IPV6 => return self.ip6(p, off, len),
            ETHERTYPE_CORRUPT => return self.corrupt_enqueue(p),
            ETHERTYPE_UNKNOWN => return self.unknown_ether_enqueue(p, off, len),
            ETHERTYPE_XID if en.xid => return self.simple_enqueue(p, off, len, MProto::Xid, 3),
            0x0806 if en.arp => return self.arp_enqueue(p, off, len),
            0x88cc if en.lldp => return self.simple_enqueue(p, off, len, MProto::Lldp, 0),
            0x890D if en.esis => return self.simple_enqueue(p, off, len, MProto::Esis, 0),
            0x83 if en.isis => return self.simple_enqueue(p, off, len, MProto::Isis, 0),
            ETHERTYPE_MPLS if en.mpls => return self.mpls(p, off, len),
            ETHERTYPE_NSH if en.nsh => return self.nsh(p, off, len),
            0x880b if en.ppp => return self.pptp_ppp(p, off, len),
            0x8864 if en.ppp => return self.pppoe(p, off, len),
            0x88be if en.erspan => return self.erspan(p, off, len),
            0x22eb if en.erspan => return self.erspan3(p, off, len),
            0x8909 if en.cmd => {
                if len < 8 {
                    return Rc::Corrupt;
                }
                return self.run_ethernet_cb(p, off + 6, len - 6, ETHERTYPE_DETECT);
            }
            _ => {}
        }
        if self.cfg.ether_save(t) {
            return self.unknown_ether_enqueue(p, off, len);
        }
        Rc::UnknownEther
    }

    fn has_ip_cb(&self, t: u16) -> bool {
        let en = &self.en;
        match t {
            1 | 58 => en.icmp,
            2 => en.igmp,
            47 => en.gre,
            50 => en.esp,
            51 => en.ah,
            89 => en.ospf,
            103 => en.pim,
            132 => en.sctp,
            255 => true,
            _ => false,
        }
    }

    fn call_ip_cb(&mut self, p: &mut Packet, off: usize, len: i32, t: u16) -> Rc {
        match t {
            1 => self.icmp_enqueue(p, false),
            58 => self.icmp_enqueue(p, true),
            2 => self.simple_enqueue(p, off, len, MProto::Igmp, 0),
            103 => self.simple_enqueue(p, off, len, MProto::Pim, 0),
            89 => self.simple_enqueue(p, off, len, MProto::Ospf, 0),
            47 => self.gre(p, off, len),
            50 => {
                p.m.mprotocol = MProto::Esp;
                Rc::DoProcess
            }
            51 => {
                if len < 2 {
                    return Rc::Corrupt;
                }
                let hlen = (p.at(off + 1) as i32 + 2) * 4;
                if hlen >= len {
                    return Rc::Corrupt;
                }
                let nt = p.at(off) as u16;
                if crate::config::arkime7() {
                    p.m.tunnel2 |= crate::packet::TUNNEL2_AH;
                }
                self.run_ip_cb(p, off + hlen as usize, len - hlen, nt)
            }
            132 => {
                if (p.m.payload_len as i32) < 12 {
                    return Rc::Corrupt;
                }
                p.m.mprotocol = MProto::Sctp;
                Rc::DoProcess
            }
            _ => self.unknown_ip_enqueue(p, off, len),
        }
    }

    pub fn run_ip_cb(&mut self, p: &mut Packet, off: usize, len: i32, t: u16) -> Rc {
        p.m.tunnel_depth += 1;
        if p.m.tunnel_depth > MAX_TUNNEL_DEPTH {
            return Rc::Corrupt;
        }
        if t >= 256 {
            return Rc::Corrupt;
        }
        if let Some(h) = PACKET_HOOKS.get()
            && h.ip[t as usize]
        {
            return (h.run)(self, p, off, len, true, t);
        }
        if self.has_ip_cb(t) && t != IPPROTO_UNKNOWN {
            if t != 47 || !self.cfg.ip_save(47) {
                return self.call_ip_cb(p, off, len, t);
            }
            let saved = p.m;
            let rc = self.call_ip_cb(p, off, len, t);
            if !decap_failed(rc) || (rc == Rc::Corrupt && self.cfg.corrupt_save_pcap) {
                return rc;
            }
            p.m = saved;
            p.m.tunnel |= TUNNEL_GRE;
            return self.unknown_ip_enqueue(p, off, len);
        }
        if self.cfg.ip_save(t) {
            return self.unknown_ip_enqueue(p, off, len);
        }
        Rc::UnknownIp
    }

    /// `config.enablePacketDedup && arkime_dedup_should_drop(packet, headerLen)`.
    fn is_dup(&mut self, p: &Packet, ip_off: usize, header_len: usize) -> bool {
        match &mut self.dedup {
            Some(d) => d.should_drop(&p.buf, ip_off, header_len, p.ts_sec, p.m.vlan, p.m.vni),
            None => false,
        }
    }

    fn ip4(&mut self, p: &mut Packet, off: usize, mut len: i32) -> Rc {
        p.m.tunnel_depth += 1;
        if p.m.tunnel_depth > MAX_TUNNEL_DEPTH {
            return Rc::Corrupt;
        }
        if len < 20 {
            return Rc::Corrupt;
        }
        if p.at(off) >> 4 != 4 {
            return Rc::Corrupt;
        }
        let ip_len = p.be16(off + 2) as i32;
        if len < ip_len {
            return Rc::Corrupt;
        }
        let ip_hdr_len = 4 * (p.at(off) & 0x0f) as i32;
        if ip_hdr_len < 20 || len < ip_hdr_len || ip_len < ip_hdr_len {
            return Rc::Corrupt;
        }
        if self.cfg.trim_ethernet_padding && p.m.ip_offset == 0 && len > ip_len {
            let trim = len - ip_len;
            if p.m.pktlen as i32 > trim {
                p.m.pktlen -= trim as u16;
                len = ip_len;
            }
        }
        if crate::ipconf::has_packet_drops() {
            let a = crate::iptrie::v4mapped([p.at(off + 12), p.at(off + 13), p.at(off + 14), p.at(off + 15)]);
            let b = crate::iptrie::v4mapped([p.at(off + 16), p.at(off + 17), p.at(off + 18), p.at(off + 19)]);
            if crate::ipconf::packet_drop(&a, &b) {
                return Rc::IpDropped;
            }
        }
        if off >= 2048 {
            return Rc::Corrupt;
        }
        p.m.outerv6 = p.m.v6;
        p.m.v6 = false;
        p.m.outer_ip_offset = p.m.ip_offset;
        p.m.ip_offset = off as u16;
        p.m.payload_offset = (off as i32 + ip_hdr_len) as u16;
        p.m.payload_len = (ip_len - ip_hdr_len) as u16;
        let offr = p.be16(off + 6);
        let mf = offr & 0x2000 != 0;
        let ip_off = offr & 0x1fff;
        if !self.cfg.disable_ip4_defrag && (mf || ip_off > 0) {
            return Rc::Frag;
        }
        p.m.mprotocol = MProto::None;
        let proto = p.at(off + 9);
        p.m.ip_protocol = proto;
        let hoff = off + ip_hdr_len as usize;
        match proto {
            4 => return self.ip4(p, hoff, len - ip_hdr_len),
            6 => {
                if len < ip_hdr_len + 20 {
                    return Rc::Corrupt;
                }
                let th_off = (p.at(hoff + 12) >> 4) as i32;
                if th_off < 5 || ip_hdr_len + 4 * th_off > len {
                    return Rc::Corrupt;
                }
                if self.is_dup(p, off, ip_hdr_len as usize + 20) {
                    return Rc::DuplicateDropped;
                }
                p.m.mprotocol = MProto::Tcp;
            }
            17 => {
                if len < ip_hdr_len + 8 {
                    return Rc::Corrupt;
                }
                let ulen = p.be16(hoff + 4) as i32;
                if ulen < 8 || ulen > ip_len - ip_hdr_len {
                    return Rc::Corrupt;
                }
                let dport = p.be16(hoff + 2);
                if len > ip_hdr_len + 8 + 8 && self.has_udp_cb(dport) {
                    let cb_len = ulen.min(len - ip_hdr_len) - 8;
                    let saved = p.m;
                    let rc = self.call_udp_cb(p, hoff + 8, cb_len, dport);
                    if !decap_failed(rc) {
                        return rc;
                    }
                    p.m = saved;
                }
                // Up to 12 bytes of UDP payload are part of the dedup key.
                let extra = 12.min(ulen.min(len - ip_hdr_len) - 8);
                if self.is_dup(p, off, (ip_hdr_len + 8 + extra) as usize) {
                    return Rc::DuplicateDropped;
                }
                p.m.mprotocol = MProto::Udp;
            }
            41 => return self.ip6(p, hoff, len - ip_hdr_len),
            _ => return self.run_ip_cb(p, hoff, len - ip_hdr_len, proto as u16),
        }
        Rc::DoProcess
    }

    fn ip6(&mut self, p: &mut Packet, off: usize, mut len: i32) -> Rc {
        p.m.tunnel_depth += 1;
        if p.m.tunnel_depth > MAX_TUNNEL_DEPTH {
            return Rc::Corrupt;
        }
        if len < 40 {
            return Rc::Corrupt;
        }
        if off >= 2048 {
            return Rc::Corrupt;
        }
        let ip_len = p.be16(off + 4) as i32;
        if len < ip_len + 40 {
            return Rc::Corrupt;
        }
        if p.at(off) & 0xf0 != 0x60 {
            return Rc::Corrupt;
        }
        if self.cfg.trim_ethernet_padding && p.m.ip_offset == 0 && ip_len > 0 && len > ip_len + 40 {
            let trim = len - (ip_len + 40);
            if p.m.pktlen as i32 > trim {
                p.m.pktlen -= trim as u16;
                len = ip_len + 40;
            }
        }
        if crate::ipconf::has_packet_drops() {
            let mut a = [0u8; 16];
            let mut b = [0u8; 16];
            for k in 0..16 {
                a[k] = p.at(off + 8 + k);
                b[k] = p.at(off + 24 + k);
            }
            if crate::ipconf::packet_drop(&a, &b) {
                return Rc::IpDropped;
            }
        }
        let mut ip_hdr_len: i32 = 40;
        p.m.outerv6 = p.m.v6;
        p.m.v6 = true;
        p.m.outer_ip_offset = p.m.ip_offset;
        p.m.ip_offset = off as u16;
        p.m.payload_offset = (off as i32 + ip_hdr_len) as u16;
        p.m.payload_len = (ip_len + 40 - ip_hdr_len) as u16;
        if (p.m.pktlen as i32) < p.m.payload_offset as i32 + p.m.payload_len as i32 {
            return Rc::Corrupt;
        }
        p.m.mprotocol = MProto::None;
        let mut nxt = p.at(off + 6) as i32;
        // offset from the ip6 header of the next header byte naming `nxt`
        let mut nxt_pos: usize = 6;
        let mut ext = 0;
        loop {
            p.m.ip_protocol = nxt as u8;
            match nxt {
                0 | 60 | 43 => {
                    ext += 1;
                    if ext > 16 {
                        return Rc::Corrupt;
                    }
                    if len < ip_hdr_len + 2 {
                        return Rc::Corrupt;
                    }
                    let ext_len = (p.at(off + ip_hdr_len as usize + 1) as i32 + 1) << 3;
                    let new_hdr = ip_hdr_len + ext_len;
                    if new_hdr > ip_len + 40 || new_hdr > len {
                        return Rc::Corrupt;
                    }
                    nxt = p.at(off + ip_hdr_len as usize) as i32;
                    nxt_pos = ip_hdr_len as usize;
                    ip_hdr_len = new_hdr;
                    p.m.payload_offset = (off as i32 + ip_hdr_len) as u16;
                    p.m.payload_len = (ip_len + 40 - ip_hdr_len) as u16;
                    if (p.m.pktlen as i32) < p.m.payload_offset as i32 + p.m.payload_len as i32 {
                        return Rc::Corrupt;
                    }
                }
                44 if crate::config::arkime7() => {
                    // dev7: ip6 fragments are reassembled
                    ext += 1;
                    if ext > 16 || len < ip_hdr_len + 8 || ip_hdr_len + 8 > ip_len + 40 {
                        return Rc::Corrupt;
                    }
                    let fh = off + ip_hdr_len as usize;
                    let off_flags = p.be16(fh + 2);
                    let frag_nxt_pos = off + nxt_pos;
                    nxt = p.at(fh) as i32;
                    nxt_pos = ip_hdr_len as usize;
                    ip_hdr_len += 8;
                    p.m.payload_offset = (off as i32 + ip_hdr_len) as u16;
                    p.m.payload_len = (ip_len + 40 - ip_hdr_len) as u16;
                    if (p.m.pktlen as i32) < p.m.payload_offset as i32 + p.m.payload_len as i32 {
                        return Rc::Corrupt;
                    }
                    // an atomic fragment (offset 0, no more fragments, RFC 6946) is just the inner packet
                    if off_flags & 0xfff9 != 0 {
                        if self.cfg.disable_ip6_defrag {
                            return Rc::UnknownIp;
                        }
                        self.frag_nxt_pos = Some(frag_nxt_pos);
                        return Rc::Frag;
                    }
                }
                44 => return Rc::UnknownIp,
                6 => {
                    if len < ip_hdr_len + 20 {
                        return Rc::Corrupt;
                    }
                    let th_off = (p.at(off + ip_hdr_len as usize + 12) >> 4) as i32;
                    if th_off < 5 || ip_hdr_len + 4 * th_off > len {
                        return Rc::Corrupt;
                    }
                    if self.is_dup(p, off, ip_hdr_len as usize + 20) {
                        return Rc::DuplicateDropped;
                    }
                    p.m.mprotocol = MProto::Tcp;
                    break;
                }
                17 => {
                    if len < ip_hdr_len + 8 {
                        return Rc::Corrupt;
                    }
                    let u = off + ip_hdr_len as usize;
                    let ulen = p.be16(u + 4) as i32;
                    if ulen < 8 || ulen > ip_len + 40 - ip_hdr_len {
                        return Rc::Corrupt;
                    }
                    let dport = p.be16(u + 2);
                    if len > ip_hdr_len + 8 + 8 && self.has_udp_cb(dport) {
                        let cb_len = ulen.min(len - ip_hdr_len) - 8;
                        let saved = p.m;
                        let rc = self.call_udp_cb(p, u + 8, cb_len, dport);
                        if !decap_failed(rc) {
                            return rc;
                        }
                        p.m = saved;
                    }
                    let extra = 12.min(ulen.min(len - ip_hdr_len) - 8);
                    if self.is_dup(p, off, (ip_hdr_len + 8 + extra) as usize) {
                        return Rc::DuplicateDropped;
                    }
                    p.m.mprotocol = MProto::Udp;
                    break;
                }
                4 => return self.ip4(p, off + ip_hdr_len as usize, len - ip_hdr_len),
                41 => return self.ip6(p, off + ip_hdr_len as usize, len - ip_hdr_len),
                _ => return self.run_ip_cb(p, off + ip_hdr_len as usize, len - ip_hdr_len, nxt as u16),
            }
            if ip_hdr_len > len {
                return Rc::Corrupt;
            }
        }
        Rc::DoProcess
    }

    fn frame_relay(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 4 {
            return Rc::Corrupt;
        }
        let t = p.be16(off + 2);
        if t == 0x03cc {
            return self.ip4(p, off + 4, len - 4);
        }
        self.run_ethernet_cb(p, off + 4, len - 4, t)
    }

    fn ieee802(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 5 {
            return Rc::Corrupt;
        }
        let etherlen = p.be16(off) as i32;
        if etherlen > len - 2 {
            return Rc::Corrupt;
        }
        let control = p.at(off + 4) & 0xef;
        if control == 0xaf {
            return self.run_ethernet_cb(p, off + 2, len - 2, ETHERTYPE_XID);
        }
        if len >= 6 && p.at(off + 2) == 0xfe && p.at(off + 3) == 0xfe && p.at(off + 4) == 0x03 {
            let t = p.at(off + 5) as u16;
            return self.run_ethernet_cb(p, off + 6, len - 6, t);
        }
        Rc::Corrupt
    }

    fn ether(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 14 {
            return Rc::Corrupt;
        }
        if off >= 2048 {
            return Rc::Corrupt;
        }
        p.m.outer_ether_offset = p.m.ether_offset;
        p.m.ether_offset = off as u16;
        let mut n: i32 = 12;
        let mut depth = 0;
        while n + 2 < len {
            let et = p.be16(off + n as usize);
            if et <= 1500 {
                return self.ieee802(p, off + n as usize, len - n);
            }
            n += 2;
            match et {
                ETHERTYPE_VLAN | ETHERTYPE_QINQ => {
                    depth += 1;
                    if depth > 8 {
                        return Rc::Corrupt;
                    }
                    if p.m.vlan == 0 && n + 2 < len {
                        p.m.vlan = p.be16(off + n as usize) & 0xfff;
                        p.m.vlan_copy = true;
                    }
                    n += 2;
                }
                _ => return self.run_ethernet_cb(p, off + n as usize, len - n, et),
            }
        }
        Rc::Corrupt
    }

    fn sll(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 16 {
            return Rc::Corrupt;
        }
        let et = p.be16(off + 14);
        if et == ETHERTYPE_VLAN {
            if len < 20 {
                return Rc::Corrupt;
            }
            if p.m.vlan == 0 {
                p.m.vlan = p.be16(off + 16) & 0xfff;
                p.m.vlan_copy = true;
            }
            let t = p.be16(off + 18);
            return self.run_ethernet_cb(p, off + 20, len - 20, t);
        }
        self.run_ethernet_cb(p, off + 16, len - 16, et)
    }

    fn sll2(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 20 {
            return Rc::Corrupt;
        }
        let et = p.be16(off);
        self.run_ethernet_cb(p, off + 20, len - 20, et)
    }

    fn nflog(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        const AF_INET: u8 = 2;
        const AF_INET6: u8 = 10;
        if len < 14 || (p.at(off) != AF_INET && p.at(off) != AF_INET6) || p.at(off + 1) != 0 {
            return Rc::Corrupt;
        }
        let mut n: i32 = 4;
        while n + 4 < len {
            let o = off + n as usize;
            let length = ((p.at(o + 1) as i32) << 8) | p.at(o) as i32;
            if length < 4 || length > len - n {
                return Rc::Corrupt;
            }
            if p.at(o + 3) == 0 && p.at(o + 2) == 9 {
                if p.at(off) == AF_INET {
                    return self.ip4(p, o + 4, length - 4);
                } else {
                    return self.ip6(p, o + 4, length - 4);
                }
            }
            n += (length + 3) & 0xfffffc;
        }
        Rc::Corrupt
    }

    fn mpacket(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 14 {
            return Rc::Corrupt;
        }
        let mut o: i32 = 0;
        if p.at(off) == 0x50 {
            o = 1;
        }
        while o + 2 < len && p.at(off + o as usize) == 0x55 {
            o += 1;
        }
        match p.at(off + o as usize) {
            0xd5 | 0xe6 | 0x4c | 0x7f | 0xb3 => o += 1,
            _ => return Rc::Corrupt,
        }
        let elen = len - o - 4;
        if elen < 14 {
            return Rc::Corrupt;
        }
        p.m.ether_offset = (o as u16) & 0x7ff;
        self.ether(p, off + o as usize, elen)
    }

    fn radiotap(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if p.at(off) != 0 || len < 36 {
            return Rc::UnknownEther;
        }
        let mut hl = (p.at(off + 2) as i32) | ((p.at(off + 3) as i32) << 8);
        if hl + 24 + 8 >= len {
            return Rc::UnknownEther;
        }
        if p.at(off + hl as usize) != 8 {
            return Rc::UnknownEther;
        }
        hl += 24 + 3;
        if p.at(off + hl as usize) != 0 || p.at(off + hl as usize + 1) != 0 || p.at(off + hl as usize + 2) != 0 {
            return Rc::UnknownEther;
        }
        hl += 3;
        let et = p.be16(off + hl as usize);
        hl += 2;
        self.run_ethernet_cb(p, off + hl as usize, len - hl, et)
    }

    // ---- tunnels -------------------------------------------------------------

    fn gre(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        p.m.tunnel |= TUNNEL_GRE;
        if len < 4 {
            return Rc::Corrupt;
        }
        let fv = p.be16(off);
        let mut t = p.be16(off + 2);
        let mut pos: i64 = 4;
        let version = fv & 7;
        if version == 1 {
            pos += 4;
            if fv & 0x1000 != 0 {
                pos += 4;
            }
            if fv & 0x0080 != 0 {
                pos += 4;
            }
        } else if version == 0 {
            if fv & (0x8000 | 0x4000) != 0 {
                pos += 4;
            }
            if fv & 0x2000 != 0 {
                pos += 4;
            }
            if fv & 0x1000 != 0 {
                pos += 4;
            }
            if fv & 0x4000 != 0 {
                while pos <= len as i64 {
                    pos += 3;
                    if pos + 1 > len as i64 {
                        pos = len as i64 + 1;
                        break;
                    }
                    let tlen = p.at(off + pos as usize) as i64;
                    pos += 1;
                    if tlen == 0 {
                        break;
                    }
                    pos += tlen;
                }
            }
        } else {
            return Rc::UnknownEther;
        }
        if pos > len as i64 {
            return Rc::Corrupt;
        }
        if t == 0 {
            return Rc::UnknownEther;
        }
        if t == 0x88be && fv & 0x1000 == 0 {
            t = ETHERTYPE_ETHER;
        }
        self.run_ethernet_cb(p, off + pos as usize, len - pos as i32, t)
    }

    fn erspan(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 8 {
            return Rc::Corrupt;
        }
        if p.at(off) >> 4 != 1 {
            return Rc::UnknownEther;
        }
        p.m.vlan = p.be16(off) & 0xfff;
        if crate::config::arkime7() {
            p.m.tunnel2 |= crate::packet::TUNNEL2_ERSPAN;
        }
        self.run_ethernet_cb(p, off + 8, len - 8, ETHERTYPE_ETHER)
    }

    fn erspan3(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 12 {
            return Rc::Corrupt;
        }
        if p.at(off) >> 4 != 2 {
            return Rc::UnknownEther;
        }
        p.m.vlan = p.be16(off) & 0xfff;
        let sub = p.be16(off + 10);
        let mut pos = 12;
        if sub & 1 != 0 {
            pos += 8;
        }
        if pos > len {
            return Rc::Corrupt;
        }
        if crate::config::arkime7() {
            p.m.tunnel2 |= crate::packet::TUNNEL2_ERSPAN;
        }
        self.run_ethernet_cb(p, off + pos as usize, len - pos, ETHERTYPE_ETHER)
    }

    fn mpls(&mut self, p: &mut Packet, mut off: usize, mut len: i32) -> Rc {
        loop {
            if len < 4 + 20 {
                return Rc::Corrupt;
            }
            let s = p.at(off + 2) & 1;
            off += 4;
            len -= 4;
            if s != 0 {
                p.m.tunnel |= TUNNEL_MPLS;
                return match p.at(off) >> 4 {
                    4 => self.run_ethernet_cb(p, off, len, ETHERTYPE_IP),
                    6 => {
                        if len < 40 {
                            return Rc::Corrupt;
                        }
                        self.run_ethernet_cb(p, off, len, ETHERTYPE_IPV6)
                    }
                    _ => Rc::UnknownEther,
                };
            }
        }
    }

    fn nsh(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 4 {
            return Rc::Corrupt;
        }
        let length = (p.at(off + 1) & 0x3f) as i32 * 4;
        if length < 8 || len < length {
            return Rc::Corrupt;
        }
        let o = off + length as usize;
        let l = len - length;
        match p.at(off + 3) {
            1 => self.run_ethernet_cb(p, o, l, ETHERTYPE_IP),
            2 => self.run_ethernet_cb(p, o, l, ETHERTYPE_IPV6),
            3 => self.run_ethernet_cb(p, o, l, ETHERTYPE_ETHER),
            4 => self.run_ethernet_cb(p, o, l, ETHERTYPE_NSH),
            5 => self.run_ethernet_cb(p, o, l, ETHERTYPE_MPLS),
            _ => Rc::Corrupt,
        }
    }

    fn pppoe(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 2 || p.at(off) != 0x11 || p.at(off + 1) != 0 {
            return Rc::Corrupt;
        }
        if len < 8 {
            return Rc::Corrupt;
        }
        let plen = p.be16(off + 4) as i32;
        let t = p.be16(off + 6);
        if plen < 2 || plen > len - 6 {
            return Rc::Corrupt;
        }
        p.m.tunnel |= TUNNEL_PPPOE;
        match t {
            0x21 => self.run_ethernet_cb(p, off + 8, plen - 2, ETHERTYPE_IP),
            0x57 => self.run_ethernet_cb(p, off + 8, plen - 2, ETHERTYPE_IPV6),
            _ => Rc::UnknownEther,
        }
    }

    fn pptp_ppp(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        let mut pos: i32 = 0;
        if len < 1 {
            return Rc::Corrupt;
        }
        let mut b0 = p.at(off);
        pos += 1;
        if b0 == 0xff {
            pos += 1;
            if pos > len {
                return Rc::Corrupt;
            }
            if pos + 1 > len {
                return Rc::Corrupt;
            }
            b0 = p.at(off + pos as usize);
            pos += 1;
        }
        let proto: u16 = if b0 & 1 != 0 {
            b0 as u16
        } else {
            if pos + 1 > len {
                return Rc::Corrupt;
            }
            let b1 = p.at(off + pos as usize);
            pos += 1;
            ((b0 as u16) << 8) | b1 as u16
        };
        p.m.tunnel |= TUNNEL_PPP;
        match proto {
            0x21 => self.run_ethernet_cb(p, off + pos as usize, len - pos, ETHERTYPE_IP),
            0x57 => self.run_ethernet_cb(p, off + pos as usize, len - pos, ETHERTYPE_IPV6),
            _ => Rc::UnknownEther,
        }
    }

    fn has_udp_cb(&self, port: u16) -> bool {
        match port {
            67 | 68 | 546 | 547 => self.en.dhcp,
            4789 | 4790 => self.en.vxlan,
            6081 => self.en.geneve,
            2152 => self.en.gtp,
            _ => false,
        }
    }

    fn call_udp_cb(&mut self, p: &mut Packet, off: usize, len: i32, port: u16) -> Rc {
        match port {
            67 | 68 => self.dhcp_enqueue(p, off, len),
            546 | 547 => self.dhcpv6_enqueue(p, off, len),
            4789 => self.vxlan(p, off, len),
            4790 => self.vxlan_gpe(p, off, len),
            6081 => self.geneve(p, off, len),
            2152 => self.gtp(p, off, len),
            _ => Rc::UnknownIp,
        }
    }

    fn vxlan(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len <= 8 {
            return Rc::UnknownIp;
        }
        if p.at(off) & 0x77 != 0 || p.at(off + 1) & 0xb7 != 0 {
            return Rc::UnknownIp;
        }
        if p.at(off) & 0x08 == 0x08 {
            p.m.vni = ((p.at(off + 4) as u32) << 16) | ((p.at(off + 5) as u32) << 8) | p.at(off + 6) as u32;
        }
        p.m.tunnel |= TUNNEL_VXLAN;
        self.run_ethernet_cb(p, off + 8, len - 8, ETHERTYPE_ETHER)
    }

    fn vxlan_gpe(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len <= 8 {
            return Rc::UnknownIp;
        }
        if p.at(off) & 0xf0 != 0 || p.at(off + 1) != 0 {
            return Rc::UnknownIp;
        }
        if p.at(off) & 0x08 == 0x08 {
            p.m.vni = ((p.at(off + 4) as u32) << 16) | ((p.at(off + 5) as u32) << 8) | p.at(off + 6) as u32;
        }
        p.m.tunnel |= TUNNEL_VXLAN_GPE;
        let t = match p.at(off + 3) {
            1 => ETHERTYPE_IP,
            2 => ETHERTYPE_IPV6,
            3 => ETHERTYPE_ETHER,
            4 => ETHERTYPE_NSH,
            _ => return Rc::UnknownIp,
        };
        self.run_ethernet_cb(p, off + 8, len - 8, t)
    }

    fn geneve(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len <= 8 {
            return Rc::UnknownIp;
        }
        if p.at(off) & 0xc0 != 0 || p.at(off + 1) & 0x3f != 0 {
            return Rc::UnknownIp;
        }
        let optlen = (p.at(off) & 0x3f) as i32;
        let proto = p.be16(off + 2);
        p.m.vni = ((p.at(off + 4) as u32) << 16) | ((p.at(off + 5) as u32) << 8) | p.at(off + 6) as u32;
        let pos = 8 + optlen * 4;
        if pos > len {
            return Rc::UnknownIp;
        }
        if proto == 0 {
            return Rc::UnknownIp;
        }
        p.m.tunnel |= TUNNEL_GENEVE;
        self.run_ethernet_cb(p, off + pos as usize, len - pos, proto)
    }

    fn gtp(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len <= 12 {
            return Rc::UnknownIp;
        }
        if p.at(off) & 0xf0 != 0x30 || p.at(off + 1) != 0xff || p.be16(off + 2) as i32 != len - 8 {
            return Rc::UnknownIp;
        }
        let flags = p.at(off);
        let mut pos: i32 = 8;
        let mut next = 0u8;
        if flags & 7 != 0 {
            pos += 3;
            if pos + 1 > len {
                return Rc::UnknownIp;
            }
            next = p.at(off + pos as usize);
            pos += 1;
        }
        while next != 0 {
            if pos + 1 > len {
                return Rc::UnknownIp;
            }
            let extlen = p.at(off + pos as usize) as i32;
            pos += 1;
            if extlen == 0 {
                return Rc::UnknownIp;
            }
            pos += extlen * 4 - 2;
            if pos + 1 > len {
                return Rc::UnknownIp;
            }
            next = p.at(off + pos as usize);
            pos += 1;
        }
        if pos > len {
            return Rc::UnknownIp;
        }
        p.m.tunnel |= TUNNEL_GTP;
        let f = if pos < len { p.at(off + pos as usize) } else { 0 };
        if f & 0xf0 == 0x60 {
            return self.run_ethernet_cb(p, off + pos as usize, len - pos, ETHERTYPE_IPV6);
        }
        self.run_ethernet_cb(p, off + pos as usize, len - pos, ETHERTYPE_IP)
    }

    // ---- session-creating enqueue functions --------------------------------

    fn simple_enqueue(&mut self, p: &mut Packet, off: usize, len: i32, mp: MProto, min: i32) -> Rc {
        if len < min {
            return Rc::Corrupt;
        }
        // dev7: the layer 2 protocols need the src/dst MACs for the session id
        if matches!(mp, MProto::Lldp | MProto::Xid | MProto::Esis | MProto::Isis)
            && crate::config::arkime7()
            && (p.m.pktlen as i32) - (p.m.ether_offset as i32) < 12
        {
            return Rc::Corrupt;
        }
        p.m.payload_offset = off as u16;
        p.m.payload_len = len.max(0) as u16;
        p.m.mprotocol = mp;
        Rc::DoProcess
    }

    fn arp_enqueue(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 28 {
            return Rc::Corrupt;
        }
        let d = |i| p.at(off + i);
        if d(0) != 0 || d(1) != 1 || d(2) != 8 || d(3) != 0 || d(4) != 6 || d(5) != 4 || d(6) != 0 || d(7) < 1 || d(7) > 2 {
            return Rc::Corrupt;
        }
        self.simple_enqueue(p, off, len, MProto::Arp, 0)
    }

    fn icmp_enqueue(&mut self, p: &mut Packet, v6proto: bool) -> Rc {
        if v6proto {
            if !p.m.v6 {
                return Rc::Corrupt;
            }
            p.m.mprotocol = MProto::Icmpv6;
        } else {
            p.m.mprotocol = MProto::Icmp;
        }
        Rc::DoProcess
    }

    fn dhcp_enqueue(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        // dev7 accepts a 244 byte minimum (fixed part + cookie + 4 option bytes)
        if len < (if crate::config::arkime7() { 244 } else { 256 })
            || (p.at(off) != 1 && p.at(off) != 2)
            || p.bytes(off + 236, 4) != [0x63, 0x82, 0x53, 0x63]
        {
            return Rc::UnknownIp;
        }
        if p.at(off + 1) != 1 || p.at(off + 2) != 6 {
            return Rc::UnknownIp;
        }
        self.simple_enqueue(p, off, len, MProto::Dhcp, 0)
    }

    fn dhcpv6_enqueue(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if len < 4 || p.at(off) == 0 || p.at(off) >= 22 {
            return Rc::UnknownIp;
        }
        self.simple_enqueue(p, off, len, MProto::Dhcpv6, 0)
    }

    fn corrupt_enqueue(&mut self, p: &mut Packet) -> Rc {
        p.m.payload_offset = 0;
        p.m.payload_len = p.m.pktlen;
        let min = if p.m.v6 { 40 } else { 20 };
        if p.m.ip_offset != 0 && p.m.ip_offset as u32 + min <= p.m.pktlen as u32 {
            p.m.mprotocol = MProto::CorruptIp;
        } else {
            p.m.mprotocol = MProto::CorruptEther;
        }
        Rc::DoProcess
    }

    fn unknown_ether_enqueue(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        if (p.m.pktlen as i32) - (p.m.ether_offset as i32) < 14 {
            return Rc::Corrupt;
        }
        p.m.payload_offset = off as u16;
        p.m.payload_len = len.max(0) as u16;
        p.m.mprotocol = MProto::UnknownEther;
        Rc::DoProcess
    }

    fn unknown_ip_enqueue(&mut self, p: &mut Packet, off: usize, len: i32) -> Rc {
        p.m.payload_offset = off as u16;
        p.m.payload_len = len.max(0) as u16;
        p.m.mprotocol = MProto::UnknownIp;
        Rc::DoProcess
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec() -> Decoder {
        let cfg = Config::from_text("[default]\nsaveUnknownPackets=all;corrupt\n", "test").unwrap();
        Decoder::new(Arc::new(cfg))
    }

    fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        v.extend_from_slice(&ethertype.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn ip4(proto: u8, id: u16, frag: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0x45, 0, 0, 0, (id >> 8) as u8, id as u8, (frag >> 8) as u8, frag as u8, 64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        let l = (20 + payload.len()) as u16;
        v[2..4].copy_from_slice(&l.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn tcp() -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&1234u16.to_be_bytes());
        t[2..4].copy_from_slice(&80u16.to_be_bytes());
        t[12] = 0x50;
        t[13] = 0x02;
        t
    }

    fn run(d: &mut Decoder, buf: Vec<u8>, dlt: u32) -> Vec<Packet> {
        let mut out = Vec::new();
        d.batch(Packet::new(buf, 1, 0, 24, 0, dlt), &mut out);
        out
    }

    #[test]
    fn ether_ipv4_tcp() {
        let mut d = dec();
        let out = run(&mut d, eth(0x0800, &ip4(6, 1, 0, &tcp())), DLT_EN10MB);
        assert_eq!(out.len(), 1);
        let m = out[0].m;
        assert_eq!(m.mprotocol, MProto::Tcp);
        assert_eq!(m.ip_offset, 14);
        assert_eq!(m.payload_offset, 34);
        assert_eq!(m.payload_len, 20);
        assert_eq!(m.ip_protocol, 6);
    }

    #[test]
    fn vlan_tag() {
        let mut d = dec();
        let mut inner = vec![0x00, 0x64];
        inner.extend_from_slice(&0x0800u16.to_be_bytes());
        inner.extend_from_slice(&ip4(6, 1, 0, &tcp()));
        let out = run(&mut d, eth(0x8100, &inner), DLT_EN10MB);
        assert_eq!(out[0].m.vlan, 100);
        assert!(out[0].m.vlan_copy);
        assert_eq!(out[0].m.ip_offset, 18);
    }

    #[test]
    fn corrupt_and_unknown() {
        let mut d = dec();
        // truncated ip header -> corrupt-ether session
        let out = run(&mut d, eth(0x0800, &[0x45, 0, 0, 40]), DLT_EN10MB);
        assert_eq!(out[0].m.mprotocol, MProto::CorruptEther);
        // unknown ethertype saved
        let out = run(&mut d, eth(0x1234, &[1, 2, 3, 4]), DLT_EN10MB);
        assert_eq!(out[0].m.mprotocol, MProto::UnknownEther);
        // unknown ip protocol saved
        let out = run(&mut d, eth(0x0800, &ip4(99, 1, 0, &[1, 2, 3, 4])), DLT_EN10MB);
        assert_eq!(out[0].m.mprotocol, MProto::UnknownIp);
    }

    #[test]
    fn ipv4_defrag() {
        let mut d = dec();
        let mut payload = tcp();
        payload.extend_from_slice(&[0xaa; 12]); // 32 bytes total
        let f1 = ip4(6, 7, 0x2000, &payload[..16]);
        let f2 = ip4(6, 7, 2, &payload[16..]);
        // second fragment first
        assert!(run(&mut d, eth(0x0800, &f2), DLT_EN10MB).is_empty());
        let out = run(&mut d, eth(0x0800, &f1), DLT_EN10MB);
        assert_eq!(out.len(), 1);
        assert!(out[0].m.wasfrag);
        assert_eq!(out[0].m.mprotocol, MProto::Tcp);
        assert_eq!(out[0].m.payload_len, 32);
        assert_eq!(&out[0].buf[34 + 20..], &[0xaa; 12]);
    }

    #[test]
    fn raw_ipv6_udp() {
        let mut d = dec();
        let mut v = vec![0x60, 0, 0, 0, 0, 12, 17, 64];
        v.extend_from_slice(&[0u8; 32]);
        v.extend_from_slice(&[0, 53, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4]);
        let out = run(&mut d, v, DLT_RAW);
        assert_eq!(out[0].m.mprotocol, MProto::Udp);
        assert!(out[0].m.v6);
        assert_eq!(out[0].m.payload_offset, 40);
    }
}
