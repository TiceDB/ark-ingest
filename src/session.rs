//! Session state (capture/session.c, arkime.h ArkimeSession_t) and the field add API used by parsers.

use crate::config::{Config, SessionIdTracking};
use crate::field::{
    self, FIELD_MAX_JSON_SIZE, Field, FieldId, FieldObject, FieldRc, FieldType, FieldVal, InternKey, MAX_ELEMENT_SIZE, c_strndup, flags,
};
use crate::packet::{MProto, Packet, SesType};
use crate::parsers::ParserSlot;
use indexmap::{IndexMap, IndexSet};

pub const SESSIONID_LEN: usize = 40;

/// Arkime session id bytes: `[len, ...]`, compared by the first `len` bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; SESSIONID_LEN]);

impl SessionId {
    pub fn len(&self) -> usize {
        (self.0[0] as usize).min(SESSIONID_LEN)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..self.len()]
    }
}

impl std::fmt::Debug for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// 128-bit fingerprint of (session table, session id): the session table key, the shard selector and
/// the spill-file identity. Fixed seeds, so it is the same in every run.
pub fn session_fp(mp: MProto, id: &SessionId) -> [u64; 2] {
    // Arkime 6 keeps one session table per SesType, dev7 one per mProtocol
    let table = if crate::config::arkime7() { 0x80 | mp as u8 } else { mp.ses() as u8 };
    use std::hash::{BuildHasher, Hasher};
    let mut a = ahash::RandomState::with_seeds(0x41726b69, 0x6d65_5275, 0x7374_2121, 0x0102_0304).build_hasher();
    let mut b =
        ahash::RandomState::with_seeds(0x9e37_79b9_7f4a_7c15, 0xbf58_476d_1ce4_e5b9, 0x94d0_49bb_1331_11eb, 0x2545_f491_4f6c_dd1d).build_hasher();
    for h in [&mut a, &mut b] {
        h.write_u8(table);
        h.write(id.as_bytes());
    }
    [a.finish(), b.finish()]
}

fn tracking_bytes(cfg: &Config, vlan: u16, vni: u32) -> [u8; 3] {
    match cfg.session_id_tracking {
        SessionIdTracking::None => [0, 0, 0],
        SessionIdTracking::Vlan => {
            if let Some(v) = cfg.collapse.get(&(vlan as u32)) {
                let value = (*v as u16).wrapping_sub(1);
                return [0, value as u8, (value >> 8) as u8];
            }
            [0, vlan as u8, (vlan >> 8) as u8]
        }
        SessionIdTracking::Vni => {
            if let Some(v) = cfg.collapse.get(&vni) {
                let value = v.wrapping_sub(1);
                return [value as u8, (value >> 8) as u8, (value >> 16) as u8];
            }
            [vni as u8, (vni >> 8) as u8, (vni >> 16) as u8]
        }
    }
}

/// `arkime_session_id`: ports are the raw network-order bytes; addresses compared as host u32 (little endian).
pub fn session_id4(cfg: &Config, a1: [u8; 4], p1: [u8; 2], a2: [u8; 4], p2: [u8; 2], vlan: u16, vni: u32) -> SessionId {
    let mut b = [0u8; SESSIONID_LEN];
    b[0] = 16;
    b[1..4].copy_from_slice(&tracking_bytes(cfg, vlan, vni));
    let x1 = u32::from_le_bytes(a1);
    let x2 = u32::from_le_bytes(a2);
    let first = if x1 < x2 {
        true
    } else if x1 > x2 {
        false
    } else {
        u16::from_be_bytes(p1) < u16::from_be_bytes(p2)
    };
    let (fa, fp, sa, sp) = if first { (a1, p1, a2, p2) } else { (a2, p2, a1, p1) };
    b[4..8].copy_from_slice(&fa);
    b[8..12].copy_from_slice(&sa);
    b[12..14].copy_from_slice(&fp);
    b[14..16].copy_from_slice(&sp);
    SessionId(b)
}

pub fn session_id6(cfg: &Config, a1: [u8; 16], p1: [u8; 2], a2: [u8; 16], p2: [u8; 2], vlan: u16, vni: u32) -> SessionId {
    let mut b = [0u8; SESSIONID_LEN];
    b[0] = 40;
    b[1..4].copy_from_slice(&tracking_bytes(cfg, vlan, vni));
    let first = match a1.cmp(&a2) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => u16::from_be_bytes(p1) < u16::from_be_bytes(p2),
    };
    let (fa, fp, sa, sp) = if first { (a1, p1, a2, p2) } else { (a2, p2, a1, p1) };
    b[4..20].copy_from_slice(&fa);
    b[20..36].copy_from_slice(&sa);
    b[36..38].copy_from_slice(&fp);
    b[38..40].copy_from_slice(&sp);
    SessionId(b)
}

fn arr<const N: usize>(p: &Packet, off: usize) -> [u8; N] {
    let mut a = [0u8; N];
    for (i, x) in a.iter_mut().enumerate() {
        *x = p.at(off + i);
    }
    a
}

/// `mProtocols[m].createSessionId`
pub fn create_session_id(cfg: &Config, p: &Packet) -> SessionId {
    let m = &p.m;
    let ipo = m.ip_offset as usize;
    let po = m.payload_offset as usize;
    let ip_id = |sp: [u8; 2], dp: [u8; 2]| {
        if m.v6 {
            session_id6(cfg, arr(p, ipo + 8), sp, arr(p, ipo + 24), dp, m.vlan, m.vni)
        } else {
            session_id4(cfg, arr(p, ipo + 12), sp, arr(p, ipo + 16), dp, m.vlan, m.vni)
        }
    };
    let mut b = [0u8; SESSIONID_LEN];
    let mp = m.mprotocol as u8;
    match m.mprotocol {
        MProto::Tcp | MProto::Udp | MProto::Sctp => ip_id(arr(p, po), arr(p, po + 2)),
        MProto::Icmp | MProto::Icmpv6 | MProto::Esp | MProto::Ospf => ip_id([0, 0], [0, 0]),
        MProto::Arp => {
            b[0] = 8;
            b[1] = mp;
            let src = if p.at(po + 7) == 1 { po + 24 } else { po + 14 };
            b[2..6].copy_from_slice(&arr::<4>(p, src));
            SessionId(b)
        }
        // dev7: igmp/pim per address pair, the layer 2 ones per MAC pair
        MProto::Igmp | MProto::Pim if crate::config::arkime7() => ip_id([0, 0], [0, 0]),
        MProto::Lldp | MProto::Xid | MProto::Esis | MProto::Isis if crate::config::arkime7() => {
            b[0] = 16;
            let eo = m.ether_offset as usize;
            let avail = (m.pktlen as i32 - eo as i32).clamp(0, 12) as usize;
            for i in 0..avail {
                b[1 + i] = p.at(eo + i);
            }
            SessionId(b)
        }
        MProto::Igmp | MProto::Pim | MProto::Lldp | MProto::Xid | MProto::Esis | MProto::Isis => {
            b[0] = 4;
            b[1] = mp;
            SessionId(b)
        }
        MProto::Dhcp => {
            b[0] = 8;
            b[1] = mp;
            b[2..8].copy_from_slice(&arr::<6>(p, po + 28));
            SessionId(b)
        }
        MProto::Dhcpv6 => {
            b[0] = 8;
            b[1] = mp;
            b[2..5].copy_from_slice(&arr::<3>(p, po + 1));
            SessionId(b)
        }
        MProto::CorruptEther => {
            b[0] = 16;
            b[1] = mp;
            let eo = m.ether_offset as usize;
            let avail = m.pktlen as i32 - eo as i32;
            for i in 0..12 {
                if (i as i32) < avail {
                    b[2 + i] = p.at(eo + i);
                }
            }
            SessionId(b)
        }
        MProto::UnknownEther => {
            b[0] = 16;
            b[1] = mp;
            b[2..16].copy_from_slice(&arr::<14>(p, m.ether_offset as usize));
            SessionId(b)
        }
        MProto::CorruptIp | MProto::UnknownIp => {
            b[1] = mp;
            let proto = if m.mprotocol == MProto::UnknownIp { m.ip_protocol } else { 0 };
            if m.v6 {
                b[0] = 36;
                b[2..18].copy_from_slice(&arr::<16>(p, ipo + 8));
                b[18..34].copy_from_slice(&arr::<16>(p, ipo + 24));
                b[34] = proto;
            } else {
                b[0] = 12;
                b[2..6].copy_from_slice(&arr::<4>(p, ipo + 12));
                b[6..10].copy_from_slice(&arr::<4>(p, ipo + 16));
                b[10] = proto;
            }
            SessionId(b)
        }
        MProto::None => {
            b[0] = 4;
            SessionId(b)
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimeVal {
    pub sec: i64,
    pub usec: i64,
}

pub mod tcpflag {
    pub const SYN: usize = 0;
    pub const SYN_ACK: usize = 1;
    pub const ACK: usize = 2;
    pub const PSH: usize = 3;
    pub const FIN: usize = 4;
    pub const RST: usize = 5;
    pub const URG: usize = 6;
    pub const ECE: usize = 7;
    pub const CWR: usize = 8;
    pub const AE: usize = 9;
    pub const SRC_ZERO: usize = 10;
    pub const DST_ZERO: usize = 11;
    pub const MAX: usize = 12;
}

/// A queued out-of-order TCP segment (ArkimeTcpData_t); only the payload is kept.
#[derive(Clone, Debug)]
pub struct TcpSeg {
    pub dir: u8,
    pub seq: u32,
    pub ack: u32,
    pub data: Vec<u8>,
}

/// A `Vec` that costs one pointer while empty (allocated on first mutable use).
#[derive(Debug)]
#[allow(clippy::box_collection)] // the point: one pointer (not three words) per empty vector
pub struct LazyVec<T>(Option<Box<Vec<T>>>);

impl<T> Default for LazyVec<T> {
    fn default() -> Self {
        LazyVec(None)
    }
}

impl<T> LazyVec<T> {
    pub const fn new() -> LazyVec<T> {
        LazyVec(None)
    }
    /// Free the allocation when empty.
    pub fn shrink(&mut self) {
        if self.0.as_ref().is_some_and(|v| v.is_empty()) {
            self.0 = None;
        }
    }
}

impl<T> std::ops::Deref for LazyVec<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        match &self.0 {
            Some(v) => v,
            None => {
                // An empty Vec has no heap memory; any dangling-but-aligned pointer is a valid empty Vec,
                // so a fresh one can stand in for every T.
                const { &Vec::new() }
            }
        }
    }
}

impl<T> std::ops::DerefMut for LazyVec<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        self.0.get_or_insert_with(Default::default)
    }
}

#[derive(Default, Debug)]
pub struct TcpState {
    pub segs: LazyVec<TcpSeg>,
    pub syn_time: u32,
    pub ack_time: u32,
    pub syn_seq: [u32; 2],
    pub tcp_seq: [u32; 2],
    pub syn_ack_seq: [u32; 2],
    pub syn_isn: [u32; 2],
    pub flag_cnt: [u16; tcpflag::MAX],
    pub tcp_state: [u8; 2],
    pub src_isn_cnt: u8,
    pub syn_seen: u8,
    pub syn_ack_seen: u8,
    pub syn_validated: u8,
    pub syn_ack_validated: u8,
}

#[derive(Debug, Clone)]
pub struct SctpChunk {
    pub data: Vec<u8>,
    pub which: u32,
    pub tsn: u32,
    pub proto_id: u32,
    pub flags: u8,
}

#[derive(Default, Debug)]
pub struct SctpState {
    pub chunks: Vec<SctpChunk>,
    pub tsn: [u32; 2],
    pub init_tag: [u32; 2],
}

static SCTP_EMPTY: SctpState = SctpState { chunks: Vec::new(), tsn: [0; 2], init_tag: [0; 2] };

/// SCTP state, allocated only for SCTP sessions (one pointer otherwise).
#[derive(Default, Debug)]
pub struct SctpBox(Option<Box<SctpState>>);

impl std::ops::Deref for SctpBox {
    type Target = SctpState;
    fn deref(&self) -> &SctpState {
        self.0.as_deref().unwrap_or(&SCTP_EMPTY)
    }
}

impl std::ops::DerefMut for SctpBox {
    fn deref_mut(&mut self) -> &mut SctpState {
        self.0.get_or_insert_with(Default::default)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootId {
    None,
    Pending,
    Id(String),
}

pub const NIL: u32 = u32::MAX;

/// Up to 22 bytes inline, longer on the heap (24 bytes total).
#[derive(Clone, Debug)]
pub enum SmallBuf {
    Inline(u8, [u8; 22]),
    Heap(Box<Vec<u8>>),
}

impl Default for SmallBuf {
    fn default() -> Self {
        SmallBuf::Inline(0, [0; 22])
    }
}

impl SmallBuf {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            SmallBuf::Inline(n, b) => &b[..*n as usize],
            SmallBuf::Heap(v) => v,
        }
    }
    pub fn extend(&mut self, d: &[u8]) {
        match self {
            SmallBuf::Inline(n, b) => {
                let l = *n as usize;
                if l + d.len() <= b.len() {
                    b[l..l + d.len()].copy_from_slice(d);
                    *n += d.len() as u8;
                } else {
                    let mut v = Vec::with_capacity((l + d.len()).max(64));
                    v.extend_from_slice(&b[..l]);
                    v.extend_from_slice(d);
                    *self = SmallBuf::Heap(Box::new(v));
                }
            }
            SmallBuf::Heap(v) => v.extend_from_slice(d),
        }
    }
    pub fn clear(&mut self) {
        *self = SmallBuf::default();
    }
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
}

/// Packet positions of a session (Arkime `filePosArray`, `fileLenArray`, `fileNumArray`), stored as
/// zigzag-varint deltas: per entry the position (file markers are `-fileNum`) and, when packet
/// lengths are recorded, the length.
#[derive(Clone, Debug, Default)]
pub struct PosBuf {
    last: i64,
    buf: SmallBuf,
}

fn put_varint(out: &mut [u8; 10], mut v: u64) -> usize {
    let mut n = 0;
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out[n] = b;
            return n + 1;
        }
        out[n] = b | 0x80;
        n += 1;
    }
}

fn get_varint(d: &[u8], i: &mut usize) -> u64 {
    let mut v = 0u64;
    let mut shift = 0;
    while *i < d.len() {
        let b = d[*i];
        *i += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    v
}

impl PosBuf {
    /// Append one entry (`len` only when packet lengths are recorded).
    pub fn push(&mut self, pos: i64, len: Option<u16>) {
        let mut tmp = [0u8; 10];
        let d = pos.wrapping_sub(self.last);
        let z = ((d << 1) ^ (d >> 63)) as u64;
        let n = put_varint(&mut tmp, z);
        self.buf.extend(&tmp[..n]);
        if let Some(l) = len {
            let n = put_varint(&mut tmp, l as u64);
            self.buf.extend(&tmp[..n]);
        }
        self.last = pos;
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn clear(&mut self) {
        self.last = 0;
        self.buf.clear();
    }
    /// Decode to (positions, lengths, file numbers).
    pub fn decode(&self, with_len: bool) -> (Vec<i64>, Vec<u16>, Vec<u32>) {
        let d = self.buf.as_slice();
        let (mut pos, mut lens, mut nums) = (Vec::new(), Vec::new(), Vec::new());
        let mut i = 0;
        let mut last = 0i64;
        while i < d.len() {
            let z = get_varint(d, &mut i);
            let delta = ((z >> 1) as i64) ^ -((z & 1) as i64);
            last = last.wrapping_add(delta);
            pos.push(last);
            if last < 0 {
                nums.push((-last) as u32);
            }
            if with_len {
                lens.push(get_varint(d, &mut i) as u16);
            }
        }
        (pos, lens, nums)
    }
    pub(crate) fn raw(&self) -> (i64, &[u8]) {
        (self.last, self.buf.as_slice())
    }
    pub(crate) fn from_raw(last: i64, b: &[u8]) -> PosBuf {
        let mut p = PosBuf { last, buf: SmallBuf::default() };
        p.buf.extend(b);
        p
    }
}

/// Deferred priority-queue operations of the current packet: (pq index, Some(uw) = upsert / None = remove).
pub type PqOps = LazyVec<(usize, Option<u64>)>;

/// One session (ArkimeSession_t). The shard keeps the queue links and timeout bookkeeping next to it
/// (`shard::Slot`), so a session can be spilled to disk while it stays in its timeout queues.
pub struct Session {
    pub session_id: SessionId,
    pub first_packet: TimeVal,
    pub last_packet: TimeVal,
    pub addr1: [u8; 16],
    pub addr2: [u8; 16],
    pub bytes: [u64; 2],
    pub databytes: [u64; 2],
    pub total_databytes: [u64; 2],
    /// Creation order key (the stream sequence number of the creating packet): deterministic for any
    /// number of shards; used for the end-of-input flush order.
    pub created: u64,
    /// Provenance of the session's first packet (input file index in the stream, record offset):
    /// part of the deterministic document id.
    pub first_file_pos: u64,
    pub tcp: TcpState,
    pub fields: crate::field::Fields,
    pub parsers: Vec<ParserSlot>,
    /// Packet positions since the last save.
    pub pos: PosBuf,
    pub root_id: RootId,
    pub sctp: SctpBox,
    /// Deferred priority-queue operations (applied by the shard after the packet).
    pub pq_ops: PqOps,
    pub packets: [u32; 2],
    pub first_file_idx: u32,
    pub last_file_num: u32,
    pub port1: u16,
    pub port2: u16,
    pub segments: u16,
    pub stop_saving: u16,
    pub ethertype: u16,
    pub max_packets: u16,
    /// union tcpFlagAckCnt / icmpInfo
    pub icmp_info: [u8; 2],
    pub consumed: [u8; 2],
    pub first_bytes: [[u8; 8]; 2],
    pub first_bytes_len: [u8; 2],
    pub ses: SesType,
    pub mprotocol: MProto,
    pub ip_protocol: u8,
    pub ip_tos: u8,
    pub tcp_flags: u8,
    pub min_saving: u8,
    pub out_of_order: u8,
    pub acked_unseen_segment: u8,
    pub syn_set: u8,
    pub close_validated: u8,
    pub have_tcp_session: bool,
    pub stop_spi: bool,
    /// The session is in the closing queue (mirrors the shard's slot flag).
    pub closing_q: bool,
    pub stop_tcp: bool,
    pub mid_save: bool,
    pub v6: bool,
    /// Deferred `arkime_session_mark_for_close` (applied by the shard after the packet).
    pub pending_close: bool,
    /// Deferred push onto the tcp long-open queue.
    pub want_tcpq: bool,
    /// Opaque per-session state owned by an extension (the Python host); dropped with the session.
    pub ext: Option<Box<dyn std::any::Any + Send>>,
    /// Pending `Session::replace_current_parser` request of the parser currently running.
    pub parser_replace: Option<Box<crate::parsers::ParserReplace>>,
    /// WISE: routing token for lookup results (0 = never looked up) and outstanding lookups
    /// (`outstandingQueries`).
    pub wise_token: u64,
    pub wise_outstanding: u32,
    /// `hstring->uw` of STR_HASH values added with `add_string_uw` (field pos, value, uw), e.g. http.md5's
    /// body magic used for WISE `md5;contentType` lookups.
    pub str_uw: Vec<(u32, Vec<u8>, &'static str)>,
}

impl Session {
    pub fn new(id: SessionId, mprotocol: MProto, max_packets: u16, created: u64) -> Session {
        Session {
            session_id: id,
            first_packet: TimeVal::default(),
            last_packet: TimeVal::default(),
            addr1: [0; 16],
            addr2: [0; 16],
            bytes: [0; 2],
            databytes: [0; 2],
            total_databytes: [0; 2],
            created,
            first_file_pos: 0,
            tcp: TcpState::default(),
            fields: crate::field::Fields::new(),
            parsers: Vec::new(),
            pos: PosBuf::default(),
            root_id: RootId::None,
            sctp: SctpBox::default(),
            pq_ops: PqOps::new(),
            packets: [0; 2],
            first_file_idx: 0,
            last_file_num: 0,
            port1: 0,
            port2: 0,
            segments: 0,
            stop_saving: 0xffff,
            ethertype: 0,
            max_packets,
            icmp_info: [0; 2],
            consumed: [0; 2],
            first_bytes: [[0; 8]; 2],
            first_bytes_len: [0; 2],
            ses: mprotocol.ses(),
            mprotocol,
            ip_protocol: 0,
            ip_tos: 0,
            tcp_flags: 0,
            min_saving: 0,
            out_of_order: 0,
            acked_unseen_segment: 0,
            syn_set: 0,
            close_validated: 0,
            have_tcp_session: false,
            stop_spi: false,
            closing_q: false,
            stop_tcp: false,
            mid_save: false,
            v6: false,
            pending_close: false,
            want_tcpq: false,
            ext: None,
            parser_replace: None,
            wise_token: 0,
            wise_outstanding: 0,
            str_uw: Vec::new(),
        }
    }

    /// `arkime_session_mark_for_close` (takes effect once the current packet is processed).
    pub fn mark_for_close(&mut self) {
        self.pending_close = true;
    }

    pub fn is_v4(&self) -> bool {
        !self.v6
    }

    /// IPv4 address bytes of addr1/addr2 (valid for v4 sessions).
    pub fn addr1_v4(&self) -> [u8; 4] {
        [self.addr1[12], self.addr1[13], self.addr1[14], self.addr1[15]]
    }
    pub fn addr2_v4(&self) -> [u8; 4] {
        [self.addr2[12], self.addr2[13], self.addr2[14], self.addr2[15]]
    }

    // ---- generic field access -----------------------------------------------------

    pub fn field(&self, id: FieldId) -> Option<&Field> {
        id.idx().and_then(|i| self.fields.get(i))
    }

    /// Mutable access to a field's values (e.g. to update an object added earlier).
    pub fn field_mut(&mut self, id: FieldId) -> Option<&mut Field> {
        id.idx().and_then(|i| self.fields.get_mut(i))
    }

    /// `arkime_field_free_one`: drop all values of a field. Returns true if it had values.
    pub fn clear_field(&mut self, id: FieldId) -> bool {
        id.idx().and_then(|i| self.fields.remove(i)).is_some()
    }

    pub fn field_count(&self, id: FieldId) -> usize {
        self.field(id).map(|f| f.count()).unwrap_or(0)
    }

    fn json_incr(&mut self, pos: usize, incr: u32) {
        if let Some(f) = self.fields.get_mut(pos) {
            f.json_size += incr;
            if f.json_size > FIELD_MAX_JSON_SIZE {
                self.mid_save = true;
            }
        }
    }

    /// Insert the first value of a field: `json_size` already includes the value; INTERN fields share it.
    fn new_field(&mut self, pos: usize, json_size: u32, fl: u32, kind: FieldType, flag: u8, key: &[u8], make: impl FnOnce() -> FieldVal) {
        if json_size > FIELD_MAX_JSON_SIZE {
            self.mid_save = true;
        }
        if fl & flags::INTERN != 0
            && let Some(k) = InternKey::new(pos, json_size, kind as u8, flag, key)
        {
            let f = field::intern(&k, || Field::new(pos, json_size, make()));
            self.fields.insert(f);
            return;
        }
        self.fields.insert(FieldRc::new(Field::new(pos, json_size, make())));
    }

    fn truncated(&mut self, pos: usize) {
        let db = field::registry().infos[pos].db_field.clone();
        self.add_tag(&format!("truncated-field-{db}"));
    }

    fn str_add_impl(&mut self, id: FieldId, s: &[u8], utf8: bool) -> bool {
        let Some(pos) = id.idx() else { return false };
        let reg = field::registry();
        let Some(info) = reg.infos.get(pos) else { return false };
        if info.flags & flags::DISABLED != 0 {
            return false;
        }
        let mut len = s.len();
        if len > MAX_ELEMENT_SIZE {
            len = MAX_ELEMENT_SIZE;
            self.truncated(pos);
        }
        let v = c_strndup(&s[..len]);
        let ftype = info.ftype;
        let dbl = info.db_field.len() as u32;
        let fl = info.flags;
        let incr = 6 + 2 * len as u32;
        let rule_v = if crate::rules::field_set_enabled(pos) { Some(v.clone()) } else { None };
        match self.fields.get(pos).map(|f| &f.val) {
            None => {
                if !matches!(ftype, FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash) {
                    return false;
                }
                let flag = (ftype == FieldType::StrHash && utf8) as u8;
                let key = v.clone();
                self.new_field(pos, dbl + incr, fl, ftype, flag, &key, move || match ftype {
                    FieldType::Str => FieldVal::Str(v),
                    FieldType::StrArray => FieldVal::StrArray(vec![v]),
                    FieldType::StrHash => {
                        let mut m = IndexMap::new();
                        m.insert(v, utf8);
                        FieldVal::StrHash(m)
                    }
                    _ => {
                        let mut m = IndexSet::new();
                        m.insert(v);
                        FieldVal::StrGHash(m)
                    }
                });
                if let Some(rv) = rule_v {
                    crate::rules::field_set(self, pos, crate::rules::SetVal::Str(&rv));
                }
                return true;
            }
            Some(FieldVal::Str(_)) => {}
            Some(FieldVal::StrArray(a)) => {
                if fl & flags::DIFF_FROM_LAST != 0 && a.last().is_some_and(|l| *l == v) {
                    return false;
                }
            }
            Some(FieldVal::StrHash(m)) => {
                if m.contains_key(&v) {
                    return false;
                }
            }
            Some(FieldVal::StrGHash(m)) => {
                if m.contains(&v) {
                    return false;
                }
            }
            Some(_) => return false,
        }
        match &mut self.fields.get_mut(pos).expect("present").val {
            FieldVal::Str(x) => *x = v,
            FieldVal::StrArray(a) => a.push(v),
            FieldVal::StrHash(m) => {
                m.insert(v, utf8);
            }
            FieldVal::StrGHash(m) => {
                m.insert(v);
            }
            _ => return false,
        }
        self.json_incr(pos, incr);
        if let Some(rv) = rule_v {
            crate::rules::field_set(self, pos, crate::rules::SetVal::Str(&rv));
        }
        true
    }

    /// `arkime_field_string_add` (copy semantics). Returns false when the value was a duplicate.
    pub fn add_string(&mut self, id: FieldId, s: &[u8]) -> bool {
        self.str_add_impl(id, s, false)
    }

    /// Like `add_string` but marks a STR_HASH value as utf8 (`hstring->utf8 = 1`).
    pub fn add_string_utf8(&mut self, id: FieldId, s: &[u8]) -> bool {
        self.str_add_impl(id, s, true)
    }

    /// `arkime_field_string_uw_add`: like `add_string`, remembering `uw` (STR_HASH only) for WISE.
    pub fn add_string_uw(&mut self, id: FieldId, s: &[u8], uw: Option<&'static str>) -> bool {
        let added = self.str_add_impl(id, s, false);
        if added && let (Some(uw), Some(pos)) = (uw, id.idx()) {
            let v = c_strndup(&s[..s.len().min(MAX_ELEMENT_SIZE)]);
            self.str_uw.push((pos as u32, v, uw));
        }
        added
    }

    /// The `uw` of a STR_HASH value added with `add_string_uw`.
    pub fn string_uw(&self, id: FieldId, v: &[u8]) -> Option<&'static str> {
        let pos = id.idx()? as u32;
        self.str_uw.iter().find(|(p, x, _)| *p == pos && x == v).map(|x| x.2)
    }

    pub fn add_str(&mut self, id: FieldId, s: &str) -> bool {
        self.str_add_impl(id, s.as_bytes(), false)
    }

    /// `arkime_field_string_add_lower` (ASCII lowercase, stops at NUL).
    pub fn add_string_lower(&mut self, id: FieldId, s: &[u8]) -> bool {
        let n = s.len().min(MAX_ELEMENT_SIZE);
        if s.len() > MAX_ELEMENT_SIZE
            && let Some(pos) = id.idx()
        {
            self.truncated(pos);
        }
        let v: Vec<u8> = c_strndup(&s[..n]).to_ascii_lowercase();
        self.str_add_len(id, &v, n)
    }

    /// `arkime_field_string_add_upper`
    pub fn add_string_upper(&mut self, id: FieldId, s: &[u8]) -> bool {
        let n = s.len().min(MAX_ELEMENT_SIZE);
        if s.len() > MAX_ELEMENT_SIZE
            && let Some(pos) = id.idx()
        {
            self.truncated(pos);
        }
        let v: Vec<u8> = c_strndup(&s[..n]).to_ascii_uppercase();
        self.str_add_len(id, &v, n)
    }

    /// add a (pre-NUL-truncated) value while accounting `len` bytes for JSON sizing.
    fn str_add_len(&mut self, id: FieldId, v: &[u8], len: usize) -> bool {
        // C passes the original len into string_add, which is what JSON sizing accounts.
        let ok = self.str_add_impl(id, v, false);
        if ok && let Some(pos) = id.idx() {
            let extra = 2 * (len.saturating_sub(v.len())) as u32;
            if extra > 0 {
                self.json_incr(pos, extra);
            }
        }
        ok
    }

    /// `arkime_field_int_add`
    pub fn add_int(&mut self, id: FieldId, i: i32) -> bool {
        let Some(pos) = id.idx() else { return false };
        let reg = field::registry();
        let Some(info) = reg.infos.get(pos) else { return false };
        if info.flags & flags::DISABLED != 0 {
            return false;
        }
        let ftype = info.ftype;
        let dbl = info.db_field.len() as u32;
        match self.fields.get(pos).map(|f| &f.val) {
            None => {
                if !matches!(ftype, FieldType::Int | FieldType::IntArray | FieldType::IntArrayUnique | FieldType::IntHash | FieldType::IntGHash) {
                    return false;
                }
                self.new_field(pos, dbl + 13, info.flags, ftype, 0, &i.to_le_bytes(), move || match ftype {
                    FieldType::Int => FieldVal::Int(i),
                    FieldType::IntArray | FieldType::IntArrayUnique => FieldVal::IntArray(vec![i]),
                    _ => {
                        let mut s = IndexSet::new();
                        s.insert(i);
                        FieldVal::IntHash(s)
                    }
                });
                if crate::rules::field_set_enabled(pos) {
                    crate::rules::field_set(self, pos, crate::rules::SetVal::Int(i as u32));
                }
                return true;
            }
            Some(FieldVal::Int(_)) => {}
            Some(FieldVal::IntArray(a)) => {
                if ftype == FieldType::IntArrayUnique && a.contains(&i) {
                    return false;
                }
            }
            Some(FieldVal::IntHash(s)) => {
                if s.contains(&i) {
                    return false;
                }
            }
            Some(_) => return false,
        }
        match &mut self.fields.get_mut(pos).expect("present").val {
            FieldVal::Int(x) => *x = i,
            FieldVal::IntArray(a) => a.push(i),
            FieldVal::IntHash(s) => {
                s.insert(i);
            }
            _ => return false,
        }
        self.json_incr(pos, 13);
        if crate::rules::field_set_enabled(pos) {
            crate::rules::field_set(self, pos, crate::rules::SetVal::Int(i as u32));
        }
        true
    }

    /// `arkime_field_float_add`
    pub fn add_float(&mut self, id: FieldId, f: f32) -> bool {
        let Some(pos) = id.idx() else { return false };
        let reg = field::registry();
        let Some(info) = reg.infos.get(pos) else { return false };
        if info.flags & flags::DISABLED != 0 {
            return false;
        }
        let ftype = info.ftype;
        let dbl = info.db_field.len() as u32;
        match self.fields.get(pos).map(|x| &x.val) {
            None => {
                if !matches!(ftype, FieldType::Float | FieldType::FloatArray | FieldType::FloatGHash) {
                    return false;
                }
                self.new_field(pos, dbl + 15, info.flags, ftype, 0, &f.to_bits().to_le_bytes(), move || match ftype {
                    FieldType::Float => FieldVal::Float(f),
                    FieldType::FloatArray => FieldVal::FloatArray(vec![f]),
                    _ => {
                        let mut s = IndexSet::new();
                        s.insert(f.to_bits());
                        FieldVal::FloatGHash(s)
                    }
                });
                if crate::rules::field_set_enabled(pos) {
                    crate::rules::field_set(self, pos, crate::rules::SetVal::Float(f.to_bits()));
                }
                return true;
            }
            Some(FieldVal::Float(_)) | Some(FieldVal::FloatArray(_)) => {}
            Some(FieldVal::FloatGHash(s)) => {
                if s.contains(&f.to_bits()) {
                    return false;
                }
            }
            Some(_) => return false,
        }
        match &mut self.fields.get_mut(pos).expect("present").val {
            FieldVal::Float(x) => *x = f,
            FieldVal::FloatArray(a) => a.push(f),
            FieldVal::FloatGHash(s) => {
                s.insert(f.to_bits());
            }
            _ => return false,
        }
        self.json_incr(pos, 15);
        if crate::rules::field_set_enabled(pos) {
            crate::rules::field_set(self, pos, crate::rules::SetVal::Float(f.to_bits()));
        }
        true
    }

    fn ip_add_impl(&mut self, id: FieldId, v: [u8; 16], incr: u32) -> bool {
        let Some(pos) = id.idx() else { return false };
        let reg = field::registry();
        let Some(info) = reg.infos.get(pos) else { return false };
        if info.flags & flags::DISABLED != 0 {
            return false;
        }
        let ftype = info.ftype;
        let dbl = info.db_field.len() as u32;
        match self.fields.get(pos).map(|f| &f.val) {
            None => {
                if !matches!(ftype, FieldType::Ip | FieldType::IpGHash) {
                    return false;
                }
                self.new_field(pos, dbl + incr, info.flags, ftype, 0, &v, move || match ftype {
                    FieldType::Ip => FieldVal::Ip(v),
                    _ => {
                        let mut s = IndexSet::new();
                        s.insert(v);
                        FieldVal::IpGHash(s)
                    }
                });
                if crate::rules::field_set_enabled(pos) {
                    crate::rules::field_set(self, pos, crate::rules::SetVal::Ip(&v));
                }
                return true;
            }
            Some(FieldVal::Ip(_)) => {}
            Some(FieldVal::IpGHash(s)) => {
                if s.contains(&v) {
                    return false;
                }
            }
            Some(_) => return false,
        }
        match &mut self.fields.get_mut(pos).expect("present").val {
            FieldVal::Ip(x) => *x = v,
            FieldVal::IpGHash(s) => {
                s.insert(v);
            }
            _ => return false,
        }
        self.json_incr(pos, incr);
        if crate::rules::field_set_enabled(pos) {
            crate::rules::field_set(self, pos, crate::rules::SetVal::Ip(&v));
        }
        true
    }

    /// `arkime_field_ip4_add`; `a` is the address in network byte order.
    pub fn add_ip4(&mut self, id: FieldId, a: [u8; 4]) -> bool {
        let mut v = [0u8; 16];
        v[10] = 0xff;
        v[11] = 0xff;
        v[12..16].copy_from_slice(&a);
        self.ip_add_impl(id, v, 3 + 15 + 100)
    }

    /// `arkime_field_ip6_add`
    pub fn add_ip6(&mut self, id: FieldId, a: [u8; 16]) -> bool {
        self.ip_add_impl(id, a, 3 + 30 + 100)
    }

    /// `arkime_field_ip_add_str`: accepts dotted IPv4 or IPv6 text.
    pub fn add_ip_str(&mut self, id: FieldId, s: &str) -> bool {
        let len = s.len() as u32;
        let v = if s.contains('.') {
            match parse_inet_aton(s) {
                Some(a) => {
                    let mut v = [0u8; 16];
                    v[10] = 0xff;
                    v[11] = 0xff;
                    v[12..].copy_from_slice(&a);
                    v
                }
                None => return false,
            }
        } else {
            match s.parse::<std::net::Ipv6Addr>() {
                Ok(a) => a.octets(),
                Err(_) => return false,
            }
        };
        self.ip_add_impl(id, v, 3 + len + 100)
    }

    /// `arkime_field_macoui_add`
    pub fn add_mac_oui(&mut self, mac_field: FieldId, oui_field: FieldId, mac: &[u8]) {
        let m: [u8; 6] = std::array::from_fn(|i| mac.get(i).copied().unwrap_or(0));
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = [b':'; 17];
        for (i, b) in m.iter().enumerate() {
            s[i * 3] = HEX[(b >> 4) as usize];
            s[i * 3 + 1] = HEX[(b & 15) as usize];
        }
        if self.add_string(mac_field, &s)
            && let Some(o) = crate::geo::geo().oui(&m)
        {
            self.add_string(oui_field, o.as_bytes());
        }
    }

    /// `arkime_field_object_add`; `len` is the estimated JSON size of the object.
    pub fn add_object(&mut self, id: FieldId, obj: Box<dyn FieldObject>, len: u32) -> bool {
        let Some(pos) = id.idx() else { return false };
        let reg = field::registry();
        let Some(info) = reg.infos.get(pos) else { return false };
        if info.flags & flags::DISABLED != 0 || info.ftype != FieldType::Object {
            return false;
        }
        let dbl = info.db_field.len() as u32;
        let key = obj.key();
        match self.fields.get_mut(pos) {
            None => {
                let mut m = IndexMap::new();
                m.insert(key, obj);
                self.fields.insert(FieldRc::new(Field::new(pos, 3 + dbl + 4 + len, FieldVal::Object(m))));
                true
            }
            Some(f) => {
                if let FieldVal::Object(m) = &mut f.val {
                    if m.contains_key(&key) {
                        f.json_size += len;
                        return false;
                    }
                    f.json_size += 3 + len;
                    m.insert(key, obj);
                    true
                } else {
                    false
                }
            }
        }
    }

    pub fn add_tag(&mut self, tag: &str) {
        let id = field::registry().tags;
        self.add_string(id, tag.as_bytes());
    }

    pub fn add_protocol(&mut self, p: &str) {
        let id = field::registry().protocol;
        self.add_string(id, p.as_bytes());
    }

    pub fn has_protocol(&self, p: &str) -> bool {
        match self.field(field::registry().protocol).map(|f| &f.val) {
            Some(FieldVal::StrHash(m)) => m.contains_key(p.as_bytes()),
            _ => false,
        }
    }

    pub fn rm_protocol(&mut self, p: &str) -> bool {
        if !self.has_protocol(p) {
            return false;
        }
        let id = field::registry().protocol;
        if let Some(f) = self.field_mut(id)
            && let FieldVal::StrHash(m) = &mut f.val
        {
            return m.shift_remove(p.as_bytes()).is_some();
        }
        false
    }

    /// Returns true if `s` is a value of string field `id`.
    pub fn has_string(&self, id: FieldId, s: &[u8]) -> bool {
        match self.field(id).map(|f| &f.val) {
            Some(FieldVal::StrHash(m)) => m.contains_key(s),
            Some(FieldVal::StrGHash(m)) => m.contains(s),
            Some(FieldVal::StrArray(a)) => a.iter().any(|x| x == s),
            Some(FieldVal::Str(x)) => x == s,
            _ => false,
        }
    }
}

/// inet_aton-ish dotted quad parsing.
pub fn parse_inet_aton(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut a = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        a[i] = p.parse::<u8>().ok()?;
    }
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(track: &str) -> Config {
        Config::from_text(&format!("[default]\nsessionIdTracking={track}\n"), "test").unwrap()
    }

    #[test]
    fn v4_id_symmetric_and_layout() {
        let c = cfg("none");
        let a = session_id4(&c, [10, 0, 0, 1], [0x04, 0xd2], [10, 0, 0, 2], [0, 80], 5, 0);
        let b = session_id4(&c, [10, 0, 0, 2], [0, 80], [10, 0, 0, 1], [0x04, 0xd2], 5, 0);
        assert_eq!(a, b);
        assert_eq!(a.len(), 16);
        // 10.0.0.1 as LE u32 is smaller than 10.0.0.2
        assert_eq!(&a.0[4..8], &[10, 0, 0, 1]);
        assert_eq!(&a.0[12..14], &[0x04, 0xd2]);
        assert_eq!(&a.0[1..4], &[0, 0, 0]);
    }

    #[test]
    fn v4_id_le_compare_quirk() {
        let c = cfg("none");
        // 1.0.0.2 vs 2.0.0.1: LE u32 compares last byte first
        let a = session_id4(&c, [1, 0, 0, 2], [0, 1], [2, 0, 0, 1], [0, 2], 0, 0);
        assert_eq!(&a.0[4..8], &[2, 0, 0, 1]);
    }

    #[test]
    fn vlan_tracking() {
        let c = cfg("vlan");
        let a = session_id4(&c, [1, 1, 1, 1], [0, 1], [2, 2, 2, 2], [0, 2], 0x123, 0);
        let b = session_id4(&c, [1, 1, 1, 1], [0, 1], [2, 2, 2, 2], [0, 2], 0x124, 0);
        assert_ne!(a, b);
        assert_eq!(&a.0[1..4], &[0, 0x23, 0x01]);
    }

    #[test]
    fn v6_equal_addr_port_order() {
        let c = cfg("none");
        let x = [7u8; 16];
        let a = session_id6(&c, x, [0, 9], x, [0, 1], 0, 0);
        assert_eq!(a.len(), 40);
        assert_eq!(&a.0[36..40], &[0, 1, 0, 9]);
    }
}
