//! Session state (capture/session.c, arkime.h ArkimeSession_t) and the field add API used by parsers.

use crate::config::{Config, SessionIdTracking};
use crate::field::{self, flags, c_strndup, Field, FieldId, FieldObject, FieldType, FieldVal, FIELD_MAX_JSON_SIZE, MAX_ELEMENT_SIZE};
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

#[derive(Default, Debug)]
pub struct TcpState {
    pub segs: Vec<TcpSeg>,
    pub syn_time: u32,
    pub ack_time: u32,
    pub syn_seq: [u32; 2],
    pub tcp_seq: [u32; 2],
    pub syn_ack_seq: [u32; 2],
    pub syn_isn: [u32; 2],
    pub tcp_state: [u8; 2],
    pub flag_cnt: [u16; tcpflag::MAX],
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootId {
    None,
    Pending,
    Id(String),
}

pub const NIL: u32 = u32::MAX;

pub struct Session {
    pub session_id: SessionId,
    pub ses: SesType,
    pub mprotocol: MProto,
    pub fields: Vec<Option<Field>>,
    pub parsers: Vec<ParserSlot>,
    pub tcp: TcpState,
    pub sctp: SctpState,
    pub file_pos: Vec<i64>,
    pub file_len: Vec<u16>,
    pub file_num: Vec<u32>,
    pub root_id: RootId,
    pub first_packet: TimeVal,
    pub last_packet: TimeVal,
    pub addr1: [u8; 16],
    pub addr2: [u8; 16],
    pub first_bytes: [[u8; 8]; 2],
    pub first_bytes_len: [u8; 2],
    pub bytes: [u64; 2],
    pub databytes: [u64; 2],
    pub total_databytes: [u64; 2],
    pub last_file_num: u32,
    /// Provenance of the session's first packet (input file index in the stream, record offset):
    /// part of the deterministic document id.
    pub first_file_idx: u32,
    pub first_file_pos: u64,
    pub save_time: u64,
    pub packets: [u32; 2],
    pub port1: u16,
    pub port2: u16,
    pub segments: u16,
    pub stop_saving: u16,
    /// union tcpFlagAckCnt / icmpInfo
    pub icmp_info: [u8; 2],
    pub ethertype: u16,
    pub consumed: [u8; 2],
    pub ip_protocol: u8,
    pub ip_tos: u8,
    pub tcp_flags: u8,
    pub min_saving: u8,
    pub max_packets: u16,
    pub have_tcp_session: bool,
    pub stop_spi: bool,
    pub closing_q: bool,
    pub stop_tcp: bool,
    pub mid_save: bool,
    pub out_of_order: u8,
    pub acked_unseen_segment: u8,
    pub syn_set: u8,
    pub close_validated: u8,
    pub v6: bool,
    /// dlt of the packet that created the session (used for MAC extraction)
    pub created: u64,
    // intrusive queue links (indices into the shard slab)
    pub q_prev: u32,
    pub q_next: u32,
    pub in_q: bool,
    pub tcp_prev: u32,
    pub tcp_next: u32,
    pub in_tcp_q: bool,
    /// Deferred `arkime_session_mark_for_close` (applied by the shard after the packet).
    pub pending_close: bool,
    /// Deferred push onto the tcp long-open queue.
    pub want_tcpq: bool,
    /// Deferred priority-queue operations: (pq index, Some(uw) = upsert / None = remove).
    pub pq_ops: Vec<(usize, Option<u64>)>,
    /// Session is (possibly) present in a priority queue.
    pub in_pq: bool,
    /// Opaque per-session state owned by an extension (the Python host); dropped with the session.
    pub ext: Option<Box<dyn std::any::Any + Send>>,
    /// Pending `Session::replace_current_parser` request of the parser currently running.
    pub parser_replace: Option<crate::parsers::ParserReplace>,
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
            ses: mprotocol.ses(),
            mprotocol,
            fields: Vec::new(),
            parsers: Vec::new(),
            tcp: TcpState::default(),
            sctp: SctpState::default(),
            file_pos: Vec::new(),
            file_len: Vec::new(),
            file_num: Vec::new(),
            root_id: RootId::None,
            first_packet: TimeVal::default(),
            last_packet: TimeVal::default(),
            addr1: [0; 16],
            addr2: [0; 16],
            first_bytes: [[0; 8]; 2],
            first_bytes_len: [0; 2],
            bytes: [0; 2],
            databytes: [0; 2],
            total_databytes: [0; 2],
            last_file_num: 0,
            first_file_idx: 0,
            first_file_pos: 0,
            save_time: 0,
            packets: [0; 2],
            port1: 0,
            port2: 0,
            segments: 0,
            stop_saving: 0xffff,
            icmp_info: [0; 2],
            ethertype: 0,
            consumed: [0; 2],
            ip_protocol: 0,
            ip_tos: 0,
            tcp_flags: 0,
            min_saving: 0,
            max_packets,
            have_tcp_session: false,
            stop_spi: false,
            closing_q: false,
            stop_tcp: false,
            mid_save: false,
            out_of_order: 0,
            acked_unseen_segment: 0,
            syn_set: 0,
            close_validated: 0,
            v6: false,
            created,
            q_prev: NIL,
            q_next: NIL,
            in_q: false,
            tcp_prev: NIL,
            tcp_next: NIL,
            in_tcp_q: false,
            pending_close: false,
            want_tcpq: false,
            pq_ops: Vec::new(),
            in_pq: false,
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
        id.idx().and_then(|i| self.fields.get(i)).and_then(|f| f.as_ref())
    }

    pub fn field_count(&self, id: FieldId) -> usize {
        self.field(id).map(|f| f.count()).unwrap_or(0)
    }

    fn slot(&mut self, pos: usize) -> &mut Option<Field> {
        if self.fields.len() <= pos {
            self.fields.resize_with(pos + 1, || None);
        }
        &mut self.fields[pos]
    }

    fn json_incr(&mut self, pos: usize, incr: u32) {
        if let Some(f) = self.fields[pos].as_mut() {
            f.json_size += incr;
            if f.json_size > FIELD_MAX_JSON_SIZE {
                self.mid_save = true;
            }
        }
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
        let rule_v = if crate::rules::field_set_enabled(pos) { Some(v.clone()) } else { None };
        let slot = self.slot(pos);
        match slot {
            None => {
                let val = match ftype {
                    FieldType::Str => FieldVal::Str(v),
                    FieldType::StrArray => FieldVal::StrArray(vec![v]),
                    FieldType::StrHash => {
                        let mut m = IndexMap::new();
                        m.insert(v, utf8);
                        FieldVal::StrHash(m)
                    }
                    FieldType::StrGHash => {
                        let mut m = IndexSet::new();
                        m.insert(v);
                        FieldVal::StrGHash(m)
                    }
                    _ => return false,
                };
                *slot = Some(Field { json_size: dbl, val });
            }
            Some(f) => match &mut f.val {
                FieldVal::Str(x) => *x = v,
                FieldVal::StrArray(a) => {
                    if fl & flags::DIFF_FROM_LAST != 0 && a.last().is_some_and(|l| *l == v) {
                        return false;
                    }
                    a.push(v);
                }
                FieldVal::StrHash(m) => {
                    if m.contains_key(&v) {
                        return false;
                    }
                    m.insert(v, utf8);
                }
                FieldVal::StrGHash(m) => {
                    if !m.insert(v) {
                        return false;
                    }
                }
                _ => return false,
            },
        }
        self.json_incr(pos, 6 + 2 * len as u32);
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
        if added
            && let (Some(uw), Some(pos)) = (uw, id.idx())
        {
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
        let slot = self.slot(pos);
        match slot {
            None => {
                let val = match ftype {
                    FieldType::Int => FieldVal::Int(i),
                    FieldType::IntArray | FieldType::IntArrayUnique => FieldVal::IntArray(vec![i]),
                    FieldType::IntHash | FieldType::IntGHash => {
                        let mut s = IndexSet::new();
                        s.insert(i);
                        FieldVal::IntHash(s)
                    }
                    _ => return false,
                };
                *slot = Some(Field { json_size: dbl, val });
            }
            Some(f) => match &mut f.val {
                FieldVal::Int(x) => *x = i,
                FieldVal::IntArray(a) => {
                    if ftype == FieldType::IntArrayUnique && a.contains(&i) {
                        return false;
                    }
                    a.push(i);
                }
                FieldVal::IntHash(s) => {
                    if !s.insert(i) {
                        return false;
                    }
                }
                _ => return false,
            },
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
        let slot = self.slot(pos);
        match slot {
            None => {
                let val = match ftype {
                    FieldType::Float => FieldVal::Float(f),
                    FieldType::FloatArray => FieldVal::FloatArray(vec![f]),
                    FieldType::FloatGHash => {
                        let mut s = IndexSet::new();
                        s.insert(f.to_bits());
                        FieldVal::FloatGHash(s)
                    }
                    _ => return false,
                };
                *slot = Some(Field { json_size: dbl, val });
            }
            Some(fl) => match &mut fl.val {
                FieldVal::Float(x) => *x = f,
                FieldVal::FloatArray(a) => a.push(f),
                FieldVal::FloatGHash(s) => {
                    if !s.insert(f.to_bits()) {
                        return false;
                    }
                }
                _ => return false,
            },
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
        let slot = self.slot(pos);
        match slot {
            None => {
                let val = match ftype {
                    FieldType::Ip => FieldVal::Ip(v),
                    FieldType::IpGHash => {
                        let mut s = IndexSet::new();
                        s.insert(v);
                        FieldVal::IpGHash(s)
                    }
                    _ => return false,
                };
                *slot = Some(Field { json_size: dbl, val });
            }
            Some(f) => match &mut f.val {
                FieldVal::Ip(x) => *x = v,
                FieldVal::IpGHash(s) => {
                    if !s.insert(v) {
                        return false;
                    }
                }
                _ => return false,
            },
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
        let m: Vec<u8> = (0..6).map(|i| mac.get(i).copied().unwrap_or(0)).collect();
        let s = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
        if self.add_string(mac_field, s.as_bytes())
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
        let slot = self.slot(pos);
        match slot {
            None => {
                let mut m = IndexMap::new();
                m.insert(key, obj);
                *slot = Some(Field { json_size: 3 + dbl + 4 + len, val: FieldVal::Object(m) });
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
        let id = field::registry().protocol;
        if let Some(pos) = id.idx()
            && let Some(Some(f)) = self.fields.get_mut(pos)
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
