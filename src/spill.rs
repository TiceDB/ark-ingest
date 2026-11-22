//! Session spilling (PLAN §4.6.3, tier T1): idle session bodies are serialised (postcard + zstd) to a
//! per-shard spill file and restored transparently on their next access.
//!
//! * Parser state and OBJECT field values are trait objects. A type becomes spillable by deriving
//!   `serde::{Serialize, Deserialize}` and registering itself once at init
//!   (`spill::register_parser::<T>()` / `spill::register_object::<T>()`). A session holding any
//!   unregistered parser or object is *unspillable*: it stays in RAM and is counted (`unspillable` /
//!   `unspillable_bytes`). Extension state (`Session::ext`, the Python host's attributes) is encoded by
//!   the codec registered with [`register_ext`]; when that fails (an unpicklable value) the session is
//!   unspillable too.
//! * Records are only meaningful inside one process run (type ids are registry indices), so the
//!   spill file is unlinked right after it is created.
//! * Disk space of dead records is returned with `FALLOC_FL_PUNCH_HOLE` per 1 MiB region, and the
//!   file is truncated whenever it holds no live record.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::os::unix::fs::FileExt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::field::{self, Field, FieldObject, FieldVal};
use crate::packet::{MPROTO_ALL, MProto};
use crate::parsers::{Parser, ParserSlot};
use crate::session::{PosBuf, RootId, SESSIONID_LEN, SctpChunk, Session, SessionId, TcpSeg, TimeVal};

// ------------------------------------------------------------------------------------- registry

type EncFn = fn(&dyn Any) -> Option<Vec<u8>>;
type DecParser = fn(&[u8]) -> Option<Box<dyn Parser>>;
type DecObject = fn(&[u8]) -> Option<Box<dyn FieldObject>>;

#[derive(Default)]
struct Registry {
    parsers: HashMap<TypeId, (u32, EncFn)>,
    parser_dec: Vec<DecParser>,
    objects: HashMap<TypeId, (u32, EncFn)>,
    object_dec: Vec<DecObject>,
}

static NAMES: std::sync::Mutex<Option<HashMap<String, &'static str>>> = std::sync::Mutex::new(None);

static REG: RwLock<Option<Registry>> = RwLock::new(None);

fn enc<T: Serialize + 'static>(a: &dyn Any) -> Option<Vec<u8>> {
    postcard::to_stdvec(a.downcast_ref::<T>()?).ok()
}

/// Make parser state of type `T` spillable (call from the parser's `init`).
pub fn register_parser<T: Parser + Serialize + DeserializeOwned + 'static>() {
    let mut g = REG.write().unwrap();
    let r = g.get_or_insert_with(Default::default);
    if r.parsers.contains_key(&TypeId::of::<T>()) {
        return;
    }
    let id = r.parser_dec.len() as u32;
    r.parser_dec.push(|b| postcard::from_bytes::<T>(b).ok().map(|x| Box::new(x) as Box<dyn Parser>));
    r.parsers.insert(TypeId::of::<T>(), (id, enc::<T>));
}

/// Make OBJECT field values of type `T` spillable (call from the parser's `init`).
pub fn register_object<T: FieldObject + Serialize + DeserializeOwned + 'static>() {
    let mut g = REG.write().unwrap();
    let r = g.get_or_insert_with(Default::default);
    if r.objects.contains_key(&TypeId::of::<T>()) {
        return;
    }
    let id = r.object_dec.len() as u32;
    r.object_dec.push(|b| postcard::from_bytes::<T>(b).ok().map(|x| Box::new(x) as Box<dyn FieldObject>));
    r.objects.insert(TypeId::of::<T>(), (id, enc::<T>));
}

type ExtEnc = fn(&(dyn Any + Send)) -> Option<Vec<u8>>;
/// Rebuilds `Session::ext` from its encoding; runs after the parsers were restored.
type ExtDec = fn(&[u8], &mut Session) -> bool;

static EXT: std::sync::OnceLock<(ExtEnc, ExtDec)> = std::sync::OnceLock::new();

/// Codec for `Session::ext` (one extension per process: the Python host).
pub fn register_ext(enc: ExtEnc, dec: ExtDec) {
    let _ = EXT.set((enc, dec));
}

/// Intern `n` as a `&'static str` (each distinct value is leaked once).
pub fn static_name(n: &str) -> &'static str {
    let mut g = NAMES.lock().unwrap();
    g.get_or_insert_with(Default::default).entry(n.to_string()).or_insert_with(|| Box::leak(n.to_string().into_boxed_str()))
}

// ------------------------------------------------------------------------------------- codec

/// Why a session cannot be spilled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unspillable {
    Parser,
    Object,
    Ext,
    Busy,
}

#[derive(Serialize, Deserialize)]
struct TcpSnap {
    segs: Vec<(u8, u32, u32, Vec<u8>)>,
    syn_time: u32,
    ack_time: u32,
    syn_seq: [u32; 2],
    tcp_seq: [u32; 2],
    syn_ack_seq: [u32; 2],
    syn_isn: [u32; 2],
    flag_cnt: [u16; 12],
    tcp_state: [u8; 2],
    src_isn_cnt: u8,
    syn_seen: u8,
    syn_ack_seen: u8,
    syn_validated: u8,
    syn_ack_validated: u8,
}

#[derive(Serialize, Deserialize)]
enum ValSnap {
    Int(i32),
    Str(Vec<u8>),
    Float(f32),
    Ip([u8; 16]),
    IntArray(Vec<i32>),
    StrArray(Vec<Vec<u8>>),
    StrHash(Vec<(Vec<u8>, bool)>),
    StrGHash(Vec<Vec<u8>>),
    IntHash(Vec<i32>),
    FloatArray(Vec<f32>),
    FloatGHash(Vec<u32>),
    IpGHash(Vec<[u8; 16]>),
    Object(Vec<(Vec<u8>, u32, Vec<u8>)>),
}

#[derive(Serialize, Deserialize)]
struct FieldSnap {
    pos: u16,
    json_size: u32,
    val: ValSnap,
}

#[derive(Serialize, Deserialize)]
struct ParserSnap {
    name: String,
    uw: u64,
    active: bool,
    state: Option<(u32, Vec<u8>)>,
}

#[derive(Serialize, Deserialize)]
struct Snap {
    session_id: Vec<u8>,
    first_packet: (i64, i64),
    last_packet: (i64, i64),
    addr1: [u8; 16],
    addr2: [u8; 16],
    bytes: [u64; 2],
    databytes: [u64; 2],
    total_databytes: [u64; 2],
    created: u64,
    first_file_pos: u64,
    tcp: TcpSnap,
    fields: Vec<FieldSnap>,
    parsers: Vec<ParserSnap>,
    pos: (i64, Vec<u8>),
    root_id: Option<Option<String>>,
    sctp: Option<(Vec<(Vec<u8>, u32, u32, u32, u8)>, [u32; 2], [u32; 2])>,
    packets: [u32; 2],
    first_file_idx: u32,
    last_file_num: u32,
    u16s: [u16; 6],
    icmp_info: [u8; 2],
    consumed: [u8; 2],
    first_bytes: [[u8; 8]; 2],
    first_bytes_len: [u8; 2],
    mprotocol: u8,
    u8s: [u8; 8],
    flags: u8,
    wise_token: u64,
    str_uw: Vec<(u32, Vec<u8>, String)>,
    /// `Session::ext` encoded by the registered extension codec.
    ext: Option<Vec<u8>>,
}

fn mproto_from(b: u8) -> MProto {
    MPROTO_ALL.iter().copied().find(|m| *m as u8 == b).unwrap_or(MProto::None)
}

fn field_snap(f: &Field, r: &Registry) -> Result<FieldSnap, Unspillable> {
    let val = match &f.val {
        FieldVal::Int(x) => ValSnap::Int(*x),
        FieldVal::Str(x) => ValSnap::Str(x.clone()),
        FieldVal::Float(x) => ValSnap::Float(*x),
        FieldVal::Ip(x) => ValSnap::Ip(*x),
        FieldVal::IntArray(x) => ValSnap::IntArray(x.clone()),
        FieldVal::StrArray(x) => ValSnap::StrArray(x.clone()),
        FieldVal::StrHash(m) => ValSnap::StrHash(m.iter().map(|(k, v)| (k.clone(), *v)).collect()),
        FieldVal::StrGHash(m) => ValSnap::StrGHash(m.iter().cloned().collect()),
        FieldVal::IntHash(m) => ValSnap::IntHash(m.iter().copied().collect()),
        FieldVal::FloatArray(x) => ValSnap::FloatArray(x.clone()),
        FieldVal::FloatGHash(m) => ValSnap::FloatGHash(m.iter().copied().collect()),
        FieldVal::IpGHash(m) => ValSnap::IpGHash(m.iter().copied().collect()),
        FieldVal::Object(m) => {
            let mut v = Vec::with_capacity(m.len());
            for (k, o) in m {
                let a: &dyn Any = &**o;
                let (id, e) = r.objects.get(&a.type_id()).ok_or(Unspillable::Object)?;
                v.push((k.clone(), *id, e(a).ok_or(Unspillable::Object)?));
            }
            ValSnap::Object(v)
        }
    };
    Ok(FieldSnap { pos: f.pos() as u16, json_size: f.json_size, val })
}

fn field_restore(f: FieldSnap, r: &Registry) -> Option<Field> {
    use indexmap::{IndexMap, IndexSet};
    let val = match f.val {
        ValSnap::Int(x) => FieldVal::Int(x),
        ValSnap::Str(x) => FieldVal::Str(x),
        ValSnap::Float(x) => FieldVal::Float(x),
        ValSnap::Ip(x) => FieldVal::Ip(x),
        ValSnap::IntArray(x) => FieldVal::IntArray(x),
        ValSnap::StrArray(x) => FieldVal::StrArray(x),
        ValSnap::StrHash(x) => FieldVal::StrHash(x.into_iter().collect::<IndexMap<_, _>>()),
        ValSnap::StrGHash(x) => FieldVal::StrGHash(x.into_iter().collect::<IndexSet<_>>()),
        ValSnap::IntHash(x) => FieldVal::IntHash(x.into_iter().collect()),
        ValSnap::FloatArray(x) => FieldVal::FloatArray(x),
        ValSnap::FloatGHash(x) => FieldVal::FloatGHash(x.into_iter().collect()),
        ValSnap::IpGHash(x) => FieldVal::IpGHash(x.into_iter().collect()),
        ValSnap::Object(v) => {
            let mut m = IndexMap::new();
            for (k, id, b) in v {
                m.insert(k, (r.object_dec.get(id as usize)?)(&b)?);
            }
            FieldVal::Object(m)
        }
    };
    Some(Field::new(f.pos as usize, f.json_size, val))
}

/// Serialise a session (postcard). Fails for sessions holding unregistered trait objects.
pub fn encode(s: &Session) -> Result<Vec<u8>, Unspillable> {
    // Exhaustive destructuring: adding a field to Session fails to compile until it is handled here.
    let Session {
        session_id,
        first_packet,
        last_packet,
        addr1,
        addr2,
        bytes,
        databytes,
        total_databytes,
        created,
        first_file_pos,
        tcp,
        fields,
        parsers,
        pos,
        root_id,
        sctp,
        pq_ops,
        packets,
        first_file_idx,
        last_file_num,
        port1,
        port2,
        segments,
        stop_saving,
        ethertype,
        max_packets,
        icmp_info,
        consumed,
        first_bytes,
        first_bytes_len,
        ses: _,
        mprotocol,
        ip_protocol,
        ip_tos,
        tcp_flags,
        min_saving,
        out_of_order,
        acked_unseen_segment,
        syn_set,
        close_validated,
        have_tcp_session,
        stop_spi,
        closing_q,
        stop_tcp,
        mid_save,
        v6,
        pending_close,
        want_tcpq,
        ext,
        parser_replace,
        wise_token,
        wise_outstanding,
        str_uw,
    } = s;
    let ext = match ext {
        None => None,
        Some(e) => {
            let (enc, _) = EXT.get().ok_or(Unspillable::Ext)?;
            Some(enc(&**e).ok_or(Unspillable::Ext)?)
        }
    };
    if *wise_outstanding > 0 {
        // a WISE answer is in flight for this session
        return Err(Unspillable::Busy);
    }
    if !pq_ops.is_empty() || parser_replace.is_some() {
        return Err(Unspillable::Busy);
    }
    let g = REG.read().unwrap();
    let empty = Registry::default();
    let r = g.as_ref().unwrap_or(&empty);
    let mut ps = Vec::with_capacity(parsers.len());
    for p in parsers {
        let state = match &p.parser {
            None => None,
            Some(b) => {
                let a: &dyn Any = &**b;
                let (id, e) = r.parsers.get(&a.type_id()).ok_or(Unspillable::Parser)?;
                Some((*id, e(a).ok_or(Unspillable::Parser)?))
            }
        };
        if p.active && state.is_none() {
            return Err(Unspillable::Busy);
        }
        ps.push(ParserSnap { name: p.name.to_string(), uw: p.uw, active: p.active, state });
    }
    let mut fs = Vec::with_capacity(fields.len());
    for f in fields.iter() {
        fs.push(field_snap(f, r)?);
    }
    let (plast, pbuf) = pos.raw();
    let flags = [*have_tcp_session, *stop_spi, *closing_q, *stop_tcp, *mid_save, *v6, *pending_close, *want_tcpq]
        .iter()
        .enumerate()
        .fold(0u8, |a, (i, b)| a | ((*b as u8) << i));
    let snap = Snap {
        session_id: session_id.0.to_vec(),
        first_packet: (first_packet.sec, first_packet.usec),
        last_packet: (last_packet.sec, last_packet.usec),
        addr1: *addr1,
        addr2: *addr2,
        bytes: *bytes,
        databytes: *databytes,
        total_databytes: *total_databytes,
        created: *created,
        first_file_pos: *first_file_pos,
        tcp: TcpSnap {
            segs: tcp.segs.iter().map(|x| (x.dir, x.seq, x.ack, x.data.clone())).collect(),
            syn_time: tcp.syn_time,
            ack_time: tcp.ack_time,
            syn_seq: tcp.syn_seq,
            tcp_seq: tcp.tcp_seq,
            syn_ack_seq: tcp.syn_ack_seq,
            syn_isn: tcp.syn_isn,
            flag_cnt: tcp.flag_cnt,
            tcp_state: tcp.tcp_state,
            src_isn_cnt: tcp.src_isn_cnt,
            syn_seen: tcp.syn_seen,
            syn_ack_seen: tcp.syn_ack_seen,
            syn_validated: tcp.syn_validated,
            syn_ack_validated: tcp.syn_ack_validated,
        },
        fields: fs,
        parsers: ps,
        pos: (plast, pbuf.to_vec()),
        root_id: match root_id {
            RootId::None => None,
            RootId::Pending => Some(None),
            RootId::Id(x) => Some(Some(x.clone())),
        },
        sctp: if *mprotocol == MProto::Sctp {
            Some((sctp.chunks.iter().map(|c| (c.data.clone(), c.which, c.tsn, c.proto_id, c.flags)).collect(), sctp.tsn, sctp.init_tag))
        } else {
            None
        },
        packets: *packets,
        first_file_idx: *first_file_idx,
        last_file_num: *last_file_num,
        u16s: [*port1, *port2, *segments, *stop_saving, *ethertype, *max_packets],
        icmp_info: *icmp_info,
        consumed: *consumed,
        first_bytes: *first_bytes,
        first_bytes_len: *first_bytes_len,
        mprotocol: *mprotocol as u8,
        wise_token: *wise_token,
        str_uw: str_uw.iter().map(|(p, v, u)| (*p, v.clone(), u.to_string())).collect(),
        u8s: [*ip_protocol, *ip_tos, *tcp_flags, *min_saving, *out_of_order, *acked_unseen_segment, *syn_set, *close_validated],
        flags,
        ext,
    };
    postcard::to_stdvec(&snap).map_err(|_| Unspillable::Busy)
}

/// Rebuild a session from `encode` output.
pub fn decode(b: &[u8]) -> Option<Session> {
    let snap: Snap = postcard::from_bytes(b).ok()?;
    let g = REG.read().unwrap();
    let empty = Registry::default();
    let r = g.as_ref().unwrap_or(&empty);
    let mut id = [0u8; SESSIONID_LEN];
    id.copy_from_slice(snap.session_id.get(..SESSIONID_LEN)?);
    let mp = mproto_from(snap.mprotocol);
    let mut s = Session::new(SessionId(id), mp, snap.u16s[5], snap.created);
    s.first_packet = TimeVal { sec: snap.first_packet.0, usec: snap.first_packet.1 };
    s.last_packet = TimeVal { sec: snap.last_packet.0, usec: snap.last_packet.1 };
    s.addr1 = snap.addr1;
    s.addr2 = snap.addr2;
    s.bytes = snap.bytes;
    s.databytes = snap.databytes;
    s.total_databytes = snap.total_databytes;
    s.first_file_pos = snap.first_file_pos;
    let t = snap.tcp;
    if !t.segs.is_empty() {
        s.tcp.segs.extend(t.segs.into_iter().map(|(dir, seq, ack, data)| TcpSeg { dir, seq, ack, data }));
    }
    s.tcp.syn_time = t.syn_time;
    s.tcp.ack_time = t.ack_time;
    s.tcp.syn_seq = t.syn_seq;
    s.tcp.tcp_seq = t.tcp_seq;
    s.tcp.syn_ack_seq = t.syn_ack_seq;
    s.tcp.syn_isn = t.syn_isn;
    s.tcp.flag_cnt = t.flag_cnt;
    s.tcp.tcp_state = t.tcp_state;
    s.tcp.src_isn_cnt = t.src_isn_cnt;
    s.tcp.syn_seen = t.syn_seen;
    s.tcp.syn_ack_seen = t.syn_ack_seen;
    s.tcp.syn_validated = t.syn_validated;
    s.tcp.syn_ack_validated = t.syn_ack_validated;
    for f in snap.fields {
        s.fields.insert(field::reintern(field_restore(f, r)?));
    }
    for p in snap.parsers {
        let parser = match p.state {
            None => None,
            Some((id, b)) => Some((r.parser_dec.get(id as usize)?)(&b)?),
        };
        s.parsers.push(ParserSlot { name: static_name(&p.name), uw: p.uw, parser, active: p.active });
    }
    s.pos = PosBuf::from_raw(snap.pos.0, &snap.pos.1);
    s.root_id = match snap.root_id {
        None => RootId::None,
        Some(None) => RootId::Pending,
        Some(Some(x)) => RootId::Id(x),
    };
    if let Some((chunks, tsn, init_tag)) = snap.sctp {
        s.sctp.chunks = chunks.into_iter().map(|(data, which, tsn, proto_id, flags)| SctpChunk { data, which, tsn, proto_id, flags }).collect();
        s.sctp.tsn = tsn;
        s.sctp.init_tag = init_tag;
    }
    s.packets = snap.packets;
    s.first_file_idx = snap.first_file_idx;
    s.last_file_num = snap.last_file_num;
    [s.port1, s.port2, s.segments, s.stop_saving, s.ethertype, s.max_packets] = snap.u16s;
    s.icmp_info = snap.icmp_info;
    s.consumed = snap.consumed;
    s.first_bytes = snap.first_bytes;
    s.first_bytes_len = snap.first_bytes_len;
    [s.ip_protocol, s.ip_tos, s.tcp_flags, s.min_saving, s.out_of_order, s.acked_unseen_segment, s.syn_set, s.close_validated] = snap.u8s;
    let f = |i: u8| snap.flags & (1 << i) != 0;
    s.have_tcp_session = f(0);
    s.stop_spi = f(1);
    s.closing_q = f(2);
    s.stop_tcp = f(3);
    s.mid_save = f(4);
    s.v6 = f(5);
    s.pending_close = f(6);
    s.want_tcpq = f(7);
    s.wise_token = snap.wise_token;
    s.str_uw = snap.str_uw.into_iter().map(|(p, v, u)| (p, v, static_name(&u))).collect();
    if let Some(e) = snap.ext {
        let (_, dec) = EXT.get()?;
        if !dec(&e, &mut s) {
            return None;
        }
    }
    Some(s)
}

// ------------------------------------------------------------------------------------- file

const REGION_BITS: u32 = 20;

/// Location of a spilled record: offset (40 bits, 1 TiB) and length (24 bits) packed in 8 bytes.
#[derive(Clone, Copy, Debug)]
pub struct SpillRef(u64);

/// Largest encoded session that is spilled (bigger ones stay in RAM).
pub const MAX_RECORD: usize = (1 << 24) - 64;

impl SpillRef {
    fn new(off: u64, len: usize) -> SpillRef {
        SpillRef((off << 24) | len as u64)
    }
    pub fn off(self) -> u64 {
        self.0 >> 24
    }
    #[allow(clippy::len_without_is_empty)] // a packed (offset, length) reference, never "empty"
    pub fn len(self) -> u32 {
        (self.0 & 0xff_ffff) as u32
    }
}

/// One shard's spill file.
pub struct SpillFile {
    file: std::fs::File,
    end: u64,
    live_records: u64,
    pub live_bytes: u64,
    /// live records touching each 1 MiB region
    regions: Vec<u32>,
    comp: zstd::bulk::Compressor<'static>,
    buf: Vec<u8>,
    /// start of the range not yet written back and dropped from the page cache
    synced: u64,
    /// Records not yet written: they start at file offset `wbuf_off` (= `end - wbuf.len()`). Spill
    /// writes are batched into one `pwrite` per `WBUF` bytes.
    wbuf: Vec<u8>,
    wbuf_off: u64,
}

/// Spill write batch size.
const WBUF: usize = 256 << 10;

/// Write back and drop spill pages from the page cache every this many bytes: dirty/writeback page cache
/// is charged to the cgroup and cannot be reclaimed quickly, so it must stay small.
const SYNC_EVERY: u64 = 4 << 20;

impl SpillFile {
    /// Create (and immediately unlink) a spill file in `dir`.
    pub fn create(dir: &str, shard: usize, level: i32) -> std::io::Result<SpillFile> {
        std::fs::create_dir_all(dir)?;
        let path = std::path::Path::new(dir).join(format!("ark-ingest-spill-{}-{shard}.bin", std::process::id()));
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&path)?;
        let _ = std::fs::remove_file(&path);
        Ok(SpillFile {
            file,
            end: 0,
            live_records: 0,
            live_bytes: 0,
            regions: Vec::new(),
            comp: zstd::bulk::Compressor::new(level)?,
            buf: Vec::new(),
            synced: 0,
            wbuf: Vec::new(),
            wbuf_off: 0,
        })
    }

    /// Write one record; `Err` (e.g. disk full) leaves nothing allocated.
    pub fn write(&mut self, data: &[u8]) -> std::io::Result<SpillRef> {
        self.buf.clear();
        let c = self.comp.compress(data)?;
        if c.len() + 5 < data.len() {
            self.buf.push(1);
            self.buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            self.buf.extend_from_slice(&c);
        } else {
            self.buf.push(0);
            self.buf.extend_from_slice(data);
        }
        let r = SpillRef::new(self.end, self.buf.len());
        if self.wbuf.is_empty() {
            self.wbuf_off = self.end;
        }
        if self.wbuf.len() + self.buf.len() > WBUF {
            self.flush_wbuf()?;
            self.wbuf_off = self.end;
        }
        self.wbuf.extend_from_slice(&self.buf);
        self.end += r.len() as u64;
        if self.wbuf.len() >= WBUF {
            self.flush_wbuf()?;
        }
        if self.end - self.synced >= SYNC_EVERY && self.wbuf.is_empty() {
            self.writeback();
        }
        self.live_records += 1;
        self.live_bytes += r.len() as u64;
        let (a, b) = Self::span(r);
        if self.regions.len() <= b {
            self.regions.resize(b + 1, 0);
        }
        for x in &mut self.regions[a..=b] {
            *x += 1;
        }
        Ok(r)
    }

    fn span(r: SpillRef) -> (usize, usize) {
        ((r.off() >> REGION_BITS) as usize, ((r.off() + r.len().max(1) as u64 - 1) >> REGION_BITS) as usize)
    }

    /// Write the batched records. On error the batch is kept (and retried with the next write).
    fn flush_wbuf(&mut self) -> std::io::Result<()> {
        if self.wbuf.is_empty() {
            return Ok(());
        }
        self.file.write_all_at(&self.wbuf, self.wbuf_off)?;
        self.wbuf_off += self.wbuf.len() as u64;
        self.wbuf.clear();
        if self.wbuf.capacity() > 2 * WBUF {
            self.wbuf.shrink_to(WBUF);
        }
        Ok(())
    }

    /// Read a record back and release its space.
    pub fn take(&mut self, r: SpillRef) -> std::io::Result<Vec<u8>> {
        let mut b = vec![0u8; r.len() as usize];
        if !self.wbuf.is_empty() && r.off() >= self.wbuf_off {
            let s = (r.off() - self.wbuf_off) as usize;
            b.copy_from_slice(&self.wbuf[s..s + r.len() as usize]);
        } else {
            self.file.read_exact_at(&mut b, r.off())?;
        }
        self.release(r);
        if b.first() == Some(&1) && b.len() >= 5 {
            let n = u32::from_le_bytes([b[1], b[2], b[3], b[4]]) as usize;
            return zstd::bulk::decompress(&b[5..], n);
        }
        b.remove(0);
        Ok(b)
    }

    fn release(&mut self, r: SpillRef) {
        self.live_records -= 1;
        self.live_bytes -= r.len() as u64;
        if self.live_records == 0 {
            let _ = self.file.set_len(0);
            self.end = 0;
            self.synced = 0;
            self.wbuf.clear();
            self.wbuf_off = 0;
            self.regions.clear();
            return;
        }
        let (a, b) = Self::span(r);
        let cur = (self.end >> REGION_BITS) as usize;
        for k in a..=b {
            self.regions[k] -= 1;
            // only regions completely on disk (not in the write batch) are punched
            let written = if self.wbuf.is_empty() { self.end } else { self.wbuf_off };
            if self.regions[k] == 0 && k < cur && ((k as u64 + 1) << REGION_BITS) <= written {
                punch(&self.file, (k as u64) << REGION_BITS, 1 << REGION_BITS);
            }
        }
    }

    /// Write back the pages written since the last call and drop them from the page cache.
    fn writeback(&mut self) {
        use std::os::fd::AsRawFd;
        let fd = self.file.as_raw_fd();
        let (off, len) = (self.synced as i64, (self.end - self.synced) as i64);
        // SAFETY: plain syscalls on an owned fd.
        unsafe {
            libc::sync_file_range(fd, off, len, libc::SYNC_FILE_RANGE_WAIT_BEFORE | libc::SYNC_FILE_RANGE_WRITE | libc::SYNC_FILE_RANGE_WAIT_AFTER);
            libc::posix_fadvise(fd, off, len, libc::POSIX_FADV_DONTNEED);
        }
        self.synced = self.end;
    }

    /// Bytes the file occupies on disk.
    pub fn disk_bytes(&self) -> u64 {
        use std::os::unix::fs::MetadataExt;
        self.file.metadata().map(|m| m.blocks() * 512).unwrap_or(0)
    }
}

fn punch(f: &std::fs::File, off: u64, len: u64) {
    use std::os::fd::AsRawFd;
    // SAFETY: plain fallocate on an owned fd.
    unsafe {
        libc::fallocate(f.as_raw_fd(), libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE, off as i64, len as i64);
    }
}

// ------------------------------------------------------------------------------------- serde helpers

/// `#[serde(with = "...")]` helpers for parser state that serde cannot derive directly.
///
/// * `static_str`, `opt_static_str`, `opt_static_str2`: `&'static str` values (always drawn from a
///   finite set of literals/tables) are written as strings and re-interned with [`static_name`].
/// * `hash2`, `opt_hash2`: `[H; 2]` / `[Option<H>; 2]` RustCrypto hashers (md-5, sha2) through
///   digest's `SerializableState`, so a mid-body hash resumes exactly where it stopped.
pub mod with {
    /// `&'static str` behind an alias: serde derive would otherwise implicitly borrow it (`'de: 'static`).
    pub type StaticStr = &'static str;

    use md5::digest::common::hazmat::{SerializableState, SerializedState};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub mod static_str {
        use super::*;
        pub fn serialize<S: Serializer>(v: &&'static str, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(v)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<&'static str, D::Error> {
            Ok(crate::spill::static_name(&String::deserialize(d)?))
        }
    }

    pub mod opt_static_str {
        use super::*;
        pub fn serialize<S: Serializer>(v: &Option<&'static str>, s: S) -> Result<S::Ok, S::Error> {
            v.serialize(s)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<&'static str>, D::Error> {
            Ok(Option::<String>::deserialize(d)?.map(|x| crate::spill::static_name(&x)))
        }
    }

    pub mod opt_static_str2 {
        use super::*;
        pub fn serialize<S: Serializer>(v: &[Option<&'static str>; 2], s: S) -> Result<S::Ok, S::Error> {
            v.serialize(s)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[Option<&'static str>; 2], D::Error> {
            let [a, b] = <[Option<String>; 2]>::deserialize(d)?;
            Ok([a.map(|x| crate::spill::static_name(&x)), b.map(|x| crate::spill::static_name(&x))])
        }
    }

    fn ser_state<H: SerializableState>(h: &H) -> Vec<u8> {
        h.serialize().as_slice().to_vec()
    }

    fn de_state<H: SerializableState, E: Error>(b: &[u8]) -> Result<H, E> {
        let a = SerializedState::<H>::try_from(b).map_err(|_| E::custom("hash state length"))?;
        H::deserialize(&a).map_err(|_| E::custom("hash state"))
    }

    pub mod hash2 {
        use super::*;
        pub fn serialize<H: SerializableState, S: Serializer>(v: &[H; 2], s: S) -> Result<S::Ok, S::Error> {
            [ser_state(&v[0]), ser_state(&v[1])].serialize(s)
        }
        pub fn deserialize<'de, H: SerializableState, D: Deserializer<'de>>(d: D) -> Result<[H; 2], D::Error> {
            let [a, b] = <[Vec<u8>; 2]>::deserialize(d)?;
            Ok([de_state(&a)?, de_state(&b)?])
        }
    }

    pub mod opt_hash2 {
        use super::*;
        pub fn serialize<H: SerializableState, S: Serializer>(v: &[Option<H>; 2], s: S) -> Result<S::Ok, S::Error> {
            [v[0].as_ref().map(ser_state), v[1].as_ref().map(ser_state)].serialize(s)
        }
        pub fn deserialize<'de, H: SerializableState, D: Deserializer<'de>>(d: D) -> Result<[Option<H>; 2], D::Error> {
            let [a, b] = <[Option<Vec<u8>>; 2]>::deserialize(d)?;
            Ok([a.map(|x| de_state(&x)).transpose()?, b.map(|x| de_state(&x)).transpose()?])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    /// Spill `s` and restore it; the restored session must re-encode identically.
    fn roundtrip(s: &Session) -> Session {
        let b = encode(s).expect("session should be spillable");
        let r = decode(&b).expect("decode");
        assert_eq!(encode(&r).unwrap(), b);
        r
    }

    /// Feed `first`, spill, then feed `rest` to both the original and the restored session: both
    /// must end in the same state.
    fn check(mut s: Session, classify: fn(&mut Session, &[u8], usize), first: &[(&[u8], usize)], rest: &[(&[u8], usize)]) -> Session {
        for (i, (d, w)) in first.iter().enumerate() {
            if i == 0 {
                classify(&mut s, d, *w);
            }
            s.process_data(d, *w);
        }
        let mut r = roundtrip(&s);
        for (d, w) in rest {
            s.process_data(d, *w);
            r.process_data(d, *w);
        }
        assert_eq!(encode(&s).unwrap(), encode(&r).unwrap());
        s.parsers_save(true);
        r.parsers_save(true);
        assert_eq!(encode(&s).unwrap(), encode(&r).unwrap());
        r
    }

    #[test]
    fn http_mid_body_hash() {
        let req: &[u8] = b"POST /x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 10\r\n\r\nhello";
        let r = check(
            testutil::session(),
            crate::parsers::classify_tcp,
            &[(req, 0)],
            &[(b"world", 0), (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 1)],
        );
        assert!(r.has_protocol("http"));
        assert!(testutil::strs(&r, "http.md5").contains(&"fc5e038d38a57032085441e7fe7010b0".to_string()));
    }

    #[test]
    fn smtp_mid_base64() {
        let c1: &[u8] = b"EHLO me.example\r\nMAIL FROM:<a@b.com>\r\nRCPT TO:<c@d.com>\r\nDATA\r\nSubject: hi\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Transfer-Encoding: base64\r\n\r\nUEsDBA";
        let c2: &[u8] = b"oAAAAAAA==\r\n--XX--\r\n.\r\nQUIT\r\n";
        let r = check(testutil::session(), crate::parsers::classify_tcp, &[(b"220 x SMTP\r\n", 1), (c1, 0)], &[(c2, 0)]);
        assert!(r.has_protocol("smtp"));
    }

    #[test]
    fn dns_object() {
        let q = testutil::hex("123401000001000000000000076578616d706c6503636f6d0000010001");
        let a = testutil::hex("123481800001000100000000076578616d706c6503636f6d0000010001c00c000100010000003c000401020304");
        let r = check(testutil::session_with(17, 40000, 53), crate::parsers::classify_udp, &[(&q, 0), (&a, 1)], &[]);
        assert!(r.has_protocol("dns"));
    }

    #[test]
    fn static_str_interned() {
        let a = static_name("text/plain");
        assert!(std::ptr::eq(a, static_name(&String::from("text/plain"))));
    }
}
