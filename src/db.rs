//! Session document builder (capture/db.c arkime_db_save_session).

use base64::Engine as _;
use sha1::{Digest, Sha1};

use crate::config::{Config, Rotate};
use crate::corefields::core;
use crate::field::{self, FieldVal, flags};
use crate::geo::{GeoInfo, geo};
use crate::json::{fmt_f, js0n_str, js0n_str_unquoted};
use crate::packet::SesType;
use crate::session::{RootId, Session, tcpflag};

/// One saved document.
pub struct Doc {
    pub index: String,
    pub id: Option<String>,
    pub body: Vec<u8>,
}

/// (year, month 1-12, mday, hour, yday) of a unix time (UTC), like gmtime.
pub fn gmtime(t: i64) -> (i64, u32, u32, u32, u32) {
    let days = t.div_euclid(86400);
    let rem = t.rem_euclid(86400);
    let hour = (rem / 3600) as u32;
    // civil from days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    const CUM: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let yday = CUM[(m - 1) as usize] + d - 1 + if leap && m > 2 { 1 } else { 0 };
    (year, m, d, hour, yday)
}

pub fn index_suffix(cfg: &Config, t: i64) -> String {
    let (y, m, d, h, yday) = gmtime(t);
    let yy = y.rem_euclid(100);
    match cfg.rotate {
        Rotate::Hourly(n) => format!("{:02}{:02}{:02}h{:02}", yy, m, d, (h / n) * n),
        Rotate::Daily => format!("{:02}{:02}{:02}", yy, m, d),
        Rotate::Weekly => format!("{:02}w{:02}", yy, yday / 7),
        Rotate::Monthly => format!("{:02}m{:02}", yy, m),
    }
}

/// `arkime_db_community_id`
pub fn community_id(s: &Session) -> String {
    let mut h = Sha1::new();
    h.update([0u8, 0]);
    let id = &s.session_id.0;
    let proto = [s.ip_protocol, 0];
    if s.v6 {
        h.update(&id[4..36]);
        h.update(proto);
        h.update(&id[36..40]);
    } else if id[4..8] <= id[8..12] {
        h.update(&id[4..12]);
        h.update(proto);
        h.update(&id[12..16]);
    } else {
        h.update(&id[8..12]);
        h.update(&id[4..8]);
        h.update(proto);
        h.update(&id[14..16]);
        h.update(&id[12..14]);
    }
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

/// `arkime_db_community_id_icmp`
pub fn community_id_icmp(s: &Session) -> String {
    let mut h = Sha1::new();
    h.update([0u8, 0]);
    let port1 = s.icmp_info[0] as u16;
    let mut port2 = s.icmp_info[1] as u16;
    let proto = [s.ip_protocol, 0];
    if s.v6 {
        const MAP: [u8; 19] = [129, 128, 131, 130, 255, 134, 133, 136, 135, 255, 255, 140, 139, 255, 255, 255, 145, 144, 255];
        if port1 >= 128 && ((port1 - 128) as usize) < MAP.len() && MAP[(port1 - 128) as usize] != 255 {
            port2 = MAP[(port1 - 128) as usize] as u16;
        }
        let cmp = s.addr1.cmp(&s.addr2);
        if cmp.is_lt() || (cmp.is_eq() && port1 <= port2) {
            h.update(s.addr1);
            h.update(s.addr2);
            h.update(proto);
            h.update(port1.to_be_bytes());
            h.update(port2.to_be_bytes());
        } else {
            h.update(s.addr2);
            h.update(s.addr1);
            h.update(proto);
            h.update(port2.to_be_bytes());
            h.update(port1.to_be_bytes());
        }
    } else {
        const MAP: [u8; 19] = [8, 255, 255, 255, 255, 255, 255, 255, 0, 10, 9, 255, 255, 14, 13, 16, 15, 18, 17];
        if (port1 as usize) < MAP.len() && MAP[port1 as usize] != 255 {
            port2 = MAP[port1 as usize] as u16;
        }
        let cmp = s.addr1[12..16].cmp(&s.addr2[12..16]);
        if cmp.is_lt() || (cmp.is_eq() && port1 < port2) {
            h.update(&s.addr1[12..16]);
            h.update(&s.addr2[12..16]);
            h.update(proto);
            h.update(port1.to_be_bytes());
            h.update(port2.to_be_bytes());
        } else {
            h.update(&s.addr2[12..16]);
            h.update(&s.addr1[12..16]);
            h.update(proto);
            h.update(port2.to_be_bytes());
            h.update(port1.to_be_bytes());
        }
    }
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

fn is_v4mapped(a: &[u8; 16]) -> bool {
    a[..10] == [0; 10] && a[10] == 0xff && a[11] == 0xff
}

pub fn ip_str(a: &[u8; 16]) -> String {
    if is_v4mapped(a) { format!("{}.{}.{}.{}", a[12], a[13], a[14], a[15]) } else { std::net::Ipv6Addr::from(*a).to_string() }
}

/// Display of a session address without an intermediate String (same text as [`ip_str`]).
pub struct Ip<'a>(pub &'a [u8; 16]);

impl std::fmt::Display for Ip<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let a = self.0;
        if is_v4mapped(a) { write!(f, "{}.{}.{}.{}", a[12], a[13], a[14], a[15]) } else { std::fmt::Display::fmt(&std::net::Ipv6Addr::from(*a), f) }
    }
}

/// `fmt::Write` into a document buffer (no temporary String, no io adapter).
struct W<'a>(&'a mut Vec<u8>);

impl std::fmt::Write for W<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// `w!(out, "fmt", args..)` appends formatted text to `out` (`Vec<u8>` or `&mut Vec<u8>`).
macro_rules! w {
    ($out:expr, $($a:tt)*) => {
        let _ = std::fmt::Write::write_fmt(&mut W(std::borrow::BorrowMut::<Vec<u8>>::borrow_mut(&mut $out)), format_args!($($a)*));
    };
}

fn push(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
}

fn rewind(out: &mut Vec<u8>) {
    out.pop();
}

fn geo_obj(out: &mut Vec<u8>, g: &GeoInfo) {
    if g.country.is_some() || g.region.is_some() || g.city.is_some() {
        push(out, "\"geo\":{");
        if let Some(c) = &g.country {
            w!(*out, "\"country_iso_code\":\"{c}\",");
        }
        if let Some(r) = &g.region {
            w!(*out, "\"region_iso_code\":\"{r}\",");
        }
        if let Some(c) = &g.city {
            push(out, "\"city_name\":\"");
            js0n_str_unquoted(out, c.as_bytes(), true);
            push(out, "\",");
        }
        rewind(out);
        push(out, "},");
    }
    if let Some(a) = &g.asn {
        w!(*out, "\"as\":{{\"number\":{},\"full\":\"AS{} ", g.as_num, g.as_num);
        js0n_str_unquoted(out, a.as_bytes(), true);
        push(out, "\",\"organization\":{\"name\":\"");
        js0n_str_unquoted(out, a.as_bytes(), true);
        push(out, "\"}},");
    }
}

fn str_hash(out: &mut Vec<u8>, s: &Session, id: field::FieldId, fl: u32, db: &str) {
    if let Some(f) = s.field(id)
        && let FieldVal::StrHash(m) = &f.val
    {
        if fl & flags::CNT != 0 {
            w!(*out, "\"{db}Cnt\":{},", m.len());
        }
        if fl & flags::ECS_CNT != 0 {
            w!(*out, "\"{db}-cnt\":{},", m.len());
        }
        w!(*out, "\"{db}\":[");
        for (v, u8f) in m {
            js0n_str(out, v, *u8f || fl & flags::FORCE_UTF8 != 0);
            out.push(b',');
        }
        rewind(out);
        push(out, "],");
    }
}

/// Key of the `*Tokens` copy of field `pos`, when the sessions store needs capture to write it.
fn tokens_key<'a>(cfg: &Config, reg: &'a field::FieldRegistry, pos: usize) -> Option<&'a str> {
    if !cfg.doc_tokens {
        return None;
    }
    reg.tokens.get(&pos).map(|s| s.as_str())
}

/// Arkime 7 db.c arkime_db_export_tokens_str: ES's wordSplit analyzer (pattern tokenizer on
/// `[^A-Za-z0-9_]`, lowercased) as `"key":["tok",...],`.
pub fn tokens<'a>(out: &mut Vec<u8>, key: &str, vals: impl Iterator<Item = &'a [u8]>) {
    w!(*out, "\"{key}\":[");
    for v in vals {
        // C string semantics: the value ends at a NUL
        let v = &v[..memchr::memchr(0, v).unwrap_or(v.len())];
        for tok in v.split(|c| !(c.is_ascii_alphanumeric() || *c == b'_')).filter(|t| !t.is_empty()) {
            out.push(b'"');
            out.extend(tok.iter().map(|c| c.to_ascii_lowercase()));
            out.extend_from_slice(b"\",");
        }
    }
    if out.last() == Some(&b',') {
        rewind(out);
    }
    push(out, "],");
}

/// How session document ids are made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IdMode {
    /// `--tests` output: stable stand-in id (sha1 of session id + times).
    #[default]
    Legacy,
    /// Upstream default: `<suffix>-` + base64url(2 bytes + 16 random bytes).
    Arkime,
    /// PLAN §4.8.2: `<suffix>-` + base64url(blake3(node, session key, first packet ts + provenance, segment))[..24].
    Deterministic,
}

/// Input-file provenance table shared by the dispatcher (appends) and the shards (reads).
pub type Provenance = std::sync::Arc<std::sync::RwLock<Vec<[u8; 32]>>>;

/// Rewrites a session's raw `packetPos` (markers + absolute positions) before it is stored
/// (`localPcapIndex`: index-file triples, written raw like Arkime with gapPacketPos off).
pub type PacketPosHook = std::sync::Arc<dyn Fn(&[i64]) -> Vec<i64> + Send + Sync>;

/// Per-shard document context: id generation and save accounting.
#[derive(Default)]
pub struct DocCtx {
    pub id_mode: IdMode,
    /// Interface/node identity mixed into deterministic ids.
    pub node: String,
    /// Per stream file index: 32-byte provenance (content fingerprint of the input file), shared by shards.
    pub provenance: Provenance,
    /// Per stream file index: `filenameOps` of that input, shared by shards.
    pub file_ops: crate::ipconf::FileOps,
    /// Skip sessions without recorded packet positions (Arkime's non-dryrun rule).
    pub require_pos: bool,
    rand_seed: [u8; 32],
    rand_ctr: u64,
    pid: [u8; 2],
    /// Documents built and their JSON bytes (`totalSessions`, `totalSessionBytes`).
    pub saved: u64,
    pub saved_bytes: u64,
    /// `localPcapIndex` (`Storage::packet_pos_hook`).
    pub packet_pos_hook: Option<PacketPosHook>,
}

impl DocCtx {
    pub fn new(id_mode: IdMode, node: &str, require_pos: bool) -> DocCtx {
        let mut seed = [0u8; 32];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut seed);
        }
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        for (i, b) in t.to_le_bytes().iter().enumerate() {
            seed[16 + i] ^= *b;
        }
        let pid = (std::process::id() & 0xffff) as u16;
        DocCtx { id_mode, node: node.to_string(), require_pos, rand_seed: seed, pid: pid.to_le_bytes(), ..Default::default() }
    }

    /// Context for shard `k`: same settings and provenance table, own random stream, zero counters.
    pub fn for_shard(&self, k: usize) -> DocCtx {
        let mut seed = self.rand_seed;
        seed[0] ^= k as u8;
        seed[1] ^= (k >> 8) as u8;
        DocCtx {
            id_mode: self.id_mode,
            node: self.node.clone(),
            provenance: self.provenance.clone(),
            file_ops: self.file_ops.clone(),
            require_pos: self.require_pos,
            rand_seed: seed,
            rand_ctr: 0,
            pid: self.pid,
            saved: 0,
            saved_bytes: 0,
            packet_pos_hook: self.packet_pos_hook.clone(),
        }
    }

    fn make_id(&mut self, suffix: &str, s: &Session) -> String {
        let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
        match self.id_mode {
            IdMode::Legacy => make_id(suffix, s),
            IdMode::Arkime => {
                self.rand_ctr += 1;
                let mut h = blake3::Hasher::new_keyed(&self.rand_seed);
                h.update(&self.rand_ctr.to_le_bytes());
                let r = h.finalize();
                let mut b = [0u8; 18];
                b[..2].copy_from_slice(&self.pid);
                b[2..].copy_from_slice(&r.as_bytes()[..16]);
                format!("{suffix}-{}", b64.encode(b))
            }
            IdMode::Deterministic => {
                let mut h = blake3::Hasher::new();
                h.update(b"ark-ingest/v1");
                h.update(&(self.node.len() as u32).to_le_bytes());
                h.update(self.node.as_bytes());
                let key = s.session_id.as_bytes();
                h.update(&(key.len() as u32).to_le_bytes());
                h.update(key);
                h.update(&s.first_packet.sec.to_le_bytes());
                h.update(&s.first_packet.usec.to_le_bytes());
                let prov = self.provenance.read().map(|v| v.get(s.first_file_idx as usize).copied()).ok().flatten().unwrap_or([0; 32]);
                h.update(&prov);
                h.update(&s.first_file_pos.to_le_bytes());
                h.update(&s.segments.to_le_bytes());
                let d = h.finalize();
                let e = b64.encode(d.as_bytes());
                format!("{suffix}-{}", &e[..24])
            }
        }
    }
}

/// Deterministic stand-in for Arkime's random document id (used only for rootId linkage in `--tests`).
fn make_id(prefix: &str, s: &Session) -> String {
    let mut h = Sha1::new();
    h.update(s.session_id.as_bytes());
    h.update(s.first_packet.sec.to_le_bytes());
    h.update(s.first_packet.usec.to_le_bytes());
    h.update(s.created.to_le_bytes());
    let d = h.finalize();
    format!("{}-{}", prefix, base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&d[..18]))
}

/// `arkime_db_save_session`. Returns the document (if any) and releases non-linked fields.
pub fn save_session(cfg: &Config, ctx: &mut DocCtx, s: &mut Session, final_: bool) -> Option<Doc> {
    if let Some(h) = crate::parsers::session_hooks() {
        (h.save)(s, final_); // `arkime_session_save` named funcs run before anything else
    }
    if s.stop_spi {
        return None;
    }
    if ctx.require_pos && s.pos.is_empty() {
        return None;
    }
    if s.packets[0] + s.packets[1] < s.min_saving as u32 {
        return None;
    }
    s.segments = s.segments.wrapping_add(1);
    let suffix = index_suffix(cfg, s.last_packet.sec);
    let mut id = None;
    if cfg.auto_generate_id != 1 || cfg.doc_index_in_doc || s.root_id == RootId::Pending {
        let x = ctx.make_id(&suffix, s);
        if s.root_id == RootId::Pending {
            s.root_id = RootId::Id(x.clone());
        }
        if cfg.auto_generate_id != 1 || cfg.doc_index_in_doc {
            id = Some(x);
        }
    }

    if s.first_packet.sec < 10 {
        s.first_packet.sec += 10;
        s.last_packet.sec += 10;
    } else if s.last_packet.sec < 10 {
        s.last_packet.sec += 10;
    }
    let first_ms = (s.first_packet.sec as u64).wrapping_mul(1000).wrapping_add(s.first_packet.usec as u64 / 1000);
    let last_ms = (s.last_packet.sec as u64).wrapping_mul(1000).wrapping_add(s.last_packet.usec as u64 / 1000);

    let mut out: Vec<u8> = Vec::with_capacity(2048);
    out.push(b'{');
    let diff = if first_ms <= last_ms {
        w!(out, "\"packetRange\":{{\"gte\":{first_ms},\"lte\":{last_ms}}},");
        last_ms - first_ms
    } else {
        w!(out, "\"packetRange\":{{\"gte\":{last_ms},\"lte\":{first_ms}}},");
        first_ms - last_ms
    };
    w!(out, "\"firstPacket\":{first_ms},\"lastPacket\":{last_ms},\"length\":{diff},\"ipProtocol\":{},", s.ip_protocol);
    if s.ethertype != 0 {
        w!(out, "\"ethertype\":{},", s.ethertype);
    }
    let index = format!("{}{}", cfg.sessions_index, suffix);
    if cfg.doc_index_in_doc {
        // Arkime 7 db.c sendIndexInDoc (ClickHouse, kafkaMsgFormat=doc)
        w!(out, "\"index\":\"{index}\",");
        if let Some(id) = &id {
            w!(out, "\"_id\":\"{id}\",");
        }
    }
    if s.ip_protocol == 6 {
        let c = &s.tcp.flag_cnt;
        w!(
            out,
            "\"tcpflags\":{{\"syn\":{},\"syn-ack\":{},\"ack\":{},\"psh\":{},\"fin\":{},\"rst\":{},\"urg\":{},\"ece\":{},\"cwr\":{},\"ae\":{},\"srcZero\":{},\"dstZero\":{}}},",
            c[tcpflag::SYN],
            c[tcpflag::SYN_ACK],
            c[tcpflag::ACK],
            c[tcpflag::PSH],
            c[tcpflag::FIN],
            c[tcpflag::RST],
            c[tcpflag::URG],
            c[tcpflag::ECE],
            c[tcpflag::CWR],
            c[tcpflag::AE],
            c[tcpflag::SRC_ZERO],
            c[tcpflag::DST_ZERO]
        );
        let t = &s.tcp;
        if t.syn_time != 0 && t.ack_time != 0 {
            w!(out, "\"initRTT\":{},", t.ack_time.wrapping_sub(t.syn_time) / 2);
        }
        if t.syn_time != 0 || c[tcpflag::SYN_ACK] != 0 {
            push(&mut out, "\"tcpseq\":{");
            if t.syn_time != 0 {
                w!(out, "\"src\":{},", t.syn_seq[0]);
            }
            if c[tcpflag::SYN_ACK] != 0 {
                w!(out, "\"dst\":{}", t.syn_seq[1]);
            } else {
                rewind(&mut out);
            }
            push(&mut out, "},");
            w!(out, "\"tcpSynValidated\":{},", if t.syn_validated != 0 { "true" } else { "false" });
            w!(out, "\"tcpSynAckValidated\":{},", if t.syn_ack_validated != 0 { "true" } else { "false" });
            if t.src_isn_cnt != 0 {
                w!(out, "\"srcISNCnt\":{},", t.src_isn_cnt);
            }
        }
    }
    for (dir, name) in [(0usize, "srcPayload8"), (1, "dstPayload8")] {
        if s.first_bytes_len[dir] > 0 {
            w!(out, "\"{name}\":\"");
            for b in &s.first_bytes[dir][..s.first_bytes_len[dir] as usize] {
                w!(out, "{b:02x}");
            }
            push(&mut out, "\",");
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    w!(out, "\"@timestamp\":{now},");

    let reg = field::registry();
    let cf = core();
    let mac_flags = |id: field::FieldId| reg.info(id).map(|i| i.flags).unwrap_or(0);
    if s.ip_protocol != 0 {
        let (a1, a2) = (s.addr1, s.addr2);
        let g1 = crate::ipconf::geo_lookup(Some(&mut *s), &a1);
        let g2 = crate::ipconf::geo_lookup(Some(&mut *s), &a2);
        w!(out, "\"source\":{{\"ip\":\"{}\",\"port\":{},\"bytes\":{},\"packets\":{},", Ip(&s.addr1), s.port1, s.bytes[0], s.packets[0]);
        geo_obj(&mut out, &g1);
        str_hash(&mut out, s, cf.mac1, flags::ECS_CNT | (mac_flags(cf.mac1) & flags::FORCE_UTF8), "mac");
        rewind(&mut out);
        push(&mut out, "},");
        w!(out, "\"destination\":{{\"ip\":\"{}\",\"port\":{},\"bytes\":{},\"packets\":{},", Ip(&s.addr2), s.port2, s.bytes[1], s.packets[1]);
        geo_obj(&mut out, &g2);
        str_hash(&mut out, s, cf.mac2, flags::ECS_CNT | (mac_flags(cf.mac2) & flags::FORCE_UTF8), "mac");
        rewind(&mut out);
        push(&mut out, "},");
        if let Some(r) = &g1.rir {
            w!(out, "\"srcRIR\":\"{r}\",");
        }
        if let Some(r) = &g2.rir {
            w!(out, "\"dstRIR\":\"{r}\",");
        }
    } else {
        w!(out, "\"source\":{{\"bytes\":{},\"packets\":{},", s.bytes[0], s.packets[0]);
        str_hash(&mut out, s, cf.mac1, flags::ECS_CNT, "mac");
        rewind(&mut out);
        push(&mut out, "},");
        w!(out, "\"destination\":{{\"bytes\":{},\"packets\":{},", s.bytes[1], s.packets[1]);
        str_hash(&mut out, s, cf.mac2, flags::ECS_CNT, "mac");
        rewind(&mut out);
        push(&mut out, "},");
    }
    w!(out, "\"network\":{{\"packets\":{},\"bytes\":{}", s.packets[0].wrapping_add(s.packets[1]), s.bytes[0].wrapping_add(s.bytes[1]));
    if s.ses == SesType::Icmp {
        w!(out, ",\"community_id\":\"1:{}\"", community_id_icmp(s));
    } else if s.ses != SesType::Other {
        w!(out, ",\"community_id\":\"1:{}\"", community_id(s));
    }
    if let Some(f) = s.field(cf.vlan)
        && let FieldVal::IntArray(a) = &f.val
    {
        push(&mut out, ",\"vlan\":{");
        w!(out, "\"id-cnt\":{},\"id\":[", a.len());
        for v in a {
            w!(out, "{},", *v as u32);
        }
        rewind(&mut out);
        push(&mut out, "]}");
    }
    push(&mut out, "},");
    w!(out, "\"client\":{{\"bytes\":{}}},", s.databytes[0]);
    w!(out, "\"server\":{{\"bytes\":{}}},", s.databytes[1]);
    w!(out, "\"totDataBytes\":{},\"segmentCnt\":{},\"node\":\"{}\",", s.databytes[0].wrapping_add(s.databytes[1]), s.segments, cfg.node_name);
    if let RootId::Id(r) = &s.root_id {
        w!(out, "\"rootId\":\"{r}\",");
    }
    let (mut file_pos, file_len, file_num) = s.pos.decode(cfg.enable_packet_len);
    if let Some(h) = &ctx.packet_pos_hook {
        file_pos = h(&file_pos);
    }
    push(&mut out, "\"packetPos\":[");
    if cfg.gap_packet_pos && ctx.packet_pos_hook.is_none() {
        let (mut last, mut lastgap) = (0i64, 0i64);
        // The viewer does not reset its last gap on a file marker, so the first value after a
        // marker must never be the "same gap" 0 (cannot happen for real offsets, which are >= 24).
        let mut after_marker = false;
        for (i, &fpos) in file_pos.iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            if fpos < 0 {
                last = 0;
                lastgap = 0;
                after_marker = true;
                push(&mut out, &fpos.to_string());
            } else {
                let first = std::mem::replace(&mut after_marker, false);
                if fpos - last == lastgap && !first {
                    out.push(b'0');
                } else {
                    lastgap = fpos - last;
                    push(&mut out, &lastgap.to_string());
                }
                last = fpos;
            }
        }
    } else {
        for (i, fpos) in file_pos.iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            push(&mut out, &fpos.to_string());
        }
    }
    push(&mut out, "],");
    if cfg.enable_packet_len {
        push(&mut out, "\"packetLen\":[");
        for (i, l) in file_len.iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            push(&mut out, &l.to_string());
        }
        push(&mut out, "],");
    }
    push(&mut out, "\"fileId\":[");
    for (i, n) in file_num.iter().enumerate() {
        if i != 0 {
            out.push(b',');
        }
        push(&mut out, &n.to_string());
    }
    push(&mut out, "],");

    let fps = s.first_packet.sec;
    let mut in_group: Option<&str> = None;
    // the session's fields in emission (db name) order
    // Next present field in emission order each time: [override-ips] lookups below may add fields (tags).
    let mut last_rank: i64 = -1;
    let mut drop_pos: Vec<usize> = Vec::new();
    loop {
        let next = s.fields.iter().map(|f| (reg.rank[f.pos()], f.pos())).filter(|&(r, _)| r as i64 > last_rank).min();
        let Some((r, pos)) = next else { break };
        last_rank = r as i64;
        let info = &reg.infos[pos];
        let fl = info.flags;
        if fl & (flags::DISABLED | flags::NOSAVE) != 0 {
            continue;
        }
        let free_field = final_ || fl & flags::LINKED_SESSIONS == 0;
        let grp = info.db_group.as_deref();
        if in_group != grp {
            if in_group.is_some() {
                rewind(&mut out);
                push(&mut out, "},");
            }
            in_group = grp;
            if let Some(g) = grp {
                w!(out, "\"{g}\":{{");
            }
        }
        let db = info.db_field.as_str();
        let utf8 = fl & flags::FORCE_UTF8 != 0;
        let cnt = fl & flags::CNT != 0;
        // [override-ips] lookups may add tags/ops to the session: resolve them before borrowing the field.
        let ip_geos: Option<Vec<GeoInfo>> = if crate::ipconf::has_overrides() {
            let addrs: Vec<[u8; 16]> = match &s.fields.get(pos).expect("field").val {
                FieldVal::Ip(a) => vec![*a],
                FieldVal::IpGHash(m) => m.iter().take(2000).copied().collect(),
                _ => Vec::new(),
            };
            if addrs.is_empty() { None } else { Some(addrs.iter().map(|a| crate::ipconf::geo_lookup(Some(&mut *s), a)).collect()) }
        } else {
            None
        };
        let f = s.fields.get(pos).expect("field");
        match &f.val {
            FieldVal::Int(i) => {
                w!(out, "\"{db}\":{i},");
            }
            FieldVal::Str(v) => {
                w!(out, "\"{db}\":");
                js0n_str(&mut out, v, utf8);
                out.push(b',');
                if let Some(k) = tokens_key(cfg, reg, pos) {
                    tokens(&mut out, k, std::iter::once(v.as_slice()));
                }
            }
            FieldVal::Float(x) => {
                w!(out, "\"{db}\":{},", fmt_f(*x as f64));
            }
            FieldVal::IntArray(a) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", a.len());
                }
                w!(out, "\"{db}\":[");
                for v in a {
                    w!(out, "{},", *v as u32);
                }
                rewind(&mut out);
                push(&mut out, "],");
            }
            FieldVal::StrArray(a) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", a.len());
                }
                w!(out, "\"{db}\":[");
                for v in a {
                    js0n_str(&mut out, v, utf8);
                    out.push(b',');
                }
                rewind(&mut out);
                push(&mut out, "],");
            }
            FieldVal::StrHash(m) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", m.len());
                }
                if fl & flags::ECS_CNT != 0 {
                    w!(out, "\"{db}-cnt\":{},", m.len());
                }
                w!(out, "\"{db}\":[");
                for (v, u) in m {
                    js0n_str(&mut out, v, *u || utf8);
                    out.push(b',');
                }
                rewind(&mut out);
                push(&mut out, "],");
                if let Some(k) = tokens_key(cfg, reg, pos) {
                    tokens(&mut out, k, m.iter().map(|(v, _)| v.as_slice()));
                }
            }
            FieldVal::StrGHash(m) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", m.len());
                }
                w!(out, "\"{db}\":[");
                for v in m {
                    js0n_str(&mut out, v, utf8);
                    out.push(b',');
                }
                rewind(&mut out);
                push(&mut out, "],");
                if let Some(k) = tokens_key(cfg, reg, pos) {
                    tokens(&mut out, k, m.iter().map(|v| v.as_slice()));
                }
            }
            FieldVal::IntHash(m) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", m.len());
                }
                w!(out, "\"{db}\":[");
                for v in m {
                    w!(out, "{},", *v as u32);
                }
                rewind(&mut out);
                push(&mut out, "],");
            }
            FieldVal::FloatArray(a) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", a.len());
                }
                w!(out, "\"{db}\":[");
                for v in a {
                    w!(out, "{},", fmt_f(*v as f64));
                }
                rewind(&mut out);
                push(&mut out, "],");
            }
            FieldVal::FloatGHash(m) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", m.len());
                }
                w!(out, "\"{db}\":[");
                for v in m {
                    w!(out, "{},", fmt_f(f32::from_bits(*v) as f64));
                }
                rewind(&mut out);
                push(&mut out, "],");
            }
            FieldVal::Ip(a) => {
                let g = match &ip_geos {
                    Some(v) => v[0].clone(),
                    None => geo().lookup(a),
                };
                let base = &db[..db.len().saturating_sub(2)];
                if let Some(c) = &g.country {
                    w!(out, "\"{base}GEO\":\"{c}\",");
                }
                if let Some(asn) = &g.asn {
                    w!(out, "\"{base}ASN\":\"AS{} ", g.as_num);
                    js0n_str_unquoted(&mut out, asn.as_bytes(), true);
                    push(&mut out, "\",");
                }
                if let Some(r) = &g.rir {
                    w!(out, "\"{base}RIR\":\"{r}\",");
                }
                w!(out, "\"{db}\":\"{}\",", Ip(a));
            }
            FieldVal::IpGHash(m) => {
                if cnt {
                    w!(out, "\"{db}Cnt\":{},", m.len());
                }
                let base = &db[..db.len().saturating_sub(2)];
                let gs: Vec<GeoInfo> = match ip_geos {
                    Some(v) => v,
                    None => m.iter().take(2000).map(|a| geo().lookup(a)).collect(),
                };
                w!(out, "\"{db}\":[");
                for a in m.iter().take(2000) {
                    w!(out, "\"{}\",", Ip(a));
                }
                rewind(&mut out);
                push(&mut out, "],");
                w!(out, "\"{base}GEO\":[");
                for g in &gs {
                    match &g.country {
                        Some(c) => {
                            w!(out, "\"{c}\",");
                        }
                        None => push(&mut out, "\"---\","),
                    }
                }
                rewind(&mut out);
                push(&mut out, "],");
                w!(out, "\"{base}ASN\":[");
                for g in &gs {
                    match &g.asn {
                        Some(a) => {
                            w!(out, "\"AS{} ", g.as_num);
                            js0n_str_unquoted(&mut out, a.as_bytes(), true);
                            push(&mut out, "\",");
                        }
                        None => push(&mut out, "\"---\","),
                    }
                }
                rewind(&mut out);
                push(&mut out, "],");
                w!(out, "\"{base}RIR\":[");
                for g in &gs {
                    match &g.rir {
                        Some(r) => {
                            w!(out, "\"{r}\",");
                        }
                        None => push(&mut out, "\"\","),
                    }
                }
                rewind(&mut out);
                push(&mut out, "],");
            }
            FieldVal::Object(m) => {
                w!(out, "\"{db}Cnt\":{},", m.len());
                w!(out, "\"{db}\":[");
                let mut objs: Vec<&Box<dyn crate::field::FieldObject>> = m.values().collect();
                // Arkime HASH_FORALL_POP_HEAD2 order over a 13-bucket hash (stable sort keeps insertion order).
                objs.sort_by_key(|o| {
                    let h = o.hash32();
                    (h % 13, std::cmp::Reverse(h))
                });
                for o in objs {
                    o.save_session(&mut out, fps);
                    out.push(b',');
                }
                rewind(&mut out);
                push(&mut out, "],");
            }
        }
        // Objects are always consumed by a save.
        if free_field {
            drop_pos.push(pos);
        } else if matches!(f.val, FieldVal::Object(_))
            && let Some(FieldVal::Object(m)) = s.fields.get_mut(pos).map(|f| &mut f.val)
        {
            m.clear();
        }
    }
    if !drop_pos.is_empty() {
        s.fields.retain(|f| !drop_pos.contains(&f.pos()));
    }
    if in_group.is_some() {
        rewind(&mut out);
        push(&mut out, "},");
    }
    rewind(&mut out);
    out.push(b'}');
    ctx.saved += 1;
    ctx.saved_bytes += out.len() as u64;
    Some(Doc { index, id, body: out })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_ids() {
        let mk = || {
            let mut s = Session::new(crate::session::SessionId([0; crate::session::SESSIONID_LEN]), crate::packet::MProto::Tcp, 10000, 1);
            s.first_packet.sec = 1_700_000_000;
            s.first_file_pos = 24;
            s.segments = 1;
            s
        };
        let mut a = DocCtx::new(IdMode::Deterministic, "node1", true);
        a.provenance.write().unwrap().push([7; 32]);
        let mut b = DocCtx::new(IdMode::Deterministic, "node1", true);
        b.provenance.write().unwrap().push([7; 32]);
        let (s1, mut s2) = (mk(), mk());
        let id = a.make_id("231114", &s1);
        assert_eq!(id, b.make_id("231114", &s2));
        assert_eq!(id.len(), "231114-".len() + 24);
        assert!(id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        s2.segments = 2;
        assert_ne!(id, b.make_id("231114", &s2));
        let mut r = DocCtx::new(IdMode::Arkime, "node1", true);
        let (x, y) = (r.make_id("231114", &s1), r.make_id("231114", &s1));
        assert_ne!(x, y);
        assert_eq!(x.len(), "231114-".len() + 24);
    }

    #[test]
    fn word_split_tokens() {
        let mut o = Vec::new();
        tokens(&mut o, "uriTokens", [b"/Foo/bar.PHP?x=1&y_z=%20".as_slice(), b"".as_slice(), b"a\xc3\xa9b".as_slice()].into_iter());
        assert_eq!(String::from_utf8(o).unwrap(), "\"uriTokens\":[\"foo\",\"bar\",\"php\",\"x\",\"1\",\"y_z\",\"20\",\"a\",\"b\"],");
        let mut o = Vec::new();
        tokens(&mut o, "hostTokens", [b"...".as_slice()].into_iter());
        assert_eq!(o, b"\"hostTokens\":[],");
    }

    #[test]
    fn gmtime_basic() {
        assert_eq!(gmtime(0), (1970, 1, 1, 0, 0));
        assert_eq!(gmtime(1466097898), (2016, 6, 16, 17, 167));
        assert_eq!(gmtime(951782400), (2000, 2, 29, 0, 59));
    }
}
