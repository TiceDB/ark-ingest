//! Field operations (capture/field.c `arkime_field_ops_*`, lines 1639-1966): `FieldExpr=value` lists used by
//! rules, WISE results, `[override-ips]`, extraOps (`--op`) and `[custom-fields-remap]`; plus the special
//! pseudo-fields (`_dontSaveSPI`, `_maxPacketsToSave`, ...) and the internal session fields rules match on
//! (`ip.src`, `port.dst`, `tcpflags.syn`, `<field>.cnt`, ...).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::field::{self, flags, FieldId, FieldType, FieldVal};
use crate::packet::SesType;
use crate::session::Session;

/// Pseudo-fields (field.c ARKIME_FIELD_SPECIAL_*).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Special {
    StopSpi,
    StopPcap,
    MinSave,
    DropSrc,
    DropDst,
    DropSession,
    StopYara,
    CloseNow,
    FlipSrcDst,
    MaxPackets,
}

/// Session values exposed as read-only fields (field.c `arkime_field_by_exp_add_internal` getCb's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Internal {
    SrcIp,
    SrcPort,
    DstIp,
    DstPort,
    TcpFlag(usize),
    SynSet,
    PacketsSrc,
    PacketsDst,
    DatabytesSrc,
    DatabytesDst,
    CommunityId,
    DstIpPort,
    /// Registered by a parser (`arkime_field_by_exp_add_internal`, e.g. certs' `cert.alt`): string values.
    Ext(u16),
}

/// Getter of a parser-registered internal string field.
pub type ExtGetter = fn(&Session) -> Option<Vec<Vec<u8>>>;
static EXT: std::sync::RwLock<Vec<(String, ExtGetter)>> = std::sync::RwLock::new(Vec::new());

/// `arkime_field_by_exp_add_internal(exp, STR_ARRAY, getCb)` for parsers. Parsers then report values with
/// `rules::internal_set(s, id, value)` (`ARKIME_RULES_RUN_FIELD_SET`).
pub fn add_internal(exp: &str, get: ExtGetter) -> Internal {
    let mut g = EXT.write().unwrap();
    if let Some(i) = g.iter().position(|x| x.0 == exp) {
        return Internal::Ext(i as u16);
    }
    g.push((exp.to_string(), get));
    Internal::Ext((g.len() - 1) as u16)
}

/// What an expression refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Special(Special),
    Field(FieldId),
    Internal(Internal),
    /// `<expr>.cnt` of a CNT/ECS_CNT field (internal INT with cntForPos).
    Count(FieldId),
}

/// Type of an internal field (rules matching).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IType {
    Ip,
    Int,
    Str,
}

impl Internal {
    pub fn itype(self) -> IType {
        match self {
            Internal::SrcIp | Internal::DstIp => IType::Ip,
            Internal::CommunityId | Internal::DstIpPort | Internal::Ext(_) => IType::Str,
            _ => IType::Int,
        }
    }

    pub fn name(self) -> String {
        match self {
            Internal::SrcIp => "ip.src".into(),
            Internal::SrcPort => "port.src".into(),
            Internal::DstIp => "ip.dst".into(),
            Internal::DstPort => "port.dst".into(),
            Internal::TcpFlag(i) => format!("tcpflags.{}", TCPFLAG_NAMES.iter().find(|x| x.1 == i).map(|x| x.0).unwrap_or("?")),
            Internal::SynSet => "tcp.synSet".into(),
            Internal::PacketsSrc => "packets.src".into(),
            Internal::PacketsDst => "packets.dst".into(),
            Internal::DatabytesSrc => "databytes.src".into(),
            Internal::DatabytesDst => "databytes.dst".into(),
            Internal::CommunityId => "communityId".into(),
            Internal::DstIpPort => "ip.dst:port".into(),
            Internal::Ext(i) => EXT.read().unwrap().get(i as usize).map(|x| x.0.clone()).unwrap_or_default(),
        }
    }

    /// Integer value (getCb returning `(void *)(long)x`).
    pub fn int(self, s: &Session) -> u64 {
        use crate::session::tcpflag;
        match self {
            Internal::SrcPort => s.port1 as u64,
            Internal::DstPort => s.port2 as u64,
            Internal::TcpFlag(i) => s.tcp.flag_cnt[i.min(tcpflag::MAX - 1)] as u64,
            Internal::SynSet => s.syn_set as u64,
            Internal::PacketsSrc => s.packets[0] as u64,
            Internal::PacketsDst => s.packets[1] as u64,
            Internal::DatabytesSrc => s.databytes[0],
            Internal::DatabytesDst => s.databytes[1],
            _ => 0,
        }
    }

    pub fn ip(self, s: &Session) -> [u8; 16] {
        if self == Internal::DstIp { s.addr2 } else { s.addr1 }
    }

    /// String value; None = NULL (communityId of SESSION_OTHER).
    /// All string values (STR or STR_ARRAY getCb); None = NULL.
    pub fn strs(self, s: &Session) -> Option<Vec<Vec<u8>>> {
        match self {
            Internal::Ext(i) => {
                let f = EXT.read().unwrap().get(i as usize).map(|x| x.1)?;
                f(s)
            }
            _ => self.str(s).map(|v| vec![v]),
        }
    }

    pub fn str(self, s: &Session) -> Option<Vec<u8>> {
        match self {
            Internal::CommunityId => match s.ses {
                SesType::Other => None,
                SesType::Icmp => Some(crate::db::community_id_icmp(s).into_bytes()),
                _ => Some(crate::db::community_id(s).into_bytes()),
            },
            Internal::DstIpPort => {
                let ip = crate::db::ip_str(&s.addr2);
                Some(if s.v6 { format!("{ip}.{}", s.port2) } else { format!("{ip}:{}", s.port2) }.into_bytes())
            }
            _ => None,
        }
    }
}

const TCPFLAG_NAMES: [(&str, usize); 10] = [
    ("syn", 0),
    ("syn-ack", 1),
    ("ack", 2),
    ("psh", 3),
    ("rst", 5),
    ("fin", 4),
    ("urg", 6),
    ("ece", 7),
    ("cwr", 8),
    ("ae", 9),
];

/// `arkime_field_by_exp_ignore_error` including specials, internals and `.cnt` fields.
pub fn resolve(exp: &str) -> Option<Target> {
    let sp = match exp {
        "dontSaveSPI" | "_dontSaveSPI" => Some(Special::StopSpi),
        "_maxPacketsToSave" => Some(Special::StopPcap),
        "_minPacketsBeforeSavingSPI" => Some(Special::MinSave),
        "_dropBySrc" => Some(Special::DropSrc),
        "_dropByDst" => Some(Special::DropDst),
        "_dropBySession" => Some(Special::DropSession),
        "_dontCheckYara" => Some(Special::StopYara),
        "_closeNow" => Some(Special::CloseNow),
        "_flipSrcDst" => Some(Special::FlipSrcDst),
        "_maxPackets" => Some(Special::MaxPackets),
        _ => None,
    };
    if let Some(sp) = sp {
        return Some(Target::Special(sp));
    }
    let it = match exp {
        "ip.src" => Some(Internal::SrcIp),
        "port.src" => Some(Internal::SrcPort),
        "ip.dst" => Some(Internal::DstIp),
        "port.dst" => Some(Internal::DstPort),
        "tcp.synSet" => Some(Internal::SynSet),
        "packets.src" => Some(Internal::PacketsSrc),
        "packets.dst" => Some(Internal::PacketsDst),
        "databytes.src" => Some(Internal::DatabytesSrc),
        "databytes.dst" => Some(Internal::DatabytesDst),
        "communityId" => Some(Internal::CommunityId),
        "ip.dst:port" | "dst.ip:port" => Some(Internal::DstIpPort),
        _ if EXT.read().unwrap().iter().any(|x| x.0 == exp) => {
            EXT.read().unwrap().iter().position(|x| x.0 == exp).map(|i| Internal::Ext(i as u16))
        }
        _ => exp.strip_prefix("tcpflags.").and_then(|f| TCPFLAG_NAMES.iter().find(|x| x.0 == f)).map(|x| Internal::TcpFlag(x.1)),
    };
    if let Some(it) = it {
        return Some(Target::Internal(it));
    }
    let reg = field::registry();
    let id = reg.by_exp(exp);
    if id != FieldId::NONE {
        return Some(Target::Field(id));
    }
    if let Some(base) = exp.strip_suffix(".cnt") {
        let id = reg.by_exp(base);
        if let Some(i) = reg.info(id)
            && i.flags & (flags::CNT | flags::ECS_CNT) != 0
            && i.flags & flags::NODB == 0
        {
            return Some(Target::Count(id));
        }
    }
    define_known(exp).map(Target::Field)
}

/// `arkime_field_by_exp` for a field Arkime knows from its fields index but nothing defined in this
/// process (e.g. a field of a parser that isn't ported): created on first use as STR_HASH / INT_HASH /
/// IP_GHASH by kind, like field.c does for fields loaded from ES.
fn define_known(exp: &str) -> Option<FieldId> {
    for line in crate::esout::ARKIME_FIELDS.lines() {
        let Some((id, src)) = line.split_once('\t') else { continue };
        if id != exp {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(src).ok()?;
        let db = v.get("fieldECS").or_else(|| v.get("dbField2")).and_then(|x| x.as_str())?.to_string();
        let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or("termfield").to_string();
        let group = v.get("group").and_then(|x| x.as_str()).unwrap_or("general").to_string();
        let friendly = v.get("friendlyName").and_then(|x| x.as_str()).unwrap_or(exp).to_string();
        let help = v.get("help").and_then(|x| x.as_str()).unwrap_or(exp).to_string();
        let ftype = match kind.as_str() {
            "integer" | "seconds" => FieldType::IntHash,
            "ip" => FieldType::IpGHash,
            _ => FieldType::StrHash,
        };
        let id = field::define_runtime(|r| r.define(&group, &kind, exp, &friendly, &db, &help, ftype, 0));
        return if id == FieldId::NONE { None } else { Some(id) };
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetMode {
    Set,
    IfMore,
    IfLess,
}

#[derive(Clone, Debug)]
pub struct FieldOp {
    pub target: Target,
    pub set: SetMode,
    /// strLenOrInt for int ops
    pub int: i32,
    pub f: f32,
    /// string / ip value (already lower/upper cased for COPY ops)
    pub s: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct FieldOps {
    pub ops: Vec<FieldOp>,
    /// ARKIME_FIELD_OPS_FLAGS_COPY (string values case-folded by field kind)
    pub copy: bool,
}

/// C `atoi`: optional whitespace and sign, then digits.
pub fn atoi(s: &str) -> i32 {
    let b = s.trim_start().as_bytes();
    let (neg, mut i) = match b.first() {
        Some(b'-') => (true, 1),
        Some(b'+') => (false, 1),
        _ => (false, 0),
    };
    let mut v: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = (v * 10 + (b[i] - b'0') as i64).min(i64::from(i32::MAX) + 1);
        i += 1;
    }
    let v = if neg { -v } else { v };
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// C `atof` (leading numeric prefix).
pub fn atof(s: &str) -> f32 {
    let t = s.trim_start();
    let mut end = 0;
    let b = t.as_bytes();
    let mut seen_e = false;
    while end < b.len() {
        let c = b[end];
        let ok = c.is_ascii_digit()
            || c == b'.'
            || ((c == b'-' || c == b'+') && (end == 0 || matches!(b[end - 1], b'e' | b'E')))
            || ((c == b'e' || c == b'E') && !seen_e && end > 0);
        if !ok {
            break;
        }
        if c == b'e' || c == b'E' {
            seen_e = true;
        }
        end += 1;
    }
    let mut e = end;
    while e > 0 {
        if let Ok(v) = t[..e].parse::<f64>() {
            return v as f32;
        }
        e -= 1;
    }
    0.0
}

fn int_parse(op: &mut FieldOp, value: &str) {
    match value.as_bytes().first() {
        Some(b'<') => {
            op.set = SetMode::IfLess;
            op.int = atoi(&value[1..]);
        }
        Some(b'>') => {
            op.set = SetMode::IfMore;
            op.int = atoi(&value[1..]);
        }
        Some(b'=') => {
            op.set = SetMode::Set;
            op.int = atoi(&value[1..]);
        }
        Some(b'm') => {
            if value.len() < 5 {
                op.set = SetMode::Set;
                op.int = 0;
            } else if let Some(v) = value.strip_prefix("min ") {
                op.set = SetMode::IfLess;
                op.int = atoi(v);
            } else if let Some(v) = value.strip_prefix("max ") {
                op.set = SetMode::IfMore;
                op.int = atoi(v);
            } else {
                op.set = SetMode::Set;
                op.int = 0;
            }
        }
        _ => {
            op.set = SetMode::Set;
            op.int = atoi(value);
        }
    }
}

fn should_run_int(op: &FieldOp, value: i32) -> bool {
    match op.set {
        SetMode::Set => op.int != value,
        SetMode::IfMore => op.int > value,
        SetMode::IfLess => op.int < value,
    }
}

impl FieldOps {
    pub fn new(copy: bool) -> FieldOps {
        FieldOps { ops: Vec::new(), copy }
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// `arkime_field_ops_add` (value bytes without the trailing NUL).
    pub fn add(&mut self, target: Target, value: &[u8]) {
        let vs = String::from_utf8_lossy(value);
        let mut op = FieldOp { target, set: SetMode::Set, int: 0, f: 0.0, s: Vec::new() };
        match target {
            Target::Special(sp) => {
                match sp {
                    Special::StopSpi | Special::StopYara => {
                        int_parse(&mut op, &vs);
                        op.int = op.int.clamp(0, 1);
                    }
                    Special::StopPcap => {
                        int_parse(&mut op, &vs);
                        op.int = op.int.clamp(0, 0xffff);
                    }
                    Special::MinSave => {
                        int_parse(&mut op, &vs);
                        op.int = op.int.clamp(0, 0xff);
                    }
                    Special::DropSrc | Special::DropDst | Special::DropSession => {
                        op.int = atoi(&vs).max(0);
                    }
                    Special::CloseNow | Special::FlipSrcDst => op.int = 1,
                    Special::MaxPackets => {
                        int_parse(&mut op, &vs);
                        op.int = op.int.clamp(1, 0xffff);
                    }
                }
            }
            Target::Internal(_) | Target::Count(_) => {
                println!("WARNING - not allowed to set {vs}");
                return;
            }
            Target::Field(id) => {
                let reg = field::registry();
                let Some(info) = reg.info(id) else {
                    println!("WARNING - Not adding {} {vs}", id.0);
                    return;
                };
                match info.ftype {
                    FieldType::Int => int_parse(&mut op, &vs),
                    FieldType::IntHash | FieldType::IntGHash | FieldType::IntArray => op.int = atoi(&vs),
                    FieldType::FloatGHash | FieldType::Float | FieldType::FloatArray => op.f = atof(&vs),
                    FieldType::Str
                    | FieldType::StrArray
                    | FieldType::StrHash
                    | FieldType::StrGHash
                    | FieldType::Ip
                    | FieldType::IpGHash => {
                        let v = field::c_strndup(value);
                        op.s = if self.copy {
                            let utf8 = info.flags & flags::FORCE_UTF8 != 0 && std::str::from_utf8(&v).is_ok();
                            match reg.str_kind(id) {
                                1 if utf8 => String::from_utf8_lossy(&v).to_lowercase().into_bytes(),
                                1 => v.to_ascii_lowercase(),
                                2 if utf8 => String::from_utf8_lossy(&v).to_uppercase().into_bytes(),
                                2 => v.to_ascii_uppercase(),
                                _ => v,
                            }
                        } else {
                            v
                        };
                        op.int = op.s.len() as i32;
                    }
                    _ => {
                        println!("WARNING - Unsupported expression type {:?} for {vs}", info.ftype);
                        return;
                    }
                }
            }
        }
        self.ops.push(op);
    }

    /// `arkime_field_ops_parse` of `FieldExpr=value` strings.
    pub fn parse(strs: &[String], copy: bool) -> Result<FieldOps, String> {
        let mut ops = FieldOps::new(copy);
        for s in strs {
            let Some((k, v)) = s.split_once('=') else {
                return Err(format!("Must be FieldExpr=value, missing equal '{s}'"));
            };
            if v.is_empty() {
                return Err(format!("Must be FieldExpr=value, empty value for '{s}'"));
            }
            let Some(t) = resolve(k) else {
                return Err(format!("Must be FieldExpr=value, Unknown field expression '{k}'"));
            };
            ops.add(t, v.as_bytes());
        }
        Ok(ops)
    }

    /// `arkime_field_ops_run`
    pub fn run(&self, s: &mut Session) {
        self.run_match(s, None);
    }

    /// `arkime_field_ops_run_match`: `match_pos` is the field the looked-up value came from (WISE), used
    /// with `[custom-fields-remap]`.
    pub fn run_match(&self, s: &mut Session, match_pos: Option<Target>) {
        for op in &self.ops {
            let id = match op.target {
                Target::Special(sp) => {
                    run_special(s, op, sp);
                    continue;
                }
                Target::Field(id) => id,
                _ => continue,
            };
            let id = match match_pos {
                Some(m) => remap(id, m).unwrap_or(id),
                None => id,
            };
            let reg = field::registry();
            let Some(info) = reg.info(id) else { continue };
            match info.ftype {
                FieldType::Int => {
                    let cur = match s.field(id).map(|f| &f.val) {
                        Some(FieldVal::Int(i)) => Some(*i),
                        _ => None,
                    };
                    if cur.is_none() || should_run_int(op, cur.unwrap()) {
                        s.add_int(id, op.int);
                    }
                }
                FieldType::IntHash | FieldType::IntGHash | FieldType::IntArray | FieldType::IntArrayUnique => {
                    s.add_int(id, op.int);
                }
                FieldType::FloatGHash | FieldType::Float | FieldType::FloatArray => {
                    s.add_float(id, op.f);
                }
                FieldType::Ip | FieldType::IpGHash => {
                    s.add_ip_str(id, &String::from_utf8_lossy(&op.s));
                }
                FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash => {
                    s.add_string(id, &op.s);
                }
                FieldType::Object => {}
            }
        }
    }
}

fn run_special(s: &mut Session, op: &FieldOp, sp: Special) {
    match sp {
        Special::StopSpi => {
            if should_run_int(op, s.stop_spi as i32) {
                s.stop_spi = op.int != 0;
            }
        }
        Special::StopPcap => {
            if should_run_int(op, s.stop_saving as i32) {
                s.stop_saving = op.int as u16;
                if s.packets[0] + s.packets[1] >= s.stop_saving as u32 {
                    s.add_tag("truncated-pcap");
                }
            }
        }
        Special::MinSave => {
            if should_run_int(op, s.min_saving as i32) {
                s.min_saving = op.int as u8;
            }
        }
        Special::DropSrc => drophash_add(s, 0, op.int),
        Special::DropDst => drophash_add(s, 1, op.int),
        Special::DropSession => drophash_add(s, -1, op.int),
        // Yara is not supported: the flag has nothing to stop.
        Special::StopYara => {}
        Special::CloseNow => s.mark_for_close(),
        Special::FlipSrcDst => {
            std::mem::swap(&mut s.addr1, &mut s.addr2);
            std::mem::swap(&mut s.port1, &mut s.port2);
        }
        Special::MaxPackets => {
            if should_run_int(op, s.max_packets as i32) {
                s.max_packets = op.int as u16;
            }
        }
    }
}

// ---- [custom-fields-remap] ---------------------------------------------------------

static REMAP: OnceLock<HashMap<(FieldId, Target), FieldId>> = OnceLock::new();

/// `fieldOpsRemap[fieldPos][matchPos]`
pub fn remap(id: FieldId, m: Target) -> Option<FieldId> {
    REMAP.get().and_then(|r| r.get(&(id, m)).copied())
}

/// `arkime_field_load_field_remap`: `oldExpr=matchExpr1=newExpr1;matchExpr2=newExpr2`.
pub fn load_remap(cfg: &crate::config::Config) {
    let mut m = HashMap::new();
    for k in cfg.raw.section_keys("custom-fields-remap") {
        let Some(Target::Field(old)) = resolve(&k) else {
            println!("WARNING - Unknown field '{k}', not remapping");
            continue;
        };
        let info = cfg.raw.section_str("custom-fields-remap", &k).unwrap_or_default();
        for kv in info.split(';') {
            let Some((a, b)) = kv.split_once('=') else { continue };
            let (a, b) = (a.trim(), b.trim());
            let Some(mp) = resolve(a) else {
                println!("WARNING - Unknown field '{a}', not remapping");
                continue;
            };
            let Some(Target::Field(np)) = resolve(b) else {
                println!("WARNING - Unknown field '{b}', not remapping");
                continue;
            };
            m.insert((old, mp), np);
        }
    }
    let _ = REMAP.set(m);
}

// ---- drop hash (drophash.c / packet.c arkime_packet_drophash_add) ------------------

#[derive(Clone, PartialEq, Eq, Hash)]
enum DropKey {
    /// (address, port) of one side
    Side([u8; 16], u16),
    /// sessionId bytes after the length/tracking prefix
    Session(Vec<u8>),
}

struct DropItem {
    last: i64,
    good_for: i64,
}

static DROPS: Mutex<Option<HashMap<DropKey, DropItem>>> = Mutex::new(None);
static DROPS_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Packets discarded by `_dropBySrc/_dropByDst/_dropBySession` (counted discard reason).
pub static DROPPED_BY_RULE: AtomicU64 = AtomicU64::new(0);

fn drophash_add(s: &Session, which: i32, min: i32) {
    if s.ses != SesType::Tcp {
        return;
    }
    let key = match which {
        -1 => DropKey::Session(s.session_id.as_bytes()[4.min(s.session_id.len())..].to_vec()),
        0 => DropKey::Side(s.addr1, s.port1),
        _ => DropKey::Side(s.addr2, s.port2),
    };
    let mut g = DROPS.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    m.entry(key).or_insert(DropItem { last: s.last_packet.sec, good_for: min as i64 * 60 });
    DROPS_ACTIVE.store(true, Ordering::Release);
}

fn should_drop(m: &mut HashMap<DropKey, DropItem>, k: &DropKey, now: i64) -> bool {
    let Some(it) = m.get_mut(k) else { return false };
    if it.last == now {
        return true;
    }
    if it.last + it.good_for >= now {
        it.last = now;
        return true;
    }
    m.remove(k);
    false
}

/// packet.c: TCP packets whose source/destination (ip, port) or session was marked by a `_dropBy*` op.
pub fn drop_tcp_packet(src: [u8; 16], sport: u16, dst: [u8; 16], dport: u16, sid: &crate::session::SessionId, now: i64) -> bool {
    if !DROPS_ACTIVE.load(Ordering::Acquire) {
        return false;
    }
    let mut g = DROPS.lock().unwrap();
    let Some(m) = g.as_mut() else { return false };
    let hit = should_drop(m, &DropKey::Side(src, sport), now)
        || should_drop(m, &DropKey::Side(dst, dport), now)
        || should_drop(m, &DropKey::Session(sid.as_bytes()[4.min(sid.len())..].to_vec()), now);
    if hit {
        DROPPED_BY_RULE.fetch_add(1, Ordering::Relaxed);
    }
    hit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_atoi_atof() {
        assert_eq!(atoi(" 12x"), 12);
        assert_eq!(atoi("-5"), -5);
        assert_eq!(atoi("x"), 0);
        assert!((atof("1.2345") - 1.2345).abs() < 1e-6);
        assert!((atof("-5.4321abc") + 5.4321).abs() < 1e-6);
        assert_eq!(atof("abc"), 0.0);
    }

    #[test]
    fn int_ops() {
        let mut op = FieldOp { target: Target::Special(Special::StopPcap), set: SetMode::Set, int: 0, f: 0.0, s: vec![] };
        int_parse(&mut op, ">100");
        assert_eq!((op.set, op.int), (SetMode::IfMore, 100));
        assert!(should_run_int(&op, 50));
        assert!(!should_run_int(&op, 150));
        int_parse(&mut op, "min 7");
        assert_eq!((op.set, op.int), (SetMode::IfLess, 7));
        int_parse(&mut op, "=3");
        assert!(!should_run_int(&op, 3));
    }
}
