//! DNS / LLMNR / mDNS over UDP and TCP (parsers/dns.c).
//!
//! Every query is an object in the `dns` OBJECT field keyed by (id, opcode, qclass, qtype, qname);
//! responses add answers, hosts, ips, nameservers and mailservers to the matching object.
//! JSON size accounting (and so the DNS_MAX_JSON_SIZE mid-save) follows the C code byte for byte.

use std::sync::OnceLock;

use indexmap::IndexSet;

use super::util::bsb::Bsb;
use super::util::gstr::{ascii_strdown, dns_hostname7, hostname_to_unicode, inet_ntop6, utf8_label_visible, utf8_ok as utf8_validate, utf8_strdown};
use super::{ParserBuf, ParserInit, ParserRc, PORT_TCP_DST, PORT_UDP};
use crate::field::{flags, FieldId, FieldObject, FieldType, FieldVal};
use crate::geo::geo;
use crate::json::{js0n_str, js0n_str_unquoted};
use crate::session::Session;

const MAX_IPS: usize = 2000;
const DEFAULT_JSON_LEN: u32 = 200;
const HOST_IP_JSON_LEN_6: u32 = 250;
/// dev7: worst case 255-char host emits ~258 bytes plus up to ~512 in hostTokens
const HOST_IP_JSON_LEN_7: u32 = 800;

fn host_ip_json_len() -> u32 {
    if crate::config::arkime7() { HOST_IP_JSON_LEN_7 } else { HOST_IP_JSON_LEN_6 }
}
const ANSWER_JSON_LEN: u32 = 200;
const DNS_MAX_JSON_SIZE: u32 = 200_000;
const DNS_MAX_MSG_JSON_SIZE: u32 = 2_000_000;
const DNS_MAX_NSEC_TYPES: u32 = 256;
const ROOT: &[u8] = b"<root>";

const RR_A: u16 = 1;
const RR_NS: u16 = 2;
const RR_CNAME: u16 = 5;
const RR_PTR: u16 = 12;
const RR_MX: u16 = 15;
const RR_TXT: u16 = 16;
const RR_AAAA: u16 = 28;
const RR_SRV: u16 = 33;
const RR_DS: u16 = 43;
const RR_RRSIG: u16 = 46;
const RR_NSEC: u16 = 47;
const RR_HTTPS: u16 = 65;
const RR_CAA: u16 = 257;
const CLASS_IN: u16 = 1;

const SVCB_ALPN: u16 = 1;
const SVCB_PORT: u16 = 3;
const SVCB_IPV4: u16 = 4;
const SVCB_IPV6: u16 = 6;

fn qclass(c: u16) -> Option<&'static str> {
    match c {
        1 => Some("IN"),
        2 => Some("CS"),
        3 => Some("CH"),
        4 => Some("HS"),
        255 => Some("ANY"),
        _ => None,
    }
}

fn qtype(t: u16) -> Option<&'static str> {
    Some(match t {
        1 => "A",
        2 => "NS",
        3 => "MD",
        4 => "MF",
        5 => "CNAME",
        6 => "SOA",
        7 => "MB",
        8 => "MG",
        9 => "MR",
        10 => "NULL",
        11 => "WKS",
        12 => "PTR",
        13 => "HINFO",
        14 => "MINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        19 => "X25",
        20 => "ISDN",
        21 => "RT",
        22 => "NSAP",
        23 => "NSAPPTR",
        24 => "SIG",
        25 => "KEY",
        26 => "PX",
        27 => "GPOS",
        28 => "AAAA",
        29 => "LOC",
        30 => "NXT",
        31 => "EID",
        32 => "NIMLOC",
        33 => "SRV",
        34 => "ATMA",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        38 => "A6",
        39 => "DNAME",
        40 => "SINK",
        41 => "OPT",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        55 => "HIP",
        65 => "HTTPS",
        99 => "SPF",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        253 => "MAILB",
        254 => "MAILA",
        255 => "ANY",
        256 => "URI",
        257 => "CAA",
        _ => return None,
    })
}

const RCODES: [&str; 24] = [
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMPL", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH",
    "NOTZONE", "DSOTYPENI", "12", "13", "14", "15", "BADSIG_VERS", "BADKEY", "BADTIME", "BADMODE", "BADNAME", "BADALG",
    "BADTRUNC", "BADCOOKIE",
];
const OPCODES: [&str; 16] =
    ["QUERY", "IQUERY", "STATUS", "3", "NOTIFY", "UPDATE", "DSO Message", "7", "8", "9", "10", "11", "12", "13", "14", "15"];
const FLAGS_STR: [&str; 7] = ["AA", "TC", "RD", "RA", "Z", "AD", "CD"];

struct Fields {
    dns: FieldId,
    parse_all: bool,
    output_answers: bool,
    /// Arkime 7 sessions stores without ES copy_to (ClickHouse): write `hostTokens` (dev7 dns.c).
    tokens: bool,
}
static F: OnceLock<Fields> = OnceLock::new();

fn f() -> &'static Fields {
    F.get().expect("dns fields")
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
enum SvcbVal {
    /// a parameter with an unhandled key (or a bad port length): counted, never printed
    Other,
    Alpn(Vec<Vec<u8>>),
    Port(u16),
    V4(Vec<[u8; 4]>),
    V6(Vec<[u8; 16]>),
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
enum Rdata {
    None,
    A([u8; 4]),
    Ns(Vec<u8>),
    Cname(Vec<u8>),
    Ptr(Vec<u8>),
    Mx(u16, Vec<u8>),
    Srv(u16, u16, u16, Vec<u8>),
    Aaaa([u8; 16]),
    Txt(Vec<Vec<u8>>),
    Https(u16, Vec<u8>, Vec<SvcbVal>),
    Caa(u8, Vec<u8>, Vec<u8>),
    Rrsig { type_covered: u16, alg: u8, labels: u8, ttl: u32, exp: u32, inc: u32, key_tag: u16, signer: Vec<u8> },
    Nsec(Vec<u8>, Vec<u8>),
    Ds(u16, u8, u8, String),
}

#[derive(Clone, Debug)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Answer {
    rdata: Rdata,
    #[serde(with = "crate::spill::with::opt_static_str")]
    class: Option<crate::spill::with::StaticStr>,
    #[serde(with = "crate::spill::with::opt_static_str")]
    typ: Option<crate::spill::with::StaticStr>,
    /// None = `<root>`
    name: Option<Vec<u8>>,
    ttl: u32,
}

#[derive(Clone, Debug)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Query {
    /// None = synthesized/empty name (`root`)
    hostname: Option<Vec<u8>>,
    #[serde(with = "crate::spill::with::opt_static_str")]
    class: Option<crate::spill::with::StaticStr>,
    #[serde(with = "crate::spill::with::opt_static_str")]
    typ: Option<crate::spill::with::StaticStr>,
    #[serde(with = "crate::spill::with::static_str")]
    opcode: crate::spill::with::StaticStr,
    type_id: u16,
    class_id: u16,
    packet_uid: u16,
    opcode_id: u8,
}

impl Query {
    fn host(&self) -> &[u8] {
        self.hostname.as_deref().unwrap_or(ROOT)
    }
}

/// `DNS_t`
#[derive(Clone, Debug)]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Dns {
    query: Query,
    hosts: IndexSet<Vec<u8>>,
    ns_hosts: IndexSet<Vec<u8>>,
    mx_hosts: IndexSet<Vec<u8>>,
    /// Arkime looks these up by the raw name but stores them lower-cased, so duplicates are possible.
    puny: Vec<Vec<u8>>,
    ips: IndexSet<[u8; 16]>,
    ns_ips: IndexSet<[u8; 16]>,
    mx_ips: IndexSet<[u8; 16]>,
    answers: Vec<Answer>,
    #[serde(with = "crate::spill::with::opt_static_str")]
    rcode: Option<crate::spill::with::StaticStr>,
    header_flags: u8,
}

fn obj_key(uid: u16, opcode: u8, class: u16, typ: u16, host: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(host.len() + 7);
    k.extend_from_slice(&uid.to_be_bytes());
    k.push(opcode);
    k.extend_from_slice(&class.to_be_bytes());
    k.extend_from_slice(&typ.to_be_bytes());
    k.extend_from_slice(host);
    k
}

/// `dns_hash`
fn dns_hash(q: &Query) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for &c in q.host() {
        if c == 0 {
            break;
        }
        h ^= c as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h ^ (((q.opcode_id as u32) << 24) | ((q.packet_uid as u32) << 8)) ^ (((q.type_id as u32) << 16) | q.class_id as u32)
}

fn save_ip_set(out: &mut Vec<u8>, set: &IndexSet<[u8; 16]>, key: &str, geo_key: &str) {
    out.extend_from_slice(format!("\"{key}Cnt\":{},", set.len()).as_bytes());
    out.extend_from_slice(format!("\"{key}\":[").as_bytes());
    let ips: Vec<&[u8; 16]> = set.iter().take(MAX_IPS).collect();
    let geos: Vec<_> = ips.iter().map(|a| geo().lookup(a)).collect();
    for a in &ips {
        out.extend_from_slice(format!("\"{}\",", ip_text(a)).as_bytes());
    }
    out.pop();
    out.extend_from_slice(b"],");
    out.extend_from_slice(format!("\"{geo_key}GEO\":[").as_bytes());
    for g in &geos {
        match &g.country {
            Some(c) => out.extend_from_slice(format!("\"{c}\",").as_bytes()),
            None => out.extend_from_slice(b"\"---\","),
        }
    }
    out.pop();
    out.extend_from_slice(b"],");
    out.extend_from_slice(format!("\"{geo_key}ASN\":[").as_bytes());
    for g in &geos {
        match &g.asn {
            Some(a) => {
                out.extend_from_slice(format!("\"AS{} ", g.as_num).as_bytes());
                js0n_str_unquoted(out, a.as_bytes(), true);
                out.extend_from_slice(b"\",");
            }
            None => out.extend_from_slice(b"\"---\","),
        }
    }
    out.pop();
    out.extend_from_slice(b"],");
    out.extend_from_slice(format!("\"{geo_key}RIR\":[").as_bytes());
    for g in &geos {
        match &g.rir {
            Some(r) => out.extend_from_slice(format!("\"{r}\",").as_bytes()),
            None => out.extend_from_slice(b"\"\","),
        }
    }
    out.pop();
    out.extend_from_slice(b"],");
}

fn is_v4mapped(a: &[u8; 16]) -> bool {
    a[..10] == [0; 10] && a[10] == 0xff && a[11] == 0xff
}

fn ip_text(a: &[u8; 16]) -> String {
    if is_v4mapped(a) { format!("{}.{}.{}.{}", a[12], a[13], a[14], a[15]) } else { inet_ntop6(a) }
}

fn save_hosts(out: &mut Vec<u8>, set: &IndexSet<Vec<u8>>, key: &str) {
    if set.is_empty() {
        return;
    }
    out.extend_from_slice(format!("\"{key}Cnt\":{},\"{key}\":[", set.len()).as_bytes());
    for h in set {
        js0n_str(out, h, true);
        out.push(b',');
    }
    out.pop();
    out.extend_from_slice(b"],");
}

// ---- internal rules/WISE fields (arkime_field_by_exp_add_internal in dns.c) -------------------------

use crate::fieldops::Internal;

/// host, host.dns.nameserver, host.dns.mailserver, puny, status, opcode, query.type, query.class, query.host
static INTERNALS: OnceLock<[Internal; 9]> = OnceLock::new();
const I_HOST: usize = 0;
const I_NS: usize = 1;
const I_MX: usize = 2;
const I_PUNY: usize = 3;
const I_STATUS: usize = 4;
const I_OPCODE: usize = 5;
const I_QTYPE: usize = 6;
const I_QCLASS: usize = 7;
const I_QHOST: usize = 8;

fn rules_set(s: &mut Session, which: usize, v: &[u8]) {
    if let Some(i) = INTERNALS.get() {
        crate::rules::internal_set(s, i[which], v);
    }
}

fn collect(s: &Session, f: impl Fn(&Dns, &mut IndexSet<Vec<u8>>)) -> Option<Vec<Vec<u8>>> {
    let fl = s.field(F.get()?.dns)?;
    let crate::field::FieldVal::Object(m) = &fl.val else { return None };
    let mut set = IndexSet::new();
    for o in m.values() {
        if let Some(d) = o.as_any().and_then(|a| a.downcast_ref::<Dns>()) {
            f(d, &mut set);
        }
    }
    Some(set.into_iter().collect())
}

fn getcb_host(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| {
        if let Some(h) = &d.query.hostname {
            o.insert(h.clone());
        }
        o.extend(d.hosts.iter().cloned());
    })
}
fn getcb_ns(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| o.extend(d.ns_hosts.iter().cloned()))
}
fn getcb_mx(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| o.extend(d.mx_hosts.iter().cloned()))
}
fn getcb_puny(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| o.extend(d.puny.iter().cloned()))
}
fn getcb_status(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| {
        if let Some(r) = d.rcode {
            o.insert(r.as_bytes().to_vec());
        }
    })
}
fn getcb_opcode(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| {
        o.insert(d.query.opcode.as_bytes().to_vec());
    })
}
fn getcb_qtype(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| {
        if let Some(t) = d.query.typ {
            o.insert(t.as_bytes().to_vec());
        }
    })
}
fn getcb_qclass(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| {
        if let Some(t) = d.query.class {
            o.insert(t.as_bytes().to_vec());
        }
    })
}
fn getcb_qhost(s: &Session) -> Option<Vec<Vec<u8>>> {
    collect(s, |d, o| {
        if let Some(h) = &d.query.hostname {
            o.insert(h.clone());
        }
    })
}

impl FieldObject for Dns {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn key(&self) -> Vec<u8> {
        let q = &self.query;
        obj_key(q.packet_uid, q.opcode_id, q.class_id, q.type_id, q.host())
    }

    fn hash32(&self) -> u32 {
        dns_hash(&self.query)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }

    /// `dns_save`
    fn save(&self, out: &mut Vec<u8>) {
        let q = &self.query;
        out.push(b'{');
        out.extend_from_slice(format!("\"opcode\":\"{}\",", q.opcode).as_bytes());
        out.extend_from_slice(b"\"queryHost\":");
        js0n_str(out, q.host(), true);
        out.push(b',');
        if let Some(c) = q.class {
            out.extend_from_slice(format!("\"qc\":\"{c}\",").as_bytes());
        } else if q.class_id != 0 {
            out.extend_from_slice(format!("\"qc\":\"CLASS{}\",", q.class_id).as_bytes());
        }
        if let Some(t) = q.typ {
            out.extend_from_slice(format!("\"qt\":\"{t}\",").as_bytes());
        } else if q.type_id != 0 {
            out.extend_from_slice(format!("\"qt\":\"TYPE{}\",", q.type_id).as_bytes());
        }
        if !self.hosts.is_empty() && F.get().is_some_and(|f| f.tokens) {
            crate::db::tokens(out, "hostTokens", self.hosts.iter().map(|h| h.as_slice()));
        }
        save_hosts(out, &self.hosts, "host");
        save_hosts(out, &self.ns_hosts, "nameserverHost");
        save_hosts(out, &self.mx_hosts, "mailserverHost");
        if !self.puny.is_empty() {
            out.extend_from_slice(format!("\"punyCnt\":{},\"puny\":[", self.puny.len()).as_bytes());
            for h in &self.puny {
                js0n_str(out, h, false);
                out.push(b',');
            }
            out.pop();
            out.extend_from_slice(b"],");
        }
        if !self.ips.is_empty() {
            save_ip_set(out, &self.ips, "ip", "");
        }
        if !self.ns_ips.is_empty() {
            save_ip_set(out, &self.ns_ips, "nameserverIp", "nameserver");
        }
        if !self.mx_ips.is_empty() {
            save_ip_set(out, &self.mx_ips, "mailserverIp", "mailserver");
        }
        if self.header_flags != 0 {
            out.extend_from_slice(b"\"headerFlags\": [");
            for (i, s) in FLAGS_STR.iter().enumerate() {
                if self.header_flags & (1 << (6 - i)) != 0 {
                    out.extend_from_slice(format!("\"{s}\",").as_bytes());
                }
            }
            out.pop();
            out.extend_from_slice(b"],");
        }
        if let Some(rc) = self.rcode {
            out.extend_from_slice(format!("\"status\":\"{rc}\",").as_bytes());
            if f().output_answers {
                out.extend_from_slice(format!("\"answersCnt\":{},", self.answers.len()).as_bytes());
                if !self.answers.is_empty() {
                    out.extend_from_slice(b"\"answers\":[");
                    for a in &self.answers {
                        save_answer(out, a);
                        out.push(b',');
                    }
                    out.pop();
                    out.extend_from_slice(b"],");
                }
            }
        }
        out.pop();
        out.push(b'}');
    }
}

fn save_answer(out: &mut Vec<u8>, a: &Answer) {
    out.push(b'{');
    match &a.rdata {
        Rdata::None => {}
        Rdata::A(ip) => out.extend_from_slice(format!("\"ip\":\"{}.{}.{}.{}\",", ip[0], ip[1], ip[2], ip[3]).as_bytes()),
        Rdata::Ns(n) => {
            out.extend_from_slice(b"\"nameserver\":");
            js0n_str(out, n, true);
            out.push(b',');
        }
        Rdata::Cname(n) => {
            out.extend_from_slice(b"\"cname\":");
            js0n_str(out, n, true);
            out.push(b',');
        }
        Rdata::Ptr(n) => {
            out.extend_from_slice(b"\"ptr\":");
            js0n_str(out, n, true);
            out.push(b',');
        }
        Rdata::Mx(pref, n) => {
            out.extend_from_slice(format!("\"priority\":{pref},\"mx\":").as_bytes());
            js0n_str(out, n, true);
            out.push(b',');
        }
        Rdata::Srv(p, w, port, n) => {
            out.extend_from_slice(format!("\"priority\":{p},\"weight\":{w},\"port\":{port},\"srv\":").as_bytes());
            js0n_str(out, n, true);
            out.push(b',');
        }
        Rdata::Aaaa(ip) => out.extend_from_slice(format!("\"ip\":\"{}\",", ip_text(ip)).as_bytes()),
        Rdata::Txt(t) => {
            if !t.is_empty() {
                out.extend_from_slice(b"\"txt\":[");
                for (i, s) in t.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    js0n_str(out, s, true);
                }
                out.extend_from_slice(b"],");
            }
        }
        Rdata::Https(prio, dname, vals) => {
            out.extend_from_slice(format!("\"https\":\"HTTPS {prio} ").as_bytes());
            js0n_str_unquoted(out, dname, true);
            out.push(b' ');
            for v in vals {
                match v {
                    SvcbVal::Other => {}
                    SvcbVal::Alpn(l) => {
                        out.extend_from_slice(b"alpn=");
                        for x in l {
                            js0n_str_unquoted(out, x, true);
                            out.push(b',');
                        }
                        if !l.is_empty() {
                            out.pop();
                        }
                        out.push(b' ');
                    }
                    SvcbVal::Port(p) => out.extend_from_slice(format!("port={p} ").as_bytes()),
                    SvcbVal::V4(l) => {
                        out.extend_from_slice(b"ipv4hint=");
                        for ip in l {
                            out.extend_from_slice(format!("{}.{}.{}.{},", ip[0], ip[1], ip[2], ip[3]).as_bytes());
                        }
                        if !l.is_empty() {
                            out.pop();
                        }
                        out.push(b' ');
                    }
                    SvcbVal::V6(l) => {
                        out.extend_from_slice(b"ipv6hint=");
                        for ip in l {
                            out.extend_from_slice(format!("{},", ip_text(ip)).as_bytes());
                        }
                        if !l.is_empty() {
                            out.pop();
                        }
                        out.push(b' ');
                    }
                }
            }
            out.pop();
            out.extend_from_slice(b"\",");
        }
        Rdata::Caa(fl, tag, val) => {
            out.extend_from_slice(format!("\"caa\":\"CAA {fl} ").as_bytes());
            js0n_str_unquoted(out, tag, true);
            out.push(b' ');
            js0n_str_unquoted(out, val, true);
            out.extend_from_slice(b"\",");
        }
        Rdata::Rrsig { type_covered, alg, labels, ttl, exp, inc, key_tag, signer } => {
            let tc = qtype(*type_covered).unwrap_or("UNKNOWN");
            out.extend_from_slice(format!("\"rrsig\":\"RRSIG {tc} {alg} {labels} {ttl} {exp} {inc} {key_tag} ").as_bytes());
            js0n_str_unquoted(out, signer, true);
            out.extend_from_slice(b"\",");
        }
        Rdata::Nsec(next, types) => {
            out.extend_from_slice(b"\"nsec\":\"NSEC ");
            js0n_str_unquoted(out, next, true);
            out.push(b' ');
            js0n_str_unquoted(out, types, true);
            out.extend_from_slice(b"\",");
        }
        Rdata::Ds(kt, alg, dt, digest) => {
            out.extend_from_slice(format!("\"ds\":\"DS {kt} {alg} {dt} {digest}\",").as_bytes());
        }
    }
    if let Some(c) = a.class {
        out.extend_from_slice(format!("\"class\":\"{c}\",").as_bytes());
    }
    if let Some(t) = a.typ {
        out.extend_from_slice(format!("\"type\":\"{t}\",").as_bytes());
    }
    out.extend_from_slice(format!("\"ttl\":{},", a.ttl).as_bytes());
    match &a.name {
        Some(n) => {
            out.extend_from_slice(b"\"name\":");
            js0n_str(out, n, true);
            out.push(b',');
        }
        None => out.extend_from_slice(b"\"name\":\"<root>\","),
    }
    out.pop();
    out.push(b'}');
}

/// `dns_name`: decode a (possibly compressed) name at `bsb`, escaping non-printables like `cat -v`.
/// Returns None for a bad name (C returns NULL); errors may also be flagged on `bsb`.
fn dns_name<'a>(s: &mut Session, full: &'a [u8], bsb: &mut Bsb<'a>) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(64);
    let mut did_pointer = 0;
    let mut wire_len = 1;
    let mut tmp: Option<Bsb> = None;
    let v7 = crate::config::arkime7();
    let mut raw_utf8 = false;
    loop {
        let cur: &mut Bsb = match tmp.as_mut() {
            Some(t) => t,
            None => &mut *bsb,
        };
        if cur.remaining() == 0 {
            break;
        }
        let ch = cur.u8().unwrap_or(0);
        if ch == 0 {
            break;
        }
        cur.rewind(1);
        if ch & 0xc0 == 0xc0 {
            if did_pointer > 10 {
                s.add_tag("dns:bad-pointer-loop");
                return None;
            }
            did_pointer += 1;
            let tpos = (cur.u16().unwrap_or(0) & 0x3fff) as usize;
            if tpos >= full.len() {
                return None;
            }
            tmp = Some(Bsb::new(&full[tpos..]));
            continue;
        }
        if ch & 0xc0 != 0 {
            return None;
        }
        wire_len += 1 + ch as u32;
        if wire_len > 255 {
            s.add_tag("dns:name-too-long");
            return None;
        }
        if !out.is_empty() {
            out.push(b'.');
        }
        // dns_name_element
        let nlen = cur.u8().unwrap_or(0) as usize;
        if nlen == 0 || nlen > cur.remaining() {
            if !out.is_empty() {
                out.pop();
            }
            continue;
        }
        if v7 {
            // dev7: keep a printable ASCII or visible UTF-8 label as sent
            let label = &cur.work()[..nlen];
            let high = label.iter().any(|&c| c >= 0x80);
            let ctl = label.iter().any(|&c| c < 0x20 || c == 0x7f);
            if !ctl && (!high || utf8_label_visible(label)) {
                out.extend_from_slice(label);
                cur.skip(nlen as i64);
                raw_utf8 |= high;
                continue;
            }
        }
        for _ in 0..nlen {
            let mut c = cur.u8().unwrap_or(0);
            if !c.is_ascii() {
                out.extend_from_slice(b"M-");
                c &= 0x7f;
            }
            if !(0x20..0x7f).contains(&c) {
                out.push(b'^');
                c ^= 0x40;
            }
            out.push(c);
        }
    }
    // dev7: plain DNS sends international names as punycode, so raw UTF-8 is unusual there
    if raw_utf8 && !utf8_names(s) {
        s.add_tag("dns:raw-utf8");
    }
    Some(out)
}

/// dev7 `dns_utf8_names`: mDNS and LLMNR names are UTF-8 (DNS-SD instance names free-form text).
fn utf8_names(s: &Session) -> bool {
    s.has_protocol("mdns") || s.has_protocol("llmnr")
}

/// `g_hostname_to_unicode` (Arkime 6) or dev7's `dns_hostname` (Arkime 7).
fn dns_hostname(name: &[u8]) -> Option<Vec<u8>> {
    if crate::config::arkime7() {
        dns_hostname7(name)
    } else {
        hostname_to_unicode(name)
    }
}

/// The stored form of a name that isn't a valid hostname: `g_ascii_strdown` (6), `g_utf8_strdown` (7).
fn strdown(name: &[u8]) -> Vec<u8> {
    if crate::config::arkime7() {
        utf8_strdown(name)
    } else {
        ascii_strdown(name)
    }
}

/// `bad-punycode` / `bad-hostname` (dev7: no `bad-hostname` in mDNS/LLMNR).
fn tag_bad_name(s: &mut Session, name: &[u8]) {
    if name.len() > 4 && super::memstr(name, b"xn--").is_some() {
        s.add_tag("bad-punycode");
    } else if !crate::config::arkime7() || !utf8_names(s) {
        s.add_tag("bad-hostname");
    }
}

/// `dns_add_host`: returns false (C 1) when the name can't be stored.
#[allow(clippy::too_many_arguments)]
fn add_host(s: &mut Session, dns: &mut Dns, which: HostSet, json_len: &mut u32, string: &[u8]) -> Option<Vec<u8>> {
    let mut host = dns_hostname(string);
    if host.as_ref().is_none_or(|h| !utf8_validate(h)) {
        tag_bad_name(s, string);
        if utf8_validate(string) {
            host = Some(strdown(string));
        } else {
            return None;
        }
    }
    let host = host.unwrap_or_default();
    let set = match which {
        HostSet::Hosts => &mut dns.hosts,
        HostSet::Ns => &mut dns.ns_hosts,
        HostSet::Mx => &mut dns.mx_hosts,
    };
    if set.insert(host.clone()) {
        *json_len += host_ip_json_len();
        rules_set(s, match which {
            HostSet::Hosts => I_HOST,
            HostSet::Ns => I_NS,
            HostSet::Mx => I_MX,
        }, &host);
    }
    let np = dns.puny.len();
    add_puny(dns, string);
    if dns.puny.len() > np {
        let p = dns.puny.last().unwrap().clone();
        rules_set(s, I_PUNY, &p);
    }
    Some(host)
}

#[derive(Clone, Copy)]
enum HostSet {
    Hosts,
    Ns,
    Mx,
}

fn add_puny(dns: &mut Dns, name: &[u8]) {
    if super::memstr(name, b"xn--").is_some() && !dns.puny.iter().any(|p| p == name) {
        dns.puny.push(ascii_strdown(name));
    }
}

/// `g_hostname_to_unicode(name)` (dev7 `dns_hostname`) falling back to the raw name.
fn uni_or_raw(name: &[u8]) -> Vec<u8> {
    dns_hostname(name).unwrap_or_else(|| crate::field::c_strndup(name))
}

/// Answer names, PTR and SRV targets: like `uni_or_raw`, dev7 lowercases the raw name.
fn uni_or_lower(name: &[u8]) -> Vec<u8> {
    if crate::config::arkime7() {
        dns_hostname7(name).unwrap_or_else(|| utf8_strdown(name))
    } else {
        uni_or_raw(name)
    }
}

/// `dns_parser_rr_svcb`. `data` is the rdata; compression pointers are relative to it (like C).
/// dev7: real HTTPS records have a few params and alpn/hint values
const DNS_SVCB_MAX: usize = 16;

/// dev7 dns_svcb_json_len: upper bound of what an https answer writes, strings can escape to 6x.
fn svcb_json_len(dname: &[u8], vals: &[SvcbVal]) -> u32 {
    let mut len = 32 + dname.len() as u32 * 6;
    for v in vals {
        len += match v {
            SvcbVal::Alpn(l) => 8 + l.iter().map(|a| a.len() as u32 * 6 + 1).sum::<u32>(),
            SvcbVal::V4(l) => 12 + l.len() as u32 * 16,
            SvcbVal::V6(l) => 12 + l.len() as u32 * 46,
            _ => 16,
        };
    }
    len
}

fn parse_svcb(s: &mut Session, data: &[u8]) -> Option<(u16, Vec<u8>, Vec<SvcbVal>)> {
    let v7 = crate::config::arkime7();
    if data.len() < 3 {
        return None;
    }
    let mut bsb = Bsb::new(data);
    let prio = bsb.u16().unwrap_or(0);
    let name = dns_name(s, data, &mut bsb);
    let name = match name {
        Some(n) if !bsb.is_error() => n,
        _ => return None,
    };
    let dname = if name.is_empty() {
        b".".to_vec()
    } else {
        match dns_hostname(&name) {
            Some(d) => d,
            None => {
                if !utf8_validate(&name) {
                    return None;
                }
                name.clone()
            }
        }
    };
    let mut vals = Vec::new();
    while bsb.remaining() >= 4 && !bsb.is_error() {
        if v7 && vals.len() >= DNS_SVCB_MAX {
            s.add_tag("dns:svcb-truncated");
            break;
        }
        let key = bsb.u16().unwrap_or(0);
        let len = bsb.u16().unwrap_or(0) as usize;
        if len > bsb.remaining() {
            return Some((prio, dname, vals));
        }
        let ptr = &bsb.work()[..len];
        let v = match key {
            SVCB_ALPN => {
                let mut l = Vec::new();
                let mut a = Bsb::new(ptr);
                while a.remaining() > 1 && !a.is_error() {
                    if v7 && l.len() >= DNS_SVCB_MAX {
                        s.add_tag("dns:svcb-truncated");
                        break;
                    }
                    let alen = a.u8().unwrap_or(0) as usize;
                    if let Some(p) = a.ptr(alen) {
                        l.push(crate::field::c_strndup(p));
                    }
                }
                SvcbVal::Alpn(l)
            }
            SVCB_PORT => {
                if len == 2 {
                    SvcbVal::Port(((ptr[0] as u16) << 8) | ptr[1] as u16)
                } else {
                    SvcbVal::Other
                }
            }
            SVCB_IPV4 => {
                let mut l = Vec::new();
                let mut a = Bsb::new(ptr);
                while a.remaining() > 3 && !a.is_error() {
                    if v7 && l.len() >= DNS_SVCB_MAX {
                        s.add_tag("dns:svcb-truncated");
                        break;
                    }
                    if let Some(p) = a.ptr(4) {
                        l.push([p[0], p[1], p[2], p[3]]);
                    }
                }
                SvcbVal::V4(l)
            }
            SVCB_IPV6 => {
                let mut l = Vec::new();
                let mut a = Bsb::new(ptr);
                while a.remaining() > 15 && !a.is_error() {
                    if v7 && l.len() >= DNS_SVCB_MAX {
                        s.add_tag("dns:svcb-truncated");
                        break;
                    }
                    if let Some(p) = a.ptr(16) {
                        let mut ip = [0u8; 16];
                        ip.copy_from_slice(p);
                        l.push(ip);
                    }
                }
                SvcbVal::V6(l)
            }
            _ => SvcbVal::Other,
        };
        bsb.skip(len as i64);
        vals.push(v);
    }
    Some((prio, dname, vals))
}

fn dns_field_mut(s: &mut Session) -> Option<&mut crate::field::Field> {
    s.field_mut(f().dns)
}

fn find_dns<'a>(s: &'a mut Session, key: &[u8]) -> Option<&'a mut Dns> {
    let fld = dns_field_mut(s)?;
    if let FieldVal::Object(m) = &mut fld.val {
        return m.get_mut(key).and_then(|o| o.as_any_mut()).and_then(|a| a.downcast_mut::<Dns>());
    }
    None
}

fn json_size(s: &mut Session) -> u32 {
    dns_field_mut(s).map(|f| f.json_size).unwrap_or(0)
}

/// `dns_parser`: `kind` 0 = dns, 1 = llmnr, 2 = mdns.
pub fn dns_parser(s: &mut Session, kind: u8, data: &[u8]) {
    let len = data.len();
    if len < 17 {
        return;
    }
    let packet_uid = ((data[0] as u16) << 8) | data[1] as u16;
    let qr = (data[2] >> 7) & 1;
    let opcode_id = (data[2] >> 3) & 0xf;
    if opcode_id > 5 {
        return;
    }
    let qd_count = ((data[4] as usize) << 8) | data[5] as usize;
    let counts = [
        ((data[6] as usize) << 8) | data[7] as usize,
        ((data[8] as usize) << 8) | data[9] as usize,
        ((data[10] as usize) << 8) | data[11] as usize,
    ];
    match kind {
        0 => s.add_protocol("dns"),
        1 => s.add_protocol("llmnr"),
        2 => s.add_protocol("mdns"),
        _ => {}
    }
    let mdns = kind == 2;
    if qd_count != 1 && !mdns {
        s.add_tag("dns:qdcount-not-1");
        return;
    }
    let mut bsb = Bsb::new(&data[12..]);

    // The raw (escaped) query name and its decoded form; None hostname = root.
    let mut raw_name: Vec<u8> = Vec::new();
    let hostname: Option<Vec<u8>>;
    let (mut type_id, mut class_id) = (0u16, 0u16);
    if qd_count == 0 {
        hostname = None;
    } else {
        let name = match dns_name(s, data, &mut bsb) {
            Some(n) if !bsb.is_error() => n,
            _ => return,
        };
        if name.is_empty() {
            hostname = None;
        } else {
            hostname = match dns_hostname(&name) {
                Some(h) => Some(h),
                None => {
                    tag_bad_name(s, &name);
                    if !utf8_validate(&name) {
                        return;
                    }
                    Some(strdown(&name))
                }
            };
        }
        raw_name = name;
        type_id = bsb.u16().unwrap_or(0);
        class_id = bsb.u16().unwrap_or(0);
        if mdns {
            class_id &= 0x7fff;
        }
    }

    let host_bytes: &[u8] = hostname.as_deref().unwrap_or(ROOT);
    let key = obj_key(packet_uid, opcode_id, class_id, type_id, host_bytes);
    let mut json_len = DEFAULT_JSON_LEN;
    let fid = f().dns;

    if find_dns(s, &key).is_none() {
        let mut dns = Dns {
            query: Query {
                hostname: hostname.clone(),
                class: qclass(class_id),
                typ: qtype(type_id),
                opcode: OPCODES[opcode_id as usize],
                type_id,
                class_id,
                packet_uid,
                opcode_id,
            },
            hosts: IndexSet::new(),
            ns_hosts: IndexSet::new(),
            mx_hosts: IndexSet::new(),
            puny: Vec::new(),
            ips: IndexSet::new(),
            ns_ips: IndexSet::new(),
            mx_ips: IndexSet::new(),
            answers: Vec::new(),
            rcode: None,
            header_flags: 0,
        };
        let mut sets: Vec<(usize, Vec<u8>)> = vec![(I_OPCODE, dns.query.opcode.as_bytes().to_vec())];
        if let Some(c) = dns.query.class {
            sets.push((I_QCLASS, c.as_bytes().to_vec()));
        }
        if let Some(t) = dns.query.typ {
            sets.push((I_QTYPE, t.as_bytes().to_vec()));
        }
        if let Some(h) = &hostname {
            if utf8_validate(crate::field::c_strndup(h).as_slice()) && dns.hosts.insert(crate::field::c_strndup(h)) {
                json_len += host_ip_json_len();
                sets.push((I_HOST, crate::field::c_strndup(h)));
            }
            add_puny(&mut dns, &raw_name);
            if let Some(p) = dns.puny.last() {
                sets.push((I_PUNY, p.clone()));
            }
            sets.push((I_QHOST, h.clone()));
        }
        if !s.add_object(fid, Box::new(dns), json_len) {
            return;
        }
        for (w, v) in sets {
            rules_set(s, w, &v);
        }
    }

    if qr == 0 {
        if json_size(s) > DNS_MAX_JSON_SIZE {
            s.mid_save = true;
        }
        return;
    }

    if mdns && qd_count > 1 {
        let mut q = 1;
        while !bsb.is_error() && q < qd_count {
            let _ = dns_name(s, data, &mut bsb);
            if bsb.is_error() {
                return;
            }
            bsb.skip(4);
            q += 1;
        }
        if bsb.is_error() {
            return;
        }
    }

    // Work on a detached copy of the object so the session stays borrowable for tags,
    // then put it back (the object is plain data).
    let Some(mut dns) = find_dns(s, &key).map(|d| std::mem::replace(d, Dns::placeholder())) else { return };

    let mut rcode_id = (data[3] & 0xf) as usize;
    dns.rcode = Some(RCODES[rcode_id]);
    rules_set(s, I_STATUS, RCODES[rcode_id].as_bytes());
    let parse_all = f().parse_all;

    'records: for (rt, &record_num) in counts.iter().enumerate() {
        let record_type = rt + 1;
        let mut i = 0;
        while !bsb.is_error() && i < record_num {
            i += 1;
            if json_len > DNS_MAX_MSG_JSON_SIZE {
                s.add_tag("dns:records-truncated");
                break 'records;
            }
            let Some(name) = dns_name(s, data, &mut bsb) else { break };
            if bsb.is_error() {
                break;
            }
            let ans_name: Option<Vec<u8>> = if name.is_empty() {
                None
            } else {
                let n = uni_or_lower(&name);
                add_puny(&mut dns, &name);
                Some(n)
            };
            let ans_name_bytes: Vec<u8> = ans_name.clone().unwrap_or_else(|| ROOT.to_vec());
            let antype = bsb.u16().unwrap_or(0);
            let mut anclass = bsb.u16().unwrap_or(0);
            if mdns {
                anclass &= 0x7fff;
            }
            let anttl = bsb.u32().unwrap_or(0);
            let rdlength = bsb.u16().unwrap_or(0) as usize;
            if bsb.remaining() < rdlength {
                break;
            }
            if antype == 41 && record_type == 3 {
                let ext = ((anttl >> 24) & 0xff) as usize;
                if ext != 0 {
                    let full = (ext << 4) | (data[3] & 0x0f) as usize;
                    if full < 24 {
                        rcode_id = full;
                        dns.rcode = Some(RCODES[rcode_id]);
                    }
                }
            }
            if anclass != CLASS_IN {
                bsb.skip(rdlength as i64);
                continue;
            }
            let mut rd = bsb.sub(rdlength);
            let rdata = match antype {
                RR_A => {
                    if rd.remaining() != 4 {
                        continue;
                    }
                    let p = rd.work();
                    let ip4 = [p[0], p[1], p[2], p[3]];
                    let mut v = [0u8; 16];
                    v[10] = 0xff;
                    v[11] = 0xff;
                    v[12..].copy_from_slice(&ip4);
                    if dns.query.host() == ans_name_bytes.as_slice() || dns.hosts.contains(&ans_name_bytes) {
                        dns.ips.insert(v);
                        json_len += host_ip_json_len();
                    }
                    if parse_all {
                        if dns.ns_hosts.contains(&ans_name_bytes) {
                            dns.ns_ips.insert(v);
                            json_len += host_ip_json_len();
                        }
                        if dns.mx_hosts.contains(&ans_name_bytes) {
                            dns.mx_ips.insert(v);
                            json_len += host_ip_json_len();
                        }
                    }
                    Rdata::A(ip4)
                }
                RR_NS => {
                    let n = dns_name(s, data, &mut rd);
                    let Some(n) = n.filter(|n| !n.is_empty() && !rd.is_error()) else { continue };
                    if parse_all {
                        match add_host(s, &mut dns, HostSet::Ns, &mut json_len, &n) {
                            Some(h) => Rdata::Ns(h),
                            None => continue,
                        }
                    } else {
                        match dns_hostname(&n) {
                            Some(h) => Rdata::Ns(h),
                            None => {
                                if !utf8_validate(&n) {
                                    continue;
                                }
                                Rdata::Ns(if crate::config::arkime7() { utf8_strdown(&n) } else { n })
                            }
                        }
                    }
                }
                RR_CNAME => {
                    let n = dns_name(s, data, &mut rd);
                    let Some(n) = n.filter(|n| !n.is_empty() && !rd.is_error()) else { continue };
                    match add_host(s, &mut dns, HostSet::Hosts, &mut json_len, &n) {
                        Some(h) => Rdata::Cname(h),
                        None => continue,
                    }
                }
                RR_PTR => {
                    let n = dns_name(s, data, &mut rd);
                    let Some(n) = n.filter(|n| !n.is_empty() && !rd.is_error()) else { continue };
                    let p = uni_or_lower(&n);
                    json_len += if crate::config::arkime7() { p.len() } else { n.len() } as u32 + 16;
                    Rdata::Ptr(p)
                }
                RR_MX => {
                    let pref = rd.u16().unwrap_or(0);
                    let n = dns_name(s, data, &mut rd);
                    let Some(n) = n.filter(|n| !n.is_empty() && !rd.is_error()) else { continue };
                    let set = if parse_all { HostSet::Mx } else { HostSet::Hosts };
                    match add_host(s, &mut dns, set, &mut json_len, &n) {
                        Some(h) => Rdata::Mx(pref, h),
                        None => continue,
                    }
                }
                RR_AAAA => {
                    if rd.remaining() != 16 {
                        continue;
                    }
                    let mut ip = [0u8; 16];
                    ip.copy_from_slice(rd.ptr(16).unwrap_or(&[0u8; 16]));
                    if dns.query.host() == ans_name_bytes.as_slice() || dns.hosts.contains(&ans_name_bytes) {
                        dns.ips.insert(ip);
                        json_len += host_ip_json_len();
                    }
                    if dns.ns_hosts.contains(&ans_name_bytes) {
                        dns.ns_ips.insert(ip);
                        json_len += host_ip_json_len();
                    }
                    if dns.mx_hosts.contains(&ans_name_bytes) {
                        dns.mx_ips.insert(ip);
                        json_len += host_ip_json_len();
                    }
                    Rdata::Aaaa(ip)
                }
                RR_SRV => {
                    let prio = rd.u16().unwrap_or(0);
                    let weight = rd.u16().unwrap_or(0);
                    let port = rd.u16().unwrap_or(0);
                    let n = dns_name(s, data, &mut rd);
                    let Some(n) = n.filter(|n| !n.is_empty() && !rd.is_error()) else { continue };
                    let t = uni_or_lower(&n);
                    json_len += if crate::config::arkime7() { t.len() } else { n.len() } as u32 + 64;
                    Rdata::Srv(prio, weight, port, t)
                }
                RR_HTTPS => match parse_svcb(s, rd.work()) {
                    Some((prio, dname, vals)) => {
                        json_len += if crate::config::arkime7() {
                            host_ip_json_len() + svcb_json_len(&dname, &vals)
                        } else {
                            HOST_IP_JSON_LEN_6 + vals.len() as u32 * 50
                        };
                        Rdata::Https(prio, dname, vals)
                    }
                    None => continue,
                },
                RR_TXT => {
                    let mut txts = Vec::new();
                    let mut ok = true;
                    while rd.remaining() > 0 {
                        let tl = rd.u8().unwrap_or(0) as usize;
                        let Some(p) = rd.ptr(tl) else {
                            ok = false;
                            break;
                        };
                        if tl == 0 {
                            continue;
                        }
                        txts.push(crate::field::c_strndup(p));
                        json_len += tl as u32 + 3;
                    }
                    if !ok {
                        continue;
                    }
                    Rdata::Txt(txts)
                }
                RR_CAA => {
                    if rd.remaining() < 3 {
                        continue;
                    }
                    let fl = rd.u8().unwrap_or(0);
                    let tag_len = rd.u8().unwrap_or(0) as usize;
                    let value_len = (rdlength as u16).wrapping_sub(tag_len as u16).wrapping_sub(2) as usize;
                    let Some(tag) = rd.ptr(tag_len) else { continue };
                    let Some(value) = rd.ptr(value_len) else { continue };
                    json_len += (tag_len + value_len) as u32;
                    Rdata::Caa(fl, crate::field::c_strndup(tag), crate::field::c_strndup(value))
                }
                RR_RRSIG => {
                    if rd.remaining() < 18 {
                        continue;
                    }
                    let type_covered = rd.u16().unwrap_or(0);
                    let alg = rd.u8().unwrap_or(0);
                    let labels = rd.u8().unwrap_or(0);
                    let ttl = rd.u32().unwrap_or(0);
                    let exp = rd.u32().unwrap_or(0);
                    let inc = rd.u32().unwrap_or(0);
                    let key_tag = rd.u16().unwrap_or(0);
                    let n = dns_name(s, data, &mut rd);
                    let Some(n) = n.filter(|n| !n.is_empty() && !rd.is_error()) else { continue };
                    json_len += 100 + n.len() as u32;
                    Rdata::Rrsig { type_covered, alg, labels, ttl, exp, inc, key_tag, signer: uni_or_raw(&n) }
                }
                RR_NSEC => {
                    let n = dns_name(s, data, &mut rd);
                    let Some(n) = n.filter(|n| !n.is_empty() && !rd.is_error()) else { continue };
                    let next = uni_or_raw(&n);
                    let mut types = String::new();
                    let mut last_window: i32 = -1;
                    let mut type_cnt = 0u32;
                    'nsec: while rd.remaining() >= 2 && !rd.is_error() {
                        let window = rd.u8().unwrap_or(0);
                        let blen = rd.u8().unwrap_or(0) as usize;
                        if blen > rd.remaining() || blen > 32 || window as i32 <= last_window {
                            break;
                        }
                        last_window = window as i32;
                        for b in 0..blen {
                            let byte = rd.u8().unwrap_or(0);
                            for bit in 0..8 {
                                if byte & (0x80 >> bit) != 0 {
                                    let over = type_cnt >= DNS_MAX_NSEC_TYPES;
                                    type_cnt += 1;
                                    if over {
                                        s.add_tag("dns:nsec-too-many-types");
                                        break 'nsec;
                                    }
                                    let rr = (window as u32 * 256 + b as u32 * 8 + bit) as u16;
                                    match qtype(rr) {
                                        Some(t) => types.push_str(t),
                                        None => types.push_str(&format!("TYPE{rr}")),
                                    }
                                    types.push(' ');
                                }
                            }
                        }
                    }
                    if types.ends_with(' ') {
                        types.pop();
                    }
                    json_len += 50 + n.len() as u32 + types.len() as u32;
                    Rdata::Nsec(next, types.into_bytes())
                }
                RR_DS => {
                    if rd.remaining() < 5 {
                        continue;
                    }
                    let kt = rd.u16().unwrap_or(0);
                    let alg = rd.u8().unwrap_or(0);
                    let dt = rd.u8().unwrap_or(0);
                    let dl = rd.remaining();
                    if dl == 0 {
                        continue;
                    }
                    let Some(d) = rd.ptr(dl) else { continue };
                    let hex: String = d.iter().map(|b| format!("{b:02X}")).collect();
                    json_len += 50 + dl as u32 * 2;
                    Rdata::Ds(kt, alg, dt, hex)
                }
                _ => Rdata::None,
            };
            json_len += ANSWER_JSON_LEN + 2 * ans_name_bytes.len() as u32;
            dns.answers.push(Answer { rdata, class: qclass(anclass), typ: qtype(antype), name: ans_name, ttl: anttl });
        }
    }

    dns.header_flags = ((data[2] & 0x07) << 4) | ((data[3] & 0xf0) >> 4);
    if let Some(d) = find_dns(s, &key) {
        *d = dns;
    }
    if let Some(fld) = dns_field_mut(s) {
        fld.json_size = fld.json_size.wrapping_add(json_len);
        if fld.json_size > DNS_MAX_JSON_SIZE {
            s.mid_save = true;
        }
    }
}

impl Dns {
    fn placeholder() -> Dns {
        Dns {
            query: Query {
                hostname: None,
                class: None,
                typ: None,
                opcode: "",
                type_id: 0,
                class_id: 0,
                packet_uid: 0,
                opcode_id: 0,
            },
            hosts: IndexSet::new(),
            ns_hosts: IndexSet::new(),
            mx_hosts: IndexSet::new(),
            puny: Vec::new(),
            ips: IndexSet::new(),
            ns_ips: IndexSet::new(),
            mx_ips: IndexSet::new(),
            answers: Vec::new(),
            rcode: None,
            header_flags: 0,
        }
    }
}

/// `dns_tcp_parser`
#[derive(serde::Serialize, serde::Deserialize)]
struct DnsTcp {
    pb: ParserBuf,
}

impl super::Parser for DnsTcp {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        if !self.pb.add(which, data) {
            return ParserRc::Unregister;
        }
        while self.pb.len(which) >= 2 {
            let b = self.pb.data(which);
            let dlen = ((b[0] as usize) << 8) | b[1] as usize;
            if dlen < 17 {
                return ParserRc::Unregister;
            }
            let frame = dlen + 2;
            if frame > self.pb.buf_max {
                s.add_tag("dns:tcp-message-too-long");
                self.pb.skip(which, frame);
                continue;
            }
            if self.pb.len(which) < frame {
                return ParserRc::Continue;
            }
            let msg = self.pb.data(which)[2..frame].to_vec();
            dns_parser(s, 0, &msg);
            self.pb.del(which, frame);
        }
        ParserRc::Continue
    }
}

fn tcp_classify(s: &mut Session, _d: &[u8], _w: usize, _uw: &'static str) {
    if s.port2 == 53 && !s.has_protocol("dns") {
        s.add_protocol("dns");
        s.register_parser("dns", Box::new(DnsTcp { pb: ParserBuf::default() }));
    }
}

/// `dns_udp_parser` (uw = kind)
#[derive(serde::Serialize, serde::Deserialize)]
struct DnsUdp {
    kind: u8,
}

impl super::Parser for DnsUdp {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        if self.kind == 0 || (s.port1 != 53 && s.port2 != 53) {
            dns_parser(s, self.kind, data);
        }
        ParserRc::Continue
    }
}

fn udp_classify(s: &mut Session, _d: &[u8], _w: usize, uw: &'static str) {
    let kind = match uw {
        "1" => 1,
        "2" => 2,
        _ => 0,
    };
    s.register_parser_uw("dnsudp", kind as u64, Box::new(DnsUdp { kind }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_object::<Dns>();
    crate::spill::register_parser::<DnsTcp>();
    crate::spill::register_parser::<DnsUdp>();
    use FieldType::*;
    use flags::*;
    let parse_all = c.cfg.raw.boolean("parseDNSRecordAll", false);
    let output_answers = c.cfg.raw.boolean("dnsOutputAnswers", true);
    {
        use crate::fieldops::add_internal as ai;
        let _ = INTERNALS.set([
            ai("dns.host", getcb_host),
            ai("host.dns.nameserver", getcb_ns),
            ai("host.dns.mailserver", getcb_mx),
            ai("dns.puny", getcb_puny),
            ai("dns.status", getcb_status),
            ai("dns.opcode", getcb_opcode),
            ai("dns.query.type", getcb_qtype),
            ai("dns.query.class", getcb_qclass),
            ai("dns.query.host", getcb_qhost),
        ]);
    }

    // arkime_field_object_register("dns", "DNS Query/Responses", ...)
    let dns = c.fields.define("dns", "notreal", "dns", "dns", "dns", "DNS Query/Responses", Object, CNT | NODB);
    let r = &mut *c.fields;
    r.define("dns", "ip", "ip.dns", "DNS IP", "dns.ip", "IP from DNS result", IpGHash, CNT | IPPRE);
    r.define("dns", "ip", "ip.dns.nameserver", "DNS NS IP", "dns.nameserverIp", "IPs for nameservers", IpGHash, CNT | IPPRE);
    r.define("dns", "ip", "ip.dns.mailserver", "DNS MX IP", "dns.mailserverIp", "IPs for mailservers", IpGHash, CNT | IPPRE);
    r.define("dns", "ip", "ip.dns.all", "DNS All IP", "dnsipall", "Shorthand for ip.dns or ip.dns.nameserver", Int, FAKE);
    r.define("dns", "lotermfield", "host.dns", "DNS Host", "dns.host", "DNS lookup hostname", StrHash, CNT | FORCE_UTF8 | FAKE);
    r.define("dns", "lotextfield", "host.dns.tokens", "Hostname Tokens", "dns.hostTokens", "DNS lookup hostname tokens", StrHash, FAKE);
    r.define("dns", "lotermfield", "host.dns.nameserver", "DNS NS Host", "dns.nameserverHost", "Hostnames for Name Server", StrHash, CNT | FORCE_UTF8 | FAKE);
    r.define("dns", "lotermfield", "host.dns.mailserver", "DNS MX Host", "dns.mailserverHost", "Hostnames for Mail Exchange Server", StrHash, CNT | FORCE_UTF8 | FAKE);
    r.define("dns", "lotermfield", "host.dns.all", "DNS All Host", "dnshostall", "Shorthand for host.dns or host.dns.nameserver", Int, FAKE);
    r.define("dns", "lotermfield", "dns.puny", "DNS Puny", "dns.puny", "DNS lookup punycode", StrHash, CNT | FAKE);
    r.define("dns", "uptermfield", "dns.status", "DNS Status Code", "dns.status", "DNS lookup return code", StrHash, CNT | FAKE);
    r.define("dns", "uptermfield", "dns.opcode", "DNS Op Code", "dns.opcode", "DNS lookup op code", StrHash, CNT | FAKE);
    r.define("dns", "uptermfield", "dns.query.type", "DNS Query Type", "dns.qt", "DNS lookup query type", StrHash, CNT | FAKE);
    r.define("dns", "uptermfield", "dns.query.class", "DNS Query Class", "dns.qc", "DNS lookup query class", StrHash, CNT | FAKE);
    r.define("dns", "lotermfield", "dns.query.host", "DNS Query Host", "dns.queryHost", "DNS Query Name", Int, CNT | FAKE);
    // arkime_field_by_exp_add_internal positions (each right after its fake field in dns.c)
    let host = r.add_internal_pos("dns.host");
    r.add_internal_alias("host.dns", host);
    for e in ["host.dns.nameserver", "host.dns.mailserver", "dns.puny", "dns.status", "dns.opcode", "dns.query.type", "dns.query.class", "dns.query.host"] {
        r.add_internal_pos(e);
    }
    r.define("dns", "integer", "dns.answer.cnt", "DNS Answers Cnt", "dns.answersCnt", "Count of DNS Answers", Int, FAKE);
    for (kind, exp, friendly, db, help) in [
        ("uptermfield", "dns.answer.type", "DNS Answer Type", "dns.answers.type", "DNS Answer Type"),
        ("uptermfield", "dns.answer.class", "DNS Answer Class", "dns.answers.class", "DNS Answer Class"),
        ("integer", "dns.answer.ttl", "DNS Answer TTL", "dns.answers.ttl", "DNS Answer TTL"),
        ("ip", "dns.answer.ip", "DNS Answer IP", "dns.answers.ip", "DNS Answer IP"),
        ("termfield", "dns.answer.cname", "DNS Answer CNAME", "dns.answers.cname", "DNS Answer CNAME"),
        ("termfield", "dns.answer.ns", "DNS Answer NS", "dns.answers.nameserver", "DNS Answer NS"),
        ("termfield", "dns.answer.mx", "DNS Answer MX", "dns.answers.mx", "DNS Answer MX"),
        ("integer", "dns.answer.priority", "DNS Answer Priority", "dns.answers.priority", "DNS Answer Priority"),
        ("termfield", "dns.answer.ptr", "DNS Answer PTR", "dns.answers.ptr", "DNS Answer PTR"),
        ("termfield", "dns.answer.srv", "DNS Answer SRV", "dns.answers.srv", "DNS Answer SRV Target"),
        ("integer", "dns.answer.port", "DNS Answer Port", "dns.answers.port", "DNS Answer SRV Port"),
        ("integer", "dns.answer.weight", "DNS Answer Weight", "dns.answers.weight", "DNS Answer SRV Weight"),
        ("termfield", "dns.answer.https", "DNS Answer HTTPS", "dns.answers.https", "DNS Answer HTTPS"),
        ("termfield", "dns.answer.txt", "DNS Answer TXT", "dns.answers.txt", "DNS Answer TXT"),
        ("termfield", "dns.answer.caa", "DNS Answer CAA", "dns.answers.caa", "DNS Answer CAA"),
        ("termfield", "dns.answer.rrsig", "DNS Answer RRSIG", "dns.answers.rrsig", "DNS Answer RRSIG"),
        ("termfield", "dns.answer.nsec", "DNS Answer NSEC", "dns.answers.nsec", "DNS Answer NSEC"),
        ("termfield", "dns.answer.ds", "DNS Answer DS", "dns.answers.ds", "DNS Answer DS"),
    ] {
        r.define("dns", kind, exp, friendly, db, help, Int, FAKE);
    }
    r.define("dns", "uptermfield", "dns.header_flags", "DNS Header Flags", "dns.headerFlags", "DNS Header Flags", Int, FAKE | CNT);
    r.define("dns", "termfield", "dns.answer.name", "DNS Name", "dns.answers.name", "DNS Answer Name", Int, FAKE);

    c.port("dns", "", 53, PORT_TCP_DST, tcp_classify);
    c.port("dns", "0", 53, PORT_UDP, udp_classify);
    c.port("llmnr", "1", 5355, PORT_UDP, udp_classify);
    c.port("mdns", "2", 5353, PORT_UDP, udp_classify);

    let _ = F.set(Fields { dns, parse_all, output_answers, tokens: c.cfg.doc_tokens });
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("dns-mx", &["\"dnsCnt\":", "\"type\":\"MX\""]);
        testutil::assert_pcap("dns-punycode", &["\"puny"]);
    }

    #[test]
    fn crafted_and_fuzz() {
        // response: id 0x1234, QR|RD|RA, 1 question example.com A, 1 answer A 1.2.3.4 (compressed name)
        let msg: &[u8] = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04";
        let mut s = testutil::session();
        dns_parser(&mut s, 0, msg);
        assert!(s.has_protocol("dns"));
        let fld = s.field(f().dns).unwrap();
        let mut out = Vec::new();
        if let FieldVal::Object(m) = &fld.val {
            m.values().next().unwrap().save(&mut out);
        }
        let j = String::from_utf8(out).unwrap();
        assert!(j.contains("\"queryHost\":\"example.com\""), "{j}");
        assert!(j.contains("\"ip\":[\"1.2.3.4\"]"), "{j}");
        testutil::fuzz_seed(msg, |s, d| {
            dns_parser(s, 0, d);
            dns_parser(s, 2, d);
            let mut t = DnsTcp { pb: ParserBuf::default() };
            let mut framed = vec![(d.len() >> 8) as u8, d.len() as u8];
            framed.extend_from_slice(d);
            let _ = super::super::Parser::parse(&mut t, s, &framed, 0);
            let _ = super::super::Parser::parse(&mut t, s, d, 1);
        });
    }

    #[test]
    fn hash_matches_fnv() {
        let q = Query {
            hostname: Some(b"a".to_vec()),
            class: None,
            typ: None,
            opcode: "QUERY",
            type_id: 1,
            class_id: 1,
            packet_uid: 0x1234,
            opcode_id: 0,
        };
        let fnv = (0x811c9dc5u32 ^ b'a' as u32).wrapping_mul(0x01000193);
        assert_eq!(dns_hash(&q), fnv ^ (0x1234 << 8) ^ (1 << 16 | 1));
    }
}
