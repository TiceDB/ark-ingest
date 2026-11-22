//! X.509 certificate info (parsers/certs.c): the `cert` OBJECT field.
//!
//! Exposes Arkime's named functions as plain functions:
//! * `process_server_certificate` = "tls_process_server_certificate" (TLS Certificate handshake body)
//! * `process_single_certificate` = "tls_process_single_certificate" (one raw DER cert, for isakmp/opcua)
//!
//! "tls_process_certificate_wInfo" (only provided by the closed ja4plus plugin) is not called.
//! The internal `cert.alt` rules field (`arkime_field_by_exp_add_internal`) is `fieldops::Internal::Ext`.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use sha1::{Digest, Sha1};

use super::ParserInit;
use super::util::asn1;
use super::util::asn1::Bsb;
use super::util::oids::oid_short_name;
use super::util::oids_ln::{curve_bits, oid_long_name};
use crate::field::{flags, FieldId, FieldObject, FieldType};
use crate::json::js0n_str;
use crate::session::Session;

const MAX_CERTS: usize = 100;

static CERTS_FIELD: OnceLock<FieldId> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[derive(serde::Serialize, serde::Deserialize)]
struct CStr {
    s: Vec<u8>,
    utf8: bool,
}

#[derive(Clone, Debug, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct CertName {
    common_name: Vec<CStr>,
    org_name: Vec<CStr>,
    org_unit: Vec<CStr>,
}

/// `ArkimeCertsInfo_t`
#[derive(Clone, Debug, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct CertsInfo {
    not_before: u64,
    not_after: u64,
    issuer: CertName,
    subject: CertName,
    alt: Vec<CStr>,
    serial: Vec<u8>,
    hash: String,
    is_ca: bool,
    #[serde(with = "crate::spill::with::opt_static_str")]
    public_algorithm: Option<crate::spill::with::StaticStr>,
    #[serde(with = "crate::spill::with::opt_static_str")]
    curve: Option<crate::spill::with::StaticStr>,
    /// Arkime 7 (dev7 certs.c) additions, written only when `v7`.
    v7: bool,
    #[serde(with = "crate::spill::with::opt_static_str")]
    signature_algorithm: Option<crate::spill::with::StaticStr>,
    sha256: String,
    version: u8,
    key_length: u32,
    exponent: u64,
    path_len: i16,
    alt_email: Vec<CStr>,
    alt_uri: Vec<CStr>,
    alt_ip: Vec<CStr>,
    /// ja4plus (`tls_process_certificate_wInfo` -> `certsinfo_update_extra`): ja4x, ja4x_r
    #[serde(default)]
    extra: Vec<(String, String)>,
}

/// dev7: big CA certs have a few hundred alt names, subjects a handful of names
const CERT_MAX_ALT_NAMES: usize = 256;
const CERT_MAX_NAMES: usize = 16;

/// dev7 certinfo_room: false (and the session tagged) once a list is full.
fn room(s: Option<&mut Session>, l: &[CStr], max: usize) -> bool {
    if l.len() < max {
        return true;
    }
    if let Some(s) = s {
        s.add_tag("cert-too-many-names");
    }
    false
}

/// g_strndup: at most `n` bytes, stopping at NUL.
fn strndup(v: &[u8]) -> Vec<u8> {
    crate::field::c_strndup(v)
}

/// g_utf8_validate(value, len): valid UTF-8 without NUL bytes.
fn utf8_validate(v: &[u8]) -> bool {
    !v.contains(&0) && std::str::from_utf8(v).is_ok()
}

fn ascii_strdown(v: &[u8]) -> Vec<u8> {
    strndup(v).to_ascii_lowercase()
}

impl CertsInfo {
    fn save_list(out: &mut Vec<u8>, name: &str, l: &[CStr]) {
        if l.is_empty() {
            return;
        }
        out.extend_from_slice(format!("\"{name}\":[").as_bytes());
        for s in l {
            js0n_str(out, &s.s, s.utf8);
            out.push(b',');
        }
        out.pop();
        out.extend_from_slice(b"],");
    }

    fn save_impl(&self, out: &mut Vec<u8>, first_packet_sec: i64) {
        out.push(b'{');
        out.extend_from_slice(format!("\"hash\":\"{}\",", self.hash).as_bytes());
        if let Some(p) = self.public_algorithm {
            out.extend_from_slice(format!("\"publicAlgorithm\":\"{p}\",").as_bytes());
        }
        if let Some(c) = self.curve {
            out.extend_from_slice(format!("\"curve\":\"{c}\",").as_bytes());
        }
        if self.v7 {
            if let Some(a) = self.signature_algorithm {
                out.extend_from_slice(format!("\"signatureAlgorithm\":\"{a}\",").as_bytes());
            }
            out.extend_from_slice(format!("\"sha256\":\"{}\",\"version\":{},", self.sha256, self.version).as_bytes());
            if self.key_length != 0 {
                out.extend_from_slice(format!("\"keyLength\":{},", self.key_length).as_bytes());
            }
            if self.exponent != 0 {
                out.extend_from_slice(format!("\"exponent\":{},", self.exponent).as_bytes());
            }
            if self.path_len >= 0 {
                out.extend_from_slice(format!("\"pathLen\":{},", self.path_len).as_bytes());
            }
        }
        Self::save_list(out, "issuerCN", &self.issuer.common_name);
        Self::save_list(out, "issuerON", &self.issuer.org_name);
        Self::save_list(out, "issuerOU", &self.issuer.org_unit);
        Self::save_list(out, "subjectCN", &self.subject.common_name);
        Self::save_list(out, "subjectON", &self.subject.org_name);
        Self::save_list(out, "subjectOU", &self.subject.org_unit);
        out.extend_from_slice(b"\"serial\":\"");
        for b in &self.serial {
            out.extend_from_slice(format!("{b:02x}").as_bytes());
        }
        out.extend_from_slice(b"\",");
        if !self.alt.is_empty() {
            out.extend_from_slice(format!("\"altCnt\":{},", self.alt.len()).as_bytes());
        }
        Self::save_list(out, "alt", &self.alt);
        Self::save_list(out, "altEmail", &self.alt_email);
        Self::save_list(out, "altUri", &self.alt_uri);
        Self::save_list(out, "altIp", &self.alt_ip);
        let nb = self.not_before as i64;
        let na = self.not_after as i64;
        out.extend_from_slice(format!("\"notBefore\":{},", nb.wrapping_mul(1000)).as_bytes());
        out.extend_from_slice(format!("\"notAfter\":{},", na.wrapping_mul(1000)).as_bytes());
        let fp = first_packet_sec as u64;
        if self.not_after < fp {
            out.extend_from_slice(b"\"remainingDays\":0,\"remainingSeconds\":0,");
        } else {
            let r = self.not_after.wrapping_sub(fp);
            out.extend_from_slice(format!("\"remainingDays\":{},", (r / 86400) as i64).as_bytes());
            out.extend_from_slice(format!("\"remainingSeconds\":{},", r as i64).as_bytes());
        }
        let v = na.wrapping_sub(nb);
        out.extend_from_slice(format!("\"validDays\":{},", v / 86400).as_bytes());
        out.extend_from_slice(format!("\"validSeconds\":{}", v).as_bytes());
        for (k, v) in &self.extra {
            out.extend_from_slice(format!(",\"{k}\":\"{v}\"").as_bytes());
        }
        out.push(b'}');
    }
}

static CERT_ALT: OnceLock<crate::fieldops::Internal> = OnceLock::new();

/// `certs_getcb_alt`: alt names of every certificate of the session.
fn getcb_alt(s: &Session) -> Option<Vec<Vec<u8>>> {
    let f = s.field(*CERTS_FIELD.get()?)?;
    let crate::field::FieldVal::Object(m) = &f.val else { return None };
    let mut v = Vec::new();
    for o in m.values() {
        if let Some(c) = o.as_any().and_then(|a| a.downcast_ref::<CertsInfo>()) {
            v.extend(c.alt.iter().map(|x| x.s.clone()));
        }
    }
    Some(v)
}

impl FieldObject for CertsInfo {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    /// certinfo_cmp: serial, list counts and issuer/subject strings.
    fn key(&self) -> Vec<u8> {
        let mut k = Vec::with_capacity(64);
        let mut push = |v: &[u8]| {
            k.extend_from_slice(&(v.len() as u32).to_le_bytes());
            k.extend_from_slice(v);
        };
        push(&self.serial);
        for l in [
            &self.issuer.common_name,
            &self.issuer.org_name,
            &self.issuer.org_unit,
            &self.subject.common_name,
            &self.subject.org_name,
            &self.subject.org_unit,
        ] {
            push(&(l.len() as u32).to_le_bytes());
            for s in l {
                push(&s.s);
            }
        }
        k
    }

    fn save(&self, out: &mut Vec<u8>) {
        self.save_impl(out, 0)
    }

    fn save_session(&self, out: &mut Vec<u8>, first_packet_sec: i64) {
        self.save_impl(out, first_packet_sec)
    }

    /// certinfo_hash
    fn hash32(&self) -> u32 {
        let c = |n: usize| n as u32;
        let base = (c(self.issuer.common_name.len()) << 18)
            | (c(self.issuer.org_name.len()) << 12)
            | (c(self.subject.common_name.len()) << 6)
            | c(self.subject.org_name.len());
        if self.serial.is_empty() {
            return base;
        }
        ((self.serial[0] as u32) << 28) | ((self.serial[self.serial.len() - 1] as u32) << 24) | base
    }
}

fn key_usage(ci: &mut CertsInfo, b: &mut Bsb) {
    while b.remaining() >= 2 {
        if let Some(t) = get_tlv(b)
            && t.tag == 4
            && t.value.len() >= 4
            && t.value[0] == 3
        {
            ci.is_ca = t.value[3] & 0x04 != 0;
        }
    }
}

/// dev7 certinfo_basic_constraints: cA and pathLenConstraint.
fn basic_constraints(ci: &mut CertsInfo, b: &mut Bsb) {
    // optional critical BOOLEAN, then OCTET STRING wrapping SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
    let mut t = get_tlv(b);
    if t.is_some_and(|x| x.tag == 1) {
        t = get_tlv(b);
    }
    let Some(t) = t.filter(|t| t.tag == 4) else { return };
    let Some(t) = get_tlv(&mut Bsb::new(t.value)).filter(|t| t.pc != 0) else { return };
    let mut sb = Bsb::new(t.value);
    while sb.remaining() >= 2 {
        let Some(v) = get_tlv(&mut sb) else { return };
        // a cA BOOLEAN (basicConstraintsCA) isn't saved
        if !(v.tag == 1 && v.value.len() == 1 && v.value[0] != 0) && v.tag == 2 && (1..=2).contains(&v.value.len()) {
            ci.path_len = if v.value.len() == 1 { v.value[0] as i16 } else { (((v.value[0] as u16) << 8) | v.value[1] as u16) as i16 };
        }
    }
}

/// dev7 certinfo_alt_add.
fn alt_add(s: &mut Session, l: &mut Vec<CStr>, v: &[u8]) {
    if room(Some(s), l, CERT_MAX_ALT_NAMES) {
        l.push(CStr { s: strndup(v), utf8: true });
    }
}

/// dev7 certinfo_alt_names: GeneralName choices are context specific tags inside the subjectAltName.
fn alt_names7(s: &mut Session, ci: &mut CertsInfo, b: &mut Bsb, last_oid: &mut String, depth: u32, in_san: bool) {
    if depth > 20 {
        return;
    }
    while b.remaining() >= 2 {
        let cls = b.work()[0] & 0xc0;
        let Some(t) = get_tlv(b) else { return };
        if t.pc != 0 {
            alt_names7(s, ci, &mut Bsb::new(t.value), last_oid, depth + 1, in_san);
        } else if !in_san && cls == 0 && t.tag == 6 {
            *last_oid = asn1::decode_oid(t.value, 100);
            if last_oid == "2.5.29.15" {
                key_usage(ci, b);
            }
            if last_oid == "2.5.29.19" {
                basic_constraints(ci, b);
            }
            if last_oid != "2.5.29.17" {
                last_oid.clear();
            }
        } else if !in_san && !last_oid.is_empty() && t.tag == 4 {
            alt_names7(s, ci, &mut Bsb::new(t.value), last_oid, depth + 1, true);
            return;
        } else if in_san && cls == 0x80 && t.tag == 2 {
            if !utf8_validate(t.value) {
                s.add_tag("bad-altname");
            } else if room(Some(s), &ci.alt, CERT_MAX_ALT_NAMES) {
                ci.alt.push(CStr { s: ascii_strdown(t.value), utf8: true });
            }
        } else if in_san && cls == 0x80 && (t.tag == 1 || t.tag == 6) {
            // rfc822Name and uniformResourceIdentifier
            if utf8_validate(t.value) {
                let mut l = std::mem::take(if t.tag == 1 { &mut ci.alt_email } else { &mut ci.alt_uri });
                alt_add(s, &mut l, t.value);
                *(if t.tag == 1 { &mut ci.alt_email } else { &mut ci.alt_uri }) = l;
            }
        } else if in_san && cls == 0x80 && t.tag == 7 && (t.value.len() == 4 || t.value.len() == 16) {
            let ip = if t.value.len() == 4 {
                std::net::Ipv4Addr::new(t.value[0], t.value[1], t.value[2], t.value[3]).to_string()
            } else {
                let mut a = [0u8; 16];
                a.copy_from_slice(t.value);
                std::net::Ipv6Addr::from(a).to_string()
            };
            let mut l = std::mem::take(&mut ci.alt_ip);
            alt_add(s, &mut l, ip.as_bytes());
            ci.alt_ip = l;
        }
    }
    last_oid.clear();
}

fn alt_names(s: &mut Session, ci: &mut CertsInfo, b: &mut Bsb, last_oid: &mut String, depth: u32) {
    if depth > 20 {
        return;
    }
    while b.remaining() >= 2 {
        let Some(t) = get_tlv(b) else { return };
        if t.pc != 0 {
            alt_names(s, ci, &mut Bsb::new(t.value), last_oid, depth + 1);
        } else if t.tag == 6 {
            *last_oid = asn1::decode_oid(t.value, 100);
            if last_oid == "2.5.29.15" {
                key_usage(ci, b);
            }
            if last_oid != "2.5.29.17" {
                last_oid.clear();
            }
        } else if !last_oid.is_empty() && t.tag == 4 {
            alt_names(s, ci, &mut Bsb::new(t.value), last_oid, depth + 1);
            return;
        } else if !last_oid.is_empty() && t.tag == 2 {
            if utf8_validate(t.value) {
                ci.alt.push(CStr { s: ascii_strdown(t.value), utf8: true });
                if let Some(&i) = CERT_ALT.get() {
                    let v = ci.alt.last().unwrap().s.clone();
                    crate::rules::internal_set(s, i, &v);
                }
            } else {
                s.add_tag("bad-altname");
            }
        }
    }
    last_oid.clear();
}

fn process_depth(mut s: Option<&mut Session>, cn: &mut CertName, b: &mut Bsb, depth: u32) {
    let mut last_oid = String::new();
    let v7 = s.is_some();
    if depth > 20 {
        return;
    }
    while b.remaining() > 0 {
        let Some(t) = get_tlv(b) else { return };
        if t.pc != 0 {
            process_depth(s.as_deref_mut(), cn, &mut Bsb::new(t.value), depth + 1);
        } else if t.tag == 6 {
            last_oid = asn1::decode_oid(t.value, 1000);
        } else if !last_oid.is_empty() && (t.tag == 20 || t.tag == 19 || t.tag == 12) {
            // dev7 caps each name list
            if v7 {
                let l = match last_oid.as_str() {
                    "2.5.4.3" => &cn.common_name,
                    "2.5.4.10" => &cn.org_name,
                    "2.5.4.11" => &cn.org_unit,
                    _ => continue,
                };
                if !room(s.as_deref_mut(), l, CERT_MAX_NAMES) {
                    continue;
                }
            }
            match last_oid.as_str() {
                "2.5.4.3" => {
                    let utf8 = t.tag == 12 && utf8_validate(t.value);
                    let v = if utf8 {
                        // validated above, so from_utf8 succeeds
                        std::str::from_utf8(t.value).map(|x| x.to_lowercase().into_bytes()).unwrap_or_default()
                    } else {
                        ascii_strdown(t.value)
                    };
                    cn.common_name.push(CStr { s: v, utf8 });
                }
                "2.5.4.10" => cn.org_name.push(CStr { s: strndup(t.value), utf8: t.tag == 12 }),
                "2.5.4.11" => cn.org_unit.push(CStr { s: strndup(t.value), utf8: t.tag == 12 }),
                _ => {}
            }
        }
    }
}

fn process_publickey(ci: &mut CertsInfo, data: &[u8]) {
    let mut b = Bsb::new(data);
    let outer = get_tlv(&mut b);
    let mut tb = match outer {
        Some(t) => Bsb::new(t.value),
        None => Bsb::error(),
    };
    let v = get_tlv(&mut tb);
    let Some(v) = v.filter(|_| b.not_error() && tb.not_error()) else {
        ci.public_algorithm = Some("corrupt");
        return;
    };
    let oid = asn1::decode_oid(v.value, 1000);
    let sn = oid_short_name(&oid);
    ci.public_algorithm = Some(sn.unwrap_or("unknown"));
    if sn == Some("id-ecPublicKey") {
        let c = get_tlv(&mut tb);
        match c {
            Some(c) if tb.not_error() && c.value.len() <= 12 => {
                let oid = asn1::decode_oid(c.value, 1000);
                ci.curve = Some(oid_short_name(&oid).unwrap_or("unknown"));
                if ci.v7
                    && oid_short_name(&oid).is_some()
                    && let Some(bits) = curve_bits(&oid)
                {
                    ci.key_length = bits;
                }
            }
            _ => ci.curve = Some("corrupt"),
        }
        return;
    }
    if !ci.v7 {
        return;
    }
    match sn {
        Some("ED25519") => ci.key_length = 256,
        Some("ED448") => ci.key_length = 456,
        Some("rsaEncryption") => {
            // subjectPublicKey BIT STRING { 0 unused bits, SEQUENCE { modulus INTEGER, publicExponent INTEGER } }
            let Some(v) = get_tlv(&mut b) else { return };
            if b.is_error() || v.tag != 3 || v.value.len() < 2 || v.value[0] != 0 {
                return;
            }
            let mut tb = Bsb::new(&v.value[1..]);
            let Some(sq) = get_tlv(&mut tb).filter(|t| t.pc != 0) else { return };
            if tb.is_error() {
                return;
            }
            let mut tb = Bsb::new(sq.value);
            let Some(m) = get_tlv(&mut tb) else { return };
            if tb.is_error() || m.tag != 2 || m.value.is_empty() {
                return;
            }
            let mut mv = m.value;
            while !mv.is_empty() && mv[0] == 0 {
                mv = &mv[1..];
            }
            if !mv.is_empty() {
                ci.key_length = mv.len() as u32 * 8 - mv[0].leading_zeros();
            }
            let Some(e) = get_tlv(&mut tb) else { return };
            // 7 bytes max so the value fits the signed long ES mapping
            if tb.is_error() || e.tag != 2 || e.value.is_empty() || e.value.len() > 7 {
                return;
            }
            ci.exponent = e.value.iter().fold(0u64, |a, &x| (a << 8) | x as u64);
        }
        _ => {}
    }
}

/// `arkime_parsers_asn_get_tlv` with the C NULL return as `None`.
#[derive(Clone, Copy)]
struct T<'a> {
    pc: u32,
    tag: u32,
    value: &'a [u8],
}

fn get_tlv<'a>(b: &mut Bsb<'a>) -> Option<T<'a>> {
    let t = asn1::get_tlv(b);
    t.value.map(|value| T { pc: t.pc, tag: t.tag, value })
}

fn field() -> FieldId {
    CERTS_FIELD.get().copied().unwrap_or(FieldId::NONE)
}

/// `certinfo_process_single_cert`: Err(badreason) for an undecodable certificate.
fn process_single_cert(s: &mut Session, data: &[u8]) -> Result<(), u32> {
    let cf = field();
    if s.field_count(cf) >= MAX_CERTS {
        s.add_tag("cert:max-certs");
        return Ok(());
    }
    let v7 = crate::config::arkime7();
    let mut ci = CertsInfo { v7, path_len: -1, version: 1, ..Default::default() };
    if v7 {
        use sha2::Digest as _;
        ci.sha256 = sha2::Sha256::digest(data).iter().map(|x| format!("{x:02x}")).collect();
    }
    let digest = Sha1::digest(data);
    let mut h = String::with_capacity(60);
    for (i, d) in digest.iter().enumerate() {
        if i > 0 {
            h.push(':');
        }
        h.push_str(&format!("{d:02x}"));
    }
    ci.hash = h;

    let mut b = Bsb::new(data);
    let t = get_tlv(&mut b).ok_or(1u32)?; // Certificate
    b = Bsb::new(t.value);
    let t = get_tlv(&mut b).ok_or(2u32)?; // signedCertificate
    b = Bsb::new(t.value);
    let mut t = get_tlv(&mut b).ok_or(3u32)?; // serialNumber or version
    if t.pc != 0 {
        // [0] EXPLICIT Version INTEGER, v1(0) v2(1) v3(2)
        if let Some(v) = get_tlv(&mut Bsb::new(t.value))
            && v.tag == 2
            && v.value.len() == 1
        {
            ci.version = v.value[0].wrapping_add(1);
        }
        t = get_tlv(&mut b).ok_or(4u32)?;
    }
    ci.serial = t.value[..t.value.len().min(256)].to_vec();
    let sig = get_tlv(&mut b).ok_or(5u32)?; // signature
    if v7
        && let Some(sv) = get_tlv(&mut Bsb::new(sig.value))
        && sv.tag == 6
        && sv.value.len() < 64
    {
        let oid = asn1::decode_oid(sv.value, 200);
        ci.signature_algorithm = Some(if oid_short_name(&oid).is_some() { oid_long_name(&oid).unwrap_or("unknown") } else { "unknown" });
    }
    let t = get_tlv(&mut b).ok_or(6u32)?; // issuer
    process_depth(if v7 { Some(&mut *s) } else { None }, &mut ci.issuer, &mut Bsb::new(t.value), 0);
    let t = get_tlv(&mut b).ok_or(7u32)?; // validity
    let mut tb = Bsb::new(t.value);
    let t = get_tlv(&mut tb).ok_or(7u32)?;
    ci.not_before = asn1::parse_time(s, t.tag, t.value);
    let t = get_tlv(&mut tb).ok_or(7u32)?;
    ci.not_after = asn1::parse_time(s, t.tag, t.value);
    let t = get_tlv(&mut b).ok_or(8u32)?; // subject
    process_depth(if v7 { Some(&mut *s) } else { None }, &mut ci.subject, &mut Bsb::new(t.value), 0);
    let t = get_tlv(&mut b).ok_or(9u32)?; // subjectPublicKeyInfo
    process_publickey(&mut ci, t.value);
    if b.remaining() > 0 {
        let t = get_tlv(&mut b).ok_or(10u32)?; // extensions
        let mut last_oid = String::new();
        if v7 {
            alt_names7(s, &mut ci, &mut Bsb::new(t.value), &mut last_oid, 0, false);
        } else {
            alt_names(s, &mut ci, &mut Bsb::new(t.value), &mut last_oid, 0);
        }
    }

    let same1 = |a: &[CStr], b: &[CStr]| a.len() == 1 && b.len() == 1 && a[0].s == b[0].s;
    if s.field(cf).is_none()
        && !ci.is_ca
        && (same1(&ci.subject.org_name, &ci.issuer.org_name)
            || (ci.subject.org_name.is_empty() && ci.issuer.org_name.is_empty()))
        && same1(&ci.subject.common_name, &ci.issuer.common_name)
    {
        s.add_tag("cert:self-signed");
    }
    if ci.is_ca {
        s.add_tag("cert:certificate-authority");
    }
    if let Some(j) = super::ja4plus::on()
        && let Some((x, xr)) = super::ja4plus::ja4x_compute(data)
    {
        ci.extra.push(("ja4x".into(), x));
        if j.raw {
            ci.extra.push(("ja4x_r".into(), xr));
        }
    }
    let len = (data.len() as u32).wrapping_mul(3).wrapping_add(if v7 { 600 } else { 300 });
    // dev7: once the cert is in the session cert.alt rules can read back all its names
    let alts: Vec<Vec<u8>> = if v7 { ci.alt.iter().map(|a| a.s.clone()).collect() } else { Vec::new() };
    let added = s.add_object(cf, Box::new(ci), len);
    if v7
        && added
        && let Some(&i) = CERT_ALT.get()
    {
        for a in alts {
            crate::rules::internal_set(s, i, &a);
        }
    }
    Ok(())
}

/// Named func "tls_process_server_certificate": TLS Certificate handshake body (3 byte list length + certs).
pub fn process_server_certificate(s: &mut Session, data: &[u8]) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let mut b = Bsb::new(data);
    b.skip(3);
    while b.remaining() > 3 {
        let c = b.work();
        let clen = (b.remaining() - 3).min(((c[0] as usize) << 16) | ((c[1] as usize) << 8) | c[2] as usize);
        if process_single_cert(s, &c[3..3 + clen]).is_err() {
            break;
        }
        b.skip(clen + 3);
    }
}

/// Named func "tls_process_single_certificate": one raw DER certificate (ISAKMP, OPC UA, ...).
pub fn process_single_certificate(s: &mut Session, data: &[u8]) {
    if !ENABLED.load(Ordering::Relaxed) || data.len() < 10 {
        return;
    }
    let _ = process_single_cert(s, data);
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_object::<CertsInfo>();
    let r = &mut *c.fields;
    // arkime_field_object_register("cert", ...)
    let cf = r.define("cert", "notreal", "cert", "cert", "cert", "Certificates info", FieldType::Object, flags::CNT | flags::NODB);
    let _ = CERTS_FIELD.set(cf);
    let _ = CERT_ALT.set(crate::fieldops::add_internal("cert.alt", getcb_alt));
    let fake = flags::FAKE;
    r.define("cert", "integer", "cert.cnt", "Cert Cnt", "certCnt", "Count of certificates", FieldType::Int, fake);
    r.define("cert", "lotermfield", "cert.alt", "Alt Name", "cert.alt", "Certificate alternative names", FieldType::Int, flags::CNT | fake);
    r.add_internal_pos("cert.alt");
    r.define("cert", "lotermfield", "cert.serial", "Serial Number", "cert.serial", "Serial Number", FieldType::Int, fake);
    r.define("cert", "lotermfield", "cert.issuer.cn", "Issuer CN", "cert.issuerCN", "Issuer's common name", FieldType::Int, fake);
    r.define("cert", "lotermfield", "cert.subject.cn", "Subject CN", "cert.subjectCN", "Subject's common name", FieldType::Int, fake);
    r.define("cert", "termfield", "cert.issuer.on", "Issuer ON", "cert.issuerON", "Issuer's organization name", FieldType::Int, fake);
    r.define("cert", "termfield", "cert.subject.on", "Subject ON", "cert.subjectON", "Subject's organization name", FieldType::Int, fake);
    r.define("cert", "termfield", "cert.issuer.ou", "Issuer Org Unit", "cert.issuerOU", "Issuer's organizational unit", FieldType::Int, fake);
    r.define("cert", "termfield", "cert.subject.ou", "Subject Org Unit", "cert.subjectOU", "Subject's organizational unit", FieldType::Int, fake);
    r.define("cert", "lotermfield", "cert.hash", "Hash", "cert.hash", "SHA1 hash of entire certificate", FieldType::Int, fake);
    r.define("cert", "date", "cert.notbefore", "Not Before", "cert.notBefore", "Certificate is not valid before this date", FieldType::Int, fake);
    r.define("cert", "date", "cert.notafter", "Not After", "cert.notAfter", "Certificate is not valid after this date", FieldType::Int, fake);
    r.define("cert", "integer", "cert.validfor", "Days Valid For", "cert.validDays", "Certificate is valid for this many days total", FieldType::Int, fake);
    r.define("cert", "integer", "cert.remainingDays", "Days remaining", "cert.remainingDays", "Certificate is still valid for this many days", FieldType::Int, fake);
    r.define("cert", "integer", "cert.validforSeconds", "Seconds Valid For", "cert.validSeconds", "Certificate is valid for this many seconds total", FieldType::Int, fake);
    r.define("cert", "integer", "cert.remainingSeconds", "Seconds remaining", "cert.remainingSeconds", "Certificate is still valid for this many seconds", FieldType::Int, fake);
    r.define("cert", "termfield", "cert.curve", "Curve", "cert.curve", "Curve Algorithm", FieldType::Int, fake);
    r.define("cert", "termfield", "cert.publicAlgorithm", "Public Algorithm", "cert.publicAlgorithm", "Public Key Algorithm", FieldType::Int, fake);
    if c.cfg.arkime7 {
        for (k, e, fr, db, h) in [
            ("lotermfield", "cert.alt.email", "Alt Email", "cert.altEmail", "Certificate rfc822Name alternative names"),
            ("termfield", "cert.alt.uri", "Alt URI", "cert.altUri", "Certificate URI alternative names"),
            ("ip", "cert.alt.ip", "Alt IP", "cert.altIp", "Certificate IP alternative names"),
            ("lotermfield", "cert.sha256", "SHA256", "cert.sha256", "SHA256 fingerprint of the certificate"),
            ("termfield", "cert.signatureAlgorithm", "Signature Algorithm", "cert.signatureAlgorithm", "Certificate signature algorithm"),
            ("integer", "cert.version", "Version", "cert.version", "X.509 version"),
            ("integer", "cert.keyLength", "Key Length", "cert.keyLength", "Public key length in bits"),
            ("integer", "cert.exponent", "Exponent", "cert.exponent", "RSA public exponent"),
            ("integer", "cert.pathLen", "Path Length", "cert.pathLen", "Basic constraints path length"),
        ] {
            r.define("cert", k, e, fr, db, h, FieldType::Int, fake);
        }
    }
    c.add_named_func("tls_process_server_certificate", process_server_certificate);
    c.add_named_func("tls_process_single_certificate", process_single_certificate);
    ENABLED.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_order_and_key() {
        let mut a = CertsInfo { serial: vec![0x2e, 0xfb], ..Default::default() };
        a.issuer.common_name.push(CStr { s: b"x".to_vec(), utf8: false });
        assert_eq!(a.hash32(), (0x2e << 28) | (0xfbu32 << 24) | (1 << 18));
        let b = a.clone();
        assert_eq!(a.key(), b.key());
        let mut c = a.clone();
        c.alt.push(CStr { s: b"alt".to_vec(), utf8: true });
        assert_eq!(a.key(), c.key()); // alt names don't take part in the compare
        c.subject.org_unit.push(CStr { s: b"o".to_vec(), utf8: false });
        assert_ne!(a.key(), c.key());
    }

    #[test]
    fn garbage_does_not_panic() {
        let mut x: u32 = 0x1234_5678;
        for len in 0..300usize {
            let mut d = vec![0u8; len];
            for v in d.iter_mut() {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *v = x as u8;
            }
            if len > 2 {
                d[0] = 0x30;
                d[1] = 0x82;
            }
            let mut ci = CertsInfo::default();
            process_publickey(&mut ci, &d);
            let mut cn = CertName::default();
            process_depth(None, &mut cn, &mut Bsb::new(&d), 0);
        }
    }

    #[test]
    fn corpus_certs() {
        crate::parsers::util::testutil::assert_pcap(
            "https-generalizedtime",
            &[
                "\"certCnt\":2",
                "\"hash\":\"59:4d:51:83:75:d0:9c:29:82:26:58:5f:ec:83:7b:60:ce:33:ba:d8\"",
                "\"serial\":\"2e8f3b9cbc17eacb6459a3b8c0b598fb\"",
                "\"notBefore\":1415717263000",
                "\"remainingDays\":344",
            ],
        );
    }

    #[test]
    fn fuzz_single_cert() {
        crate::parsers::util::testutil::fuzz_seed(b"\x30\x82\x01\x00\x30\x81\xf0\xa0\x03\x02\x01\x02\x02\x01\x05", |s, d| {
            let _ = process_single_cert(s, d);
            process_server_certificate(s, d);
        });
    }
}
