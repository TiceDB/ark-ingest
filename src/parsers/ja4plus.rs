//! JA4+ fingerprints that Arkime gets from its closed `ja4plus` plugin: JA4S (`tls.ja4s`, `tls.ja4s_r`),
//! JA4X (`cert.ja4x`, `cert.ja4x_r`) and JA4SSH (`ssh.ja4ssh`). Implemented from FoxIO's public description
//! of the formats (github.com/FoxIO-LLC/ja4) and checked against the example fingerprints FoxIO publishes.
//!
//! LICENCE: JA4 (TLS client, `tls.ja4`) is BSD-3-Clause. JA4S, JA4X and JA4SSH are part of JA4+, which FoxIO
//! licenses under the FoxIO License 1.1 (https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE): use, modification
//! and distribution for non-commercial purposes only (personal, academic, testing/evaluation, and internal
//! business use that does not monetize it); hosted/managed services, or using it to provide value to paying
//! customers, need an OEM licence from FoxIO; JA4+ is patent-pending and a FoxIO trademark. Because of this
//! everything here is OFF unless `ja4plus=true` is set: without it no field is defined and nothing is computed.
//!
//! Arkime's named functions map to plain calls here:
//! * "tls_process_server_hello" (the plugin's ja4s hook) and "dtls_process_server_hello" -> [`ja4s`]
//! * "tls_process_certificate_wInfo" -> [`ja4x`] (stored on the cert object like `certsinfo_update_extra`)
//! * "ssh_counting200" -> [`Ja4Ssh`] kept by the ssh parser

use std::sync::OnceLock;

use super::ParserInit;
use super::tls::{alpn_to_ja4alpn, is_grease, sha256_12, two_digit};
use super::util::asn1::Bsb;
use super::util::bsb::hex_lower;
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

pub struct F {
    pub ja4s: FieldId,
    /// NONE unless `ja4Raw=true` (as for `tls.ja4_r`)
    pub ja4s_r: FieldId,
    pub ja4ssh: FieldId,
    /// `cert.ja4x_r` is written (`ja4Raw=true`)
    pub raw: bool,
}

static FIELDS: OnceLock<F> = OnceLock::new();

/// The JA4+ fields when `ja4plus=true`, else None (nothing to do).
#[inline]
pub fn on() -> Option<&'static F> {
    FIELDS.get()
}

pub fn init(c: &mut ParserInit) {
    if !c.cfg.raw.boolean("ja4plus", false) {
        return;
    }
    let raw = c.cfg.raw.boolean("ja4Raw", false);
    let r = &mut *c.fields;
    let gh = FieldType::StrGHash;
    let cnt = flags::CNT;
    let ja4s = r.define("tls", "lotermfield", "tls.ja4s", "JA4s", "tls.ja4s", "SSL/TLS JA4s field", gh, cnt);
    let ja4s_r = if raw {
        r.define("tls", "lotermfield", "tls.ja4s_r", "JA4s_r", "tls.ja4s_r", "SSL/TLS JA4s_r field", gh, cnt)
    } else {
        FieldId::NONE
    };
    let fake = flags::FAKE;
    r.define("cert", "lotermfield", "cert.ja4x", "JA4x", "cert.ja4x", "JA4x", FieldType::Int, fake);
    if raw {
        r.define("cert", "lotermfield", "cert.ja4x_r", "JA4x_r", "cert.ja4x_r", "JA4x_r", FieldType::Int, fake);
    }
    let ja4ssh = r.define("ssh", "lotermfield", "ssh.ja4ssh", "JA4ssh", "ssh.ja4ssh", "SSH JA4ssh field", gh, cnt);
    let _ = FIELDS.set(F { ja4s, ja4s_r, ja4ssh, raw });
}

/* ---------------------------------------------------------------- JA4S */

fn version(ver: u16) -> &'static [u8; 2] {
    match ver {
        0x0002 => b"s2",
        0x0300 => b"s3",
        0x0301 => b"10",
        0x0302 => b"11",
        0x0303 => b"12",
        0x0304 => b"13",
        0xfeff => b"d1",
        0xfefd => b"d2",
        0xfefc => b"d3",
        _ => b"00",
    }
}

/// JA4S and JA4S_r of a ServerHello body (after the 4 byte handshake header).
/// `proto` is `t` (TCP), `q` (QUIC / other UDP) or `d` (DTLS). None when the hello is cut before the cipher.
///
/// `{proto}{version}{#extensions:02}{alpn}_{cipher:04x}_{sha256_12(extensions in wire order)}`; the version
/// is the supported_versions selection when present, else the legacy version; the ALPN is the first and last
/// character of the selected protocol ("00" without one); an empty extension list hashes to 000000000000.
pub fn ja4s_compute(proto: u8, data: &[u8]) -> Option<(String, String)> {
    let mut b = Bsb::new(data);
    let legacy = b.u16()?;
    b.skip(32);
    let dtls = legacy >= 0xfe00;
    if (0x0300..=0x0303).contains(&legacy) || dtls {
        let sid = b.u8()? as usize;
        b.skip(sid);
    }
    let cipher = b.u16()?;
    if b.is_error() {
        return None;
    }
    if !(0x0700..0x7f16).contains(&legacy) {
        b.skip(1); // compression
    }
    let mut ver = legacy;
    let mut exts: Vec<u16> = Vec::new();
    let mut alpn = *b"00";
    if b.not_error() && b.remaining() >= 2 {
        let tot = (b.u16().unwrap_or(0) as usize).min(b.remaining());
        let mut eb = b.sub(tot);
        while eb.remaining() >= 4 {
            let etype = eb.u16().unwrap_or(0);
            let elen = eb.u16().unwrap_or(0) as usize;
            if elen > eb.remaining() {
                break;
            }
            let ev = eb.ptr(elen).unwrap_or(&[]);
            if is_grease(etype as u32) {
                continue;
            }
            exts.push(etype);
            match etype {
                0x2b if ev.len() == 2 => ver = u16::from_be_bytes([ev[0], ev[1]]),
                0x10 if ev.len() >= 3 => {
                    let alen = ev[2] as usize;
                    if alen > 0 && ev.len() >= 3 + alen {
                        alpn = alpn_to_ja4alpn(&ev[3..3 + alen]);
                    }
                }
                _ => {}
            }
        }
    }
    let n = two_digit(exts.len());
    let head = format!(
        "{}{}{}{}{}_{cipher:04x}_",
        proto as char,
        std::str::from_utf8(version(ver)).unwrap_or("00"),
        n[0] as char,
        n[1] as char,
        String::from_utf8_lossy(&alpn)
    );
    let list = exts.iter().map(|e| format!("{e:04x}")).collect::<Vec<_>>().join(",");
    let hash = if list.is_empty() { "000000000000".to_string() } else { sha256_12(list.as_bytes()) };
    Some((format!("{head}{hash}"), format!("{head}{list}")))
}

/// The plugin's ServerHello hook (TLS, OpenVPN, DTLS): adds `tls.ja4s` / `tls.ja4s_r`.
pub fn ja4s(s: &mut Session, data: &[u8], dtls: bool) {
    let Some(f) = on() else { return };
    let proto = if dtls {
        b'd'
    } else if s.ip_protocol == 6 {
        b't'
    } else {
        b'q'
    };
    if let Some((j, r)) = ja4s_compute(proto, data) {
        s.add_str(f.ja4s, &j);
        if f.ja4s_r != FieldId::NONE {
            s.add_str(f.ja4s_r, &r);
        }
    }
}

/* ---------------------------------------------------------------- JA4X */

/// One strict DER TLV: (class+constructed+tag byte, value). Single-byte tags only (all X.509 needs).
fn der<'a>(d: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    if d.len() < 2 || d[0] & 0x1f == 0x1f {
        return None;
    }
    let tag = d[0];
    let mut len = d[1] as usize;
    let mut off = 2;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if n == 0 || n > 4 || d.len() < 2 + n {
            return None;
        }
        len = d[2..2 + n].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
        off += n;
    }
    if d.len() - off < len {
        return None;
    }
    let v = &d[off..off + len];
    *d = &d[off + len..];
    Some((tag, v))
}

/// Attribute type OIDs (hex of the OID content bytes) of a Name, in order.
fn name_oids(mut name: &[u8]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    while !name.is_empty() {
        let (t, mut set) = der(&mut name)?;
        if t != 0x31 {
            return None;
        }
        while !set.is_empty() {
            let (t, mut atv) = der(&mut set)?;
            if t != 0x30 {
                return None;
            }
            let (t, oid) = der(&mut atv)?;
            if t != 0x06 {
                return None;
            }
            out.push(hex_lower(oid));
        }
    }
    Some(out)
}

/// JA4X and JA4X_r of a DER certificate: `{issuer}_{subject}_{extensions}`, each the sha256_12 of the
/// comma-joined hex OIDs in certificate order (000000000000 when empty); the raw form keeps the lists.
pub fn ja4x_compute(cert: &[u8]) -> Option<(String, String)> {
    let mut d = cert;
    let (t, mut c) = der(&mut d)?;
    if t != 0x30 {
        return None;
    }
    let (t, mut tbs) = der(&mut c)?;
    if t != 0x30 {
        return None;
    }
    let mut first = der(&mut tbs)?;
    if first.0 == 0xa0 {
        first = der(&mut tbs)?; // serialNumber after [0] version
    }
    if first.0 != 0x02 {
        return None;
    }
    der(&mut tbs)?; // signature
    let (t, issuer) = der(&mut tbs)?;
    if t != 0x30 {
        return None;
    }
    der(&mut tbs)?; // validity
    let (t, subject) = der(&mut tbs)?;
    if t != 0x30 {
        return None;
    }
    der(&mut tbs)?; // subjectPublicKeyInfo
    let mut exts = Vec::new();
    while !tbs.is_empty() {
        let (t, v) = der(&mut tbs)?;
        if t != 0xa3 {
            continue; // [1]/[2] unique ids
        }
        let mut v = v;
        let (t, mut seq) = der(&mut v)?;
        if t != 0x30 {
            return None;
        }
        while !seq.is_empty() {
            let (t, mut ext) = der(&mut seq)?;
            if t != 0x30 {
                return None;
            }
            let (t, oid) = der(&mut ext)?;
            if t != 0x06 {
                return None;
            }
            exts.push(hex_lower(oid));
        }
    }
    let parts = [name_oids(issuer)?, name_oids(subject)?, exts];
    let lists: Vec<String> = parts.iter().map(|p| p.join(",")).collect();
    let hashes: Vec<String> =
        lists.iter().map(|l| if l.is_empty() { "000000000000".to_string() } else { sha256_12(l.as_bytes()) }).collect();
    Some((hashes.join("_"), lists.join("_")))
}

/* ---------------------------------------------------------------- JA4SSH */

/// ssh.c MAX_LENS: "ssh_counting200" fires once 200 payload packets were seen, and on every save.
pub const MAX_LENS: usize = 200;

/// The packet-length window ssh.c keeps for the plugin (`SSHInfo_t.lens/packets200`) plus the session packet
/// counters at the window start, from which the bare ACKs are derived.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Ja4Ssh {
    lens: [Vec<u16>; 2],
    /// session packet counters just before the window's first payload packet
    start: Option<[u32; 2]>,
}

/// Most common value; ties go to the smallest length; 0 when empty.
fn mode(v: &[u16]) -> u32 {
    let mut c: std::collections::BTreeMap<u16, u32> = std::collections::BTreeMap::new();
    for &x in v {
        *c.entry(x).or_default() += 1;
    }
    let mut best = (0u32, 0u16);
    for (&k, &n) in &c {
        if n > best.0 {
            best = (n, k);
        }
    }
    best.1 as u32
}

/// `c{client mode}s{server mode}_c{client pkts}s{server pkts}_c{client acks}s{server acks}`
pub fn ja4ssh_format(lens: &[Vec<u16>; 2], acks: [u32; 2]) -> String {
    format!(
        "c{}s{}_c{}s{}_c{}s{}",
        mode(&lens[0]),
        mode(&lens[1]),
        lens[0].len(),
        lens[1].len(),
        acks[0],
        acks[1]
    )
}

impl Ja4Ssh {
    pub fn new() -> Self {
        Self::default()
    }

    fn emit(&self, s: &mut Session) {
        let Some(f) = on() else { return };
        let n = [self.lens[0].len() as u32, self.lens[1].len() as u32];
        if n[0] + n[1] == 0 {
            return;
        }
        let start = self.start.unwrap_or(s.packets);
        let acks = [0, 1].map(|w| s.packets[w].wrapping_sub(start[w]).saturating_sub(n[w]));
        let v = ja4ssh_format(&self.lens, acks);
        s.add_str(f.ja4ssh, &v);
    }

    /// ssh_parser: record one payload packet; emit and restart the window at 200.
    pub fn packet(&mut self, s: &mut Session, len: usize, which: usize) {
        if self.start.is_none() {
            // this packet is already counted by the session
            let mut st = s.packets;
            st[which] = st[which].wrapping_sub(1);
            self.start = Some(st);
        }
        self.lens[which].push(len.min(u16::MAX as usize) as u16);
        if self.lens[0].len() + self.lens[1].len() == MAX_LENS {
            self.emit(s);
            self.lens = [Vec::new(), Vec::new()];
            self.start = Some(s.packets);
        }
    }

    /// ssh_save: the partial window (not reset, as in ssh.c).
    pub fn save(&self, s: &mut Session) {
        self.emit(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(ver: u16, cipher: u16, exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut v = ver.to_be_bytes().to_vec();
        v.extend_from_slice(&[0x11; 32]);
        v.push(32);
        v.extend_from_slice(&[0x22; 32]);
        v.extend_from_slice(&cipher.to_be_bytes());
        v.push(0);
        let mut e = Vec::new();
        for (t, d) in exts {
            e.extend_from_slice(&t.to_be_bytes());
            e.extend_from_slice(&(d.len() as u16).to_be_bytes());
            e.extend_from_slice(d);
        }
        v.extend_from_slice(&(e.len() as u16).to_be_bytes());
        v.extend_from_slice(&e);
        v
    }

    #[test]
    fn ja4s_foxio_examples() {
        // FoxIO README: Sliver JA4S=t130200_1301_a56c5b993250, SoftEther JA4S=t130200_1302_a56c5b993250
        let ks = [0u8; 36];
        let d = sh(0x0303, 0x1301, &[(0x2b, &[3, 4]), (0x33, &ks)]);
        assert_eq!(ja4s_compute(b't', &d).unwrap(), ("t130200_1301_a56c5b993250".into(), "t130200_1301_002b,0033".into()));
        let d = sh(0x0303, 0x1302, &[(0x2b, &[3, 4]), (0x33, &ks)]);
        assert_eq!(ja4s_compute(b't', &d).unwrap().0, "t130200_1302_a56c5b993250");
        // IcedID JA4S=t120300_c030_5e2616a54c73 (renegotiation_info, session_ticket, extended_master_secret)
        let d = sh(0x0303, 0xc030, &[(0xff01, &[0]), (0x23, &[]), (0x17, &[])]);
        assert_eq!(ja4s_compute(b't', &d).unwrap(), ("t120300_c030_5e2616a54c73".into(), "t120300_c030_ff01,0023,0017".into()));
        // ALPN h2, no extensions hash, DTLS
        let d = sh(0x0303, 0xc02f, &[(0x10, b"\x00\x03\x02h2")]);
        assert_eq!(ja4s_compute(b't', &d).unwrap().1, "t1201h2_c02f_0010");
        let d = sh(0xfefd, 0xc02b, &[]);
        assert_eq!(ja4s_compute(b'd', &d).unwrap(), ("dd20000_c02b_000000000000".into(), "dd20000_c02b_".into()));
        assert!(ja4s_compute(b't', &[3, 3, 0]).is_none());
    }

    fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        if v.len() < 128 {
            o.push(v.len() as u8);
        } else {
            o.extend_from_slice(&[0x82, (v.len() >> 8) as u8, v.len() as u8]);
        }
        o.extend_from_slice(v);
        o
    }

    fn name(oids: &[&str]) -> Vec<u8> {
        let mut n = Vec::new();
        for o in oids {
            let mut atv = tlv(6, &crate::parsers::util::testutil::hex(o));
            atv.extend(tlv(0x13, b"x"));
            n.extend(tlv(0x31, &tlv(0x30, &atv)));
        }
        tlv(0x30, &n)
    }

    fn cert(issuer: &[&str], subject: &[&str], exts: &[&str]) -> Vec<u8> {
        let mut tbs = tlv(0xa0, &tlv(2, &[2]));
        tbs.extend(tlv(2, &[1, 2, 3]));
        tbs.extend(tlv(0x30, &tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11])));
        tbs.extend(name(issuer));
        tbs.extend(tlv(0x30, &[]));
        tbs.extend(name(subject));
        tbs.extend(tlv(0x30, &[]));
        if !exts.is_empty() {
            let mut l = Vec::new();
            for e in exts {
                let mut x = tlv(6, &crate::parsers::util::testutil::hex(e));
                x.extend(tlv(4, &[0]));
                l.extend(tlv(0x30, &x));
            }
            tbs.extend(tlv(0xa3, &tlv(0x30, &l)));
        }
        let mut c = tlv(0x30, &tbs);
        c.extend(tlv(0x30, &[]));
        c.extend(tlv(3, &[0]));
        tlv(0x30, &c)
    }

    #[test]
    fn ja4x_foxio_examples() {
        let cs = ["550406", "550408", "550407", "55040a", "55040b", "550403"];
        // FoxIO README: Cobalt Strike JA4X=2166164053c1_2166164053c1_30d204a01551
        let (j, r) = ja4x_compute(&cert(&cs, &cs, &["551d0e"])).unwrap();
        assert_eq!(j, "2166164053c1_2166164053c1_30d204a01551");
        assert_eq!(r, format!("{}_{}_551d0e", cs.join(","), cs.join(",")));
        // SoftEther VPN JA4X=d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae
        let se = ["550403", "55040a", "55040b", "550406"];
        assert_eq!(ja4x_compute(&cert(&se, &se, &["551d13", "551d0f", "551d25"])).unwrap().0, "d55f458d5a6c_d55f458d5a6c_0fc8c171b6ae");
        // Qakbot subject af684594efb4 with no extensions; Sliver extensions bf0f0589fc03 with an empty issuer
        let (j, _) = ja4x_compute(&cert(&["550403"], &["550406", "55040b", "550403"], &[])).unwrap();
        assert!(j.ends_with("_af684594efb4_000000000000"), "{j}");
        let (j, r) = ja4x_compute(&cert(&[], &["550403"], &["551d0f", "551d25", "551d23", "551d11"])).unwrap();
        assert!(j.starts_with("000000000000_") && j.ends_with("_bf0f0589fc03"), "{j}");
        assert_eq!(r, "_550403_551d0f,551d25,551d23,551d11");
        assert!(ja4x_compute(b"\x30\x03\x02\x01").is_none());
    }

    #[test]
    fn ja4ssh_format_and_mode() {
        // FoxIO README: reverse SSH shell JA4SSH=c76s76_c71s59_c0s70
        let mut lens = [vec![76u16; 60], vec![76u16; 40]];
        lens[0].extend([36u16; 11]);
        lens[1].extend([100u16; 19]);
        assert_eq!(ja4ssh_format(&lens, [0, 70]), "c76s76_c71s59_c0s70");
        // tie: the smaller length wins
        assert_eq!(ja4ssh_format(&[vec![50, 40], vec![]], [1, 2]), "c40s0_c2s0_c1s2");
    }

    #[test]
    fn no_panic_random() {
        let mut seed = 99u64;
        for i in 0..2000usize {
            let d = crate::parsers::util::testutil::rand_bytes(&mut seed, i % 400);
            let _ = ja4s_compute(b't', &d);
            let _ = ja4x_compute(&d);
            let mut c = d.clone();
            if c.len() > 4 {
                c[0] = 0x30;
                c[1] = 0x82;
            }
            let _ = ja4x_compute(&c);
        }
    }
}
