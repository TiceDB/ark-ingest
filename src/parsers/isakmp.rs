//! IKEv1 / IKEv2 (parsers/isakmp.c).

use std::sync::OnceLock;

use super::util::bsb::{hex_lower, Bsb};
use super::{call_named_func, Parser, ParserInit, ParserRc, PORT_UDP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    initiator_spi: FieldId,
    responder_spi: FieldId,
    version: FieldId,
    exchange_type: FieldId,
    vendor_id: FieldId,
    encryption: FieldId,
    hash: FieldId,
    dh_group: FieldId,
    auth_method: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

fn f() -> &'static F {
    FIELDS.get().unwrap()
}

/// Sparse C array lookup: `idx < len && arr[idx]`.
fn lookup(arr: &[&'static str], idx: usize) -> Option<&'static str> {
    arr.get(idx).copied().filter(|s| !s.is_empty())
}

const IKEV1_EXCHANGE: [&str; 6] = ["none", "base", "identity-protection", "authentication-only", "aggressive", "informational"];

const ENC_V1: [&str; 9] = ["", "des-cbc", "idea-cbc", "blowfish-cbc", "rc5-r16-b64-cbc", "3des-cbc", "cast-cbc", "aes-cbc", "camellia-cbc"];

const ENC_V2: [&str; 29] = [
    "",
    "des-iv64",
    "des",
    "3des",
    "rc5",
    "idea",
    "cast",
    "blowfish",
    "3idea",
    "des-iv32",
    "",
    "null",
    "aes-cbc",
    "aes-ctr",
    "aes-ccm-8",
    "aes-ccm-12",
    "aes-ccm-16",
    "",
    "aes-gcm-8",
    "aes-gcm-12",
    "aes-gcm-16",
    "null-auth-aes-gmac",
    "",
    "camellia-cbc",
    "camellia-ctr",
    "camellia-ccm-8",
    "camellia-ccm-12",
    "camellia-ccm-16",
    "chacha20-poly1305",
];

const HASH: [&str; 7] = ["", "md5", "sha1", "tiger", "sha2-256", "sha2-384", "sha2-512"];

const PRF: [&str; 8] = [
    "",
    "prf-hmac-md5",
    "prf-hmac-sha1",
    "prf-hmac-tiger",
    "prf-aes128-xcbc",
    "prf-hmac-sha2-256",
    "prf-hmac-sha2-384",
    "prf-hmac-sha2-512",
];

const DH: [&str; 33] = [
    "",
    "modp768",
    "modp1024",
    "",
    "",
    "modp1536",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "modp2048",
    "modp3072",
    "modp4096",
    "modp6144",
    "modp8192",
    "ecp256",
    "ecp384",
    "ecp521",
    "modp1024s160",
    "modp2048s224",
    "modp2048s256",
    "ecp192",
    "ecp224",
    "brainpoolp224",
    "brainpoolp256",
    "brainpoolp384",
    "brainpoolp512",
    "curve25519",
    "curve448",
];

const VENDORS: [(&[u8; 8], &str); 17] = [
    (b"\x4a\x13\x1c\x81\x07\x03\x58\x45", "rfc3947-nat-t"),
    (b"\x90\xcb\x80\x91\x3e\xbb\x69\x6e", "draft-ietf-nat-t-02"),
    (b"\xcd\x60\x46\x43\x35\xdf\x21\xf8", "draft-ietf-nat-t-03"),
    (b"\x7d\x94\x19\xa6\x53\x10\xca\x6f", "draft-ietf-nat-t-rfc"),
    (b"\xaf\xca\xd7\x13\x68\xa1\xf1\xc9", "dpd"),
    (b"\x12\xf5\xf2\x8c\x45\x71\x68\xa9", "cisco-unity"),
    (b"\x09\x00\x26\x89\xdf\xd6\xb7\x12", "xauth"),
    (b"\x1f\x07\xf7\x0e\xaa\x65\x14\xd3", "cisco-concentrator"),
    (b"\x40\x48\xb7\xd5\x6e\xbc\xe8\x85", "ikev2"),
    (b"\x4d\x53\x2d\x4d\x61\x6d\x69\x65", "ms-ikev2"),
    (b"\x1e\x2b\x51\x69\x05\x99\x1c\x7d", "windows"),
    (b"\x4f\x45\x2e\x48\x4a\x52\x41\x4e", "fortigate"),
    (b"\x16\x6f\x93\x2d\x55\xeb\x64\xd8", "strongswan"),
    (b"\x69\x93\x69\x22\x87\x41\xc6\xd4", "openswan"),
    (b"\x4f\x50\x45\x4e\x53\x77\x61\x6e", "openswan2"),
    (b"\xfb\xf4\x76\x14\x98\x40\x31\xfa", "checkpoint"),
    (b"\xf4\xed\x19\xe0\xc1\x14\xeb\x51", "checkpoint-ng"),
];

fn lookup_vendor(d: &[u8]) -> Option<&'static str> {
    VENDORS.iter().find(|(p, _)| d.len() >= 8 && &d[..8] == *p).map(|(_, n)| *n)
}

fn transform_v1(s: &mut Session, b: &mut Bsb) {
    if b.remaining() < 4 {
        return;
    }
    b.skip(4);
    let f = f();
    while b.remaining() >= 4 && !b.is_error() {
        let at = b.u16().unwrap_or(0);
        let typ = at & 0x7fff;
        if at & 0x8000 != 0 {
            let v = b.u16().unwrap_or(0) as usize;
            match typ {
                1 => {
                    if let Some(n) = lookup(&ENC_V1, v) {
                        s.add_str(f.encryption, n);
                    }
                }
                2 => {
                    if let Some(n) = lookup(&HASH, v) {
                        s.add_str(f.hash, n);
                    }
                }
                3 => {
                    let n = match v {
                        1 => "psk",
                        2 => "dss-sig",
                        3 => "rsa-sig",
                        4 | 5 => "rsa-enc",
                        64221 => "hybrid-rsa",
                        65001 => "xauth-psk",
                        65005 => "xauth-rsa",
                        _ => "",
                    };
                    if !n.is_empty() {
                        s.add_str(f.auth_method, n);
                    }
                }
                4 => {
                    if let Some(n) = lookup(&DH, v) {
                        s.add_str(f.dh_group, n);
                    }
                }
                _ => {}
            }
        } else {
            let l = b.u16().unwrap_or(0);
            b.skip(l as i64);
        }
    }
}

fn transform_v2(s: &mut Session, b: &mut Bsb) {
    if b.remaining() < 4 {
        return;
    }
    let tt = b.u8().unwrap_or(0);
    b.skip(1);
    let id = b.u16().unwrap_or(0) as usize;
    let f = f();
    match tt {
        1 => {
            if let Some(n) = lookup(&ENC_V2, id) {
                s.add_str(f.encryption, n);
            }
        }
        2 => {
            if let Some(n) = lookup(&PRF, id) {
                s.add_str(f.hash, n);
            }
        }
        4 => {
            if let Some(n) = lookup(&DH, id) {
                s.add_str(f.dh_group, n);
            }
        }
        _ => {}
    }
}

/// Shared proposal walker: `min` is the minimum remaining/transform length (4 for v1, 8 for v2).
fn proposal(s: &mut Session, b: &mut Bsb, v2: bool) {
    let min = if v2 { 8 } else { 4 };
    if b.remaining() < min {
        return;
    }
    b.skip(2);
    let spi = b.u8().unwrap_or(0);
    let num = b.u8().unwrap_or(0);
    if spi > 0 {
        b.skip(spi as i64);
    }
    let mut i = 0;
    while i < num && b.remaining() >= min && !b.is_error() {
        b.skip(2);
        let tl = b.u16().unwrap_or(0) as usize;
        if tl < min || tl > b.remaining() + 4 {
            break;
        }
        let mut t = b.sub(tl - 4);
        if v2 {
            transform_v2(s, &mut t);
        } else {
            transform_v1(s, &mut t);
        }
        i += 1;
    }
}

fn sa_v1(s: &mut Session, b: &mut Bsb) {
    if b.remaining() < 8 {
        return;
    }
    let doi = b.u32().unwrap_or(0);
    b.skip(4);
    if doi != 1 {
        return;
    }
    while b.remaining() >= 4 && !b.is_error() {
        let next = b.u8().unwrap_or(0);
        b.skip(1);
        let pl = b.u16().unwrap_or(0) as usize;
        if pl < 4 || pl > b.remaining() + 4 {
            break;
        }
        let mut p = b.sub(pl - 4);
        proposal(s, &mut p, false);
        if next == 0 {
            break;
        }
    }
}

fn sa_v2(s: &mut Session, b: &mut Bsb) {
    while b.remaining() >= 8 && !b.is_error() {
        let last = b.u8().unwrap_or(0);
        b.skip(1);
        let pl = b.u16().unwrap_or(0) as usize;
        if pl < 8 || pl > b.remaining() + 4 {
            break;
        }
        let mut p = b.sub(pl - 4);
        proposal(s, &mut p, true);
        if last == 0 {
            break;
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Ike;

impl Parser for Ike {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        let mut off = 0;
        if s.port1 == 4500 || s.port2 == 4500 {
            if d.len() < 4 || d[..4] != [0, 0, 0, 0] {
                return ParserRc::Continue;
            }
            off = 4;
        }
        let d = &d[off..];
        if d.len() < 28 {
            return ParserRc::Continue;
        }
        let f = f();
        let ispi = &d[0..8];
        let rspi = &d[8..16];
        let mut next = d[16];
        let version = d[17];
        let xt = d[18];
        let fl = d[19];
        let mut b = Bsb::new(&d[28..]);
        let major = (version >> 4) & 0x0f;
        let v2 = major == 2;

        s.add_str(f.initiator_spi, &hex_lower(ispi));
        if rspi.iter().any(|&c| c != 0) {
            s.add_str(f.responder_spi, &hex_lower(rspi));
        }
        s.add_str(f.version, &format!("{}.{}", major, version & 0x0f));

        let xs = if v2 {
            match xt {
                34 => Some("ike-sa-init"),
                35 => Some("ike-auth"),
                36 => Some("create-child-sa"),
                37 => Some("informational"),
                _ => None,
            }
        } else if xt <= 5 {
            Some(IKEV1_EXCHANGE[xt as usize])
        } else if xt == 32 {
            Some("quick-mode")
        } else if xt == 33 {
            Some("new-group-mode")
        } else {
            None
        };
        if let Some(x) = xs {
            s.add_str(f.exchange_type, x);
        }

        let encrypted = if v2 { xt != 34 } else { fl & 1 != 0 };
        if encrypted {
            return ParserRc::Continue;
        }

        while next != 0 && b.remaining() >= 4 && !b.is_error() {
            let cur = next;
            next = b.u8().unwrap_or(0);
            b.skip(1);
            let pl = b.u16().unwrap_or(0) as usize;
            if pl < 4 || pl > b.remaining() + 4 {
                break;
            }
            let mut p = b.sub(pl - 4);
            match cur {
                1 => {
                    if !v2 {
                        sa_v1(s, &mut p);
                    }
                }
                33 => {
                    if v2 {
                        sa_v2(s, &mut p);
                    }
                }
                13 | 43 => {
                    let vd = p.work();
                    if !vd.is_empty() {
                        match lookup_vendor(vd) {
                            Some(n) => {
                                s.add_str(f.vendor_id, n);
                            }
                            None => {
                                s.add_str(f.vendor_id, &hex_lower(&vd[..vd.len().min(16)]));
                            }
                        }
                    }
                }
                6 | 37 => {
                    if p.remaining() > 1 {
                        let enc = p.u8().unwrap_or(0);
                        if enc == 4 && p.remaining() > 0 {
                            call_named_func("tls_process_single_certificate", s, p.work());
                        }
                    }
                }
                _ => {}
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("isakmp") {
        return;
    }
    let mut d = d;
    if s.port1 == 4500 || s.port2 == 4500 {
        if d.len() < 4 || d[..4] != [0, 0, 0, 0] {
            return;
        }
        d = &d[4..];
    }
    if d.len() < 28 {
        return;
    }
    let major = (d[17] >> 4) & 0x0f;
    if major != 1 && major != 2 {
        return;
    }
    let xt = d[18];
    if major == 1 {
        if (xt > 5 && xt < 32) || (xt > 33 && xt < 240) {
            return;
        }
    } else if !(34..=37).contains(&xt) {
        return;
    }
    let fl = d[19];
    if (major == 1 && fl & 0xf8 != 0) || (major == 2 && fl & 0xc7 != 0) {
        return;
    }
    s.add_protocol("isakmp");
    s.register_parser("isakmp", Box::new(Ike));
}

/// dev7 esp_natt_classify: skip the 4 zero byte non-ESP marker (IKE) and keepalives, require a
/// non zero sequence number.
fn esp_natt_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 8 || d[..4] == [0; 4] || d[4..8] == [0; 4] {
        return;
    }
    s.add_protocol("esp");
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ike>();
    let mut d = |exp: &str, fr: &str, db: &str, help: &str| c.fields.define("isakmp", "termfield", exp, fr, db, help, FieldType::StrGHash, flags::CNT);
    let initiator_spi = d("isakmp.initiator-spi", "Initiator SPI", "isakmp.initiatorSpi", "ISAKMP initiator security parameter index");
    let responder_spi = d("isakmp.responder-spi", "Responder SPI", "isakmp.responderSpi", "ISAKMP responder security parameter index");
    let version = d("isakmp.version", "Version", "isakmp.version", "ISAKMP version");
    let exchange_type = d("isakmp.exchange-type", "Exchange Type", "isakmp.exchangeType", "ISAKMP exchange type");
    let vendor_id = d("isakmp.vendor-id", "Vendor ID", "isakmp.vendorId", "ISAKMP vendor identifier");
    let encryption = d("isakmp.encryption", "Encryption", "isakmp.encryption", "ISAKMP encryption algorithm");
    let hash = d("isakmp.hash", "Hash/PRF", "isakmp.hash", "ISAKMP hash or PRF algorithm");
    let dh_group = d("isakmp.dh-group", "DH Group", "isakmp.dhGroup", "ISAKMP Diffie-Hellman group");
    let auth_method = d("isakmp.auth-method", "Auth Method", "isakmp.authMethod", "ISAKMP authentication method");
    let _ = FIELDS.set(F { initiator_spi, responder_spi, version, exchange_type, vendor_id, encryption, hash, dh_group, auth_method });
    c.port("isakmp", "", 500, PORT_UDP, classify);
    if c.cfg.arkime7 {
        // dev7 esp.c: RFC 3948 UDP encapsulated ESP
        c.port("esp", "", 4500, PORT_UDP, esp_natt_classify);
    }
    c.port("isakmp", "", 4500, PORT_UDP, classify);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    // IKEv1 main mode: SA (aes-cbc, sha1, psk, modp1024) + vendor id (dpd)
    const MM: &str = "0102030405060708 0000000000000000 01 10 02 00 00000000 00000060
        0d 00 0030 00000001 00000001 00000024 01 01 00 01 00 00 001c 01 01 0000 80010007 80020002 80030001 80040002 800e0080
        00 00 000c afcad71368a1f1c9";

    #[test]
    fn main_mode() {
        let d = hex(MM);
        let mut s = session_with(17, 500, 500);
        super::classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert_eq!(strs(&s, "isakmp.initiator-spi"), ["0102030405060708"]);
        assert_eq!(strs(&s, "isakmp.version"), ["1.0"]);
        assert_eq!(strs(&s, "isakmp.exchange-type"), ["identity-protection"]);
        assert_eq!(strs(&s, "isakmp.encryption"), ["aes-cbc"]);
        assert_eq!(strs(&s, "isakmp.hash"), ["sha1"]);
        assert_eq!(strs(&s, "isakmp.auth-method"), ["psk"]);
        assert_eq!(strs(&s, "isakmp.dh-group"), ["modp1024"]);
        assert_eq!(strs(&s, "isakmp.vendor-id"), ["dpd"]);
        assert_pcap("IKEv2", &["\"isakmp\""]);
    }

    #[test]
    fn robustness() {
        let d = hex(MM);
        fuzz_classifier_seed(&d, || session_with(17, 500, 500), super::classify);
        let mut n = vec![0u8; 4];
        n.extend_from_slice(&d);
        fuzz_classifier_seed(&n, || session_with(17, 4500, 4500), super::classify);
    }
}
