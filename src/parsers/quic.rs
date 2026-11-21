//! QUIC (parsers/quic.c): Google QUIC Q024-Q050 CHLO tags, Facebook zero (fbzero over TCP) and IETF QUIC
//! (v1, v2, drafts, mvfst) Initial packet decryption (HKDF-SHA256, AES-128 header protection, AES-128-GCM)
//! with CRYPTO frame reassembly into a TLS ClientHello handed to `tls::process_client_hello`.

use std::sync::OnceLock;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit, generic_array::GenericArray};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::util::asn1::Bsb;
use super::{tls, Parser, ParserBuf, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    host: FieldId,
    ua: FieldId,
    version: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

fn f() -> &'static F {
    FIELDS.get().expect("quic fields")
}

/// quic_chlo_parser: returns true when a CHLO tag table was walked.
fn chlo_parser(s: &mut Session, mut d: Bsb) -> bool {
    let tag = d.ptr(4);
    let mut tag_len = d.u16le().unwrap_or(0) as usize;
    d.skip(2);
    if d.is_error() {
        return false;
    }
    s.add_protocol("quic");
    if tag != Some(b"CHLO".as_slice()) || d.remaining() < tag_len * 8 + 8 {
        return false;
    }
    let tag_data = &d.work()[tag_len * 8..];
    let dlen = (d.remaining() - tag_len * 8) as u32;
    let f = f();
    let mut start: u32 = 0;
    while d.not_error() && d.remaining() > 0 && tag_len > 0 {
        let sub = d.ptr(4);
        let end = d.u32le().unwrap_or(0);
        if end > dlen || start > dlen || start > end {
            return true;
        }
        let Some(sub) = sub else { return true };
        if start != end {
            let v = &tag_data[start as usize..end as usize];
            match sub {
                b"SNI\x00" => {
                    s.add_string(f.host, v);
                }
                b"UAID" => {
                    s.add_string(f.ua, v);
                }
                b"VER\x00" => {
                    s.add_string(f.version, v);
                }
                _ => {}
            }
        }
        start = end;
        tag_len -= 1;
    }
    true
}

fn gquic_version(d: &[u8]) -> u32 {
    ((d[0] as i32 - 48) * 100 + (d[1] as i32 - 48) * 10 + (d[2] as i32 - 48)) as u32
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Q2445;
impl Parser for Q2445 {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        let len = data.len();
        if len < 9 || data[0] & 0x02 != 0 {
            return ParserRc::Continue;
        }
        let mut offset: usize = 1;
        if data[0] & 0x08 != 0 {
            offset += 8;
        }
        if len < offset + 5 {
            return ParserRc::Continue;
        }
        let mut version: u32 = 0;
        if data[0] & 0x01 != 0 && data[offset] == b'Q' {
            version = gquic_version(&data[offset + 1..offset + 4]);
            offset += 4;
        }
        if version < 24 {
            return ParserRc::Unregister;
        }
        if data[0] & 0x30 == 0 {
            offset += 1;
        } else {
            offset += (((data[0] & 0x30) >> 4) * 2) as usize;
        }
        offset += 12;
        if version < 34 {
            offset += 1;
        }
        if offset > len {
            return ParserRc::Continue;
        }
        let mut b = Bsb::new(&data[offset..]);
        // C loops, but every path returns on the first frame
        if b.not_error() && b.remaining() > 0 {
            let typ = b.u8().unwrap_or(0);
            if typ & 0x80 == 0 {
                return ParserRc::Continue;
            }
            let offset_len = if typ & 0x1c != 0 { (((typ & 0x1c) >> 2) + 1) as i64 } else { 0 };
            let stream_len = ((typ & 0x03) + 1) as i64;
            b.skip((stream_len + offset_len) as usize);
            let mut data_len = b.remaining();
            if typ & 0x20 != 0 {
                data_len = b.u16le().map(|v| v as usize).unwrap_or(data_len);
                if data_len == 4 {
                    data_len = 1024;
                }
            }
            if b.is_error() {
                return ParserRc::Continue;
            }
            let w = b.work();
            let db = Bsb::new(&w[..data_len.min(b.remaining())]);
            chlo_parser(s, db);
            return ParserRc::Unregister;
        }
        ParserRc::Continue
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Q4648;
impl Parser for Q4648 {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        let len = data.len();
        if len < 20 || data[1] != b'Q' || data[0] & 0xc0 != 0xc0 {
            return ParserRc::Unregister;
        }
        let version = gquic_version(&data[2..5]);
        if !(46..=48).contains(&version) {
            return ParserRc::Unregister;
        }
        for offset in 5..len - 20 {
            if &data[offset..offset + 4] == b"CHLO" {
                chlo_parser(s, Bsb::new(&data[offset..]));
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }
}

#[derive(Clone)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Q5x {
    packets: i32,
    which: i32,
}
impl Parser for Q5x {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if data.len() < 20 || &data[1..4] != b"Q05" {
            return ParserRc::Unregister;
        }
        self.which |= 1 << which;
        if self.which == 0x3 {
            s.add_protocol("quic");
            return ParserRc::Unregister;
        }
        self.packets += 1;
        if self.packets > 20 {
            return ParserRc::Unregister;
        }
        ParserRc::Continue
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FbZero {
    pb: ParserBuf,
}
impl Parser for FbZero {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if which != 0 {
            return ParserRc::Continue;
        }
        self.pb.add(0, data);
        if self.pb.len(0) < 7 {
            return ParserRc::Continue;
        }
        let b = &self.pb.buf[0];
        let len = ((b[6] as usize) << 8) | b[5] as usize;
        if len + 9 > self.pb.buf_max {
            return ParserRc::Unregister;
        }
        if b.len() < len + 9 {
            return ParserRc::Continue;
        }
        if chlo_parser(s, Bsb::new(&b[9..9 + len])) {
            s.add_protocol("fbzero");
        }
        ParserRc::Unregister
    }
}

/// quic_get_number: variable length integer (0 on error).
fn get_number(b: &mut Bsb) -> u64 {
    let Some(tmp) = b.u8() else { return 0 };
    if tmp & 0xc0 == 0 {
        return (tmp & 0x3f) as u64;
    }
    b.rewind(1);
    match tmp & 0xc0 {
        0x40 => b.u16().map(|v| (v & 0x3fff) as u64).unwrap_or(0),
        0x80 => b.u32().map(|v| (v & 0x3fff_ffff) as u64).unwrap_or(0),
        _ => b.u64().map(|v| v & 0x3fff_ffff_ffff_ffff).unwrap_or(0),
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    let r = m.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

/// hkdfExpandLabel (single block, empty context).
fn hkdf_expand_label(secret: &[u8], label: &str, okm: &mut [u8]) {
    let mut info = Vec::with_capacity(4 + label.len());
    info.extend_from_slice(&(okm.len() as u16).to_be_bytes());
    info.push(label.len() as u8);
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let d = hmac_sha256(secret, &[&info, &[1u8]]);
    let n = okm.len().min(32);
    okm[..n].copy_from_slice(&d[..n]);
}

const CBUF: usize = 8000;

#[derive(Clone)]
#[derive(serde::Serialize, serde::Deserialize)]
struct QuicIetf {
    cbuf: Vec<u8>,
    cmap: Vec<u8>,
    clen: u16,
    packets: u8,
    total_packets: u8,
}

impl QuicIetf {
    fn new() -> QuicIetf {
        QuicIetf { cbuf: vec![0; CBUF], cmap: vec![0; 1000], clen: 0, packets: 0, total_packets: 0 }
    }

    /// quic_crypto_have
    fn have(&self, len: u32) -> bool {
        if len > self.clen as u32 {
            return false;
        }
        let full = len >> 3;
        if self.cmap[..full as usize].iter().any(|&m| m != 0xff) {
            return false;
        }
        for i in (full << 3)..len {
            if self.cmap[(i >> 3) as usize] & (1 << (i & 7)) == 0 {
                return false;
            }
        }
        true
    }
}

const SALT_DRAFT_23: [u8; 20] = [0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65, 0xbe, 0xf9, 0xf5, 0x02];
const SALT_DRAFT_29: [u8; 20] = [0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99];
const SALT_V1: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
const SALT_V2: [u8; 20] = [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9];

/// Decrypt one client Initial packet; returns the plaintext payload.
fn decrypt_initial(info: &mut QuicIetf, data: &[u8]) -> Result<Vec<u8>, ParserRc> {
    let mut b = Bsb::new(data);
    let flags = b.u8().unwrap_or(0);
    let version = b.u32().unwrap_or(0);
    let is_v2 = version == 0x6b33_43cf;
    if ((flags >> 4) & 0x03) != if is_v2 { 1 } else { 0 } {
        return Err(ParserRc::Continue);
    }
    let dlen = b.u8().unwrap_or(0) as usize;
    let did_pos = b.position();
    b.skip(dlen);
    if dlen == 0 {
        return Err(ParserRc::Continue);
    }
    info.packets = info.packets.wrapping_add(1);
    if info.packets >= 32 {
        return Err(ParserRc::Unregister);
    }
    let slen = b.u8().unwrap_or(0) as usize;
    if slen > 16 {
        return Err(ParserRc::Continue);
    }
    b.skip(slen);
    let tlen = get_number(&mut b);
    if tlen > b.remaining() as u64 {
        return Err(ParserRc::Continue);
    }
    b.skip(tlen as usize);
    let packet_len = get_number(&mut b);
    if packet_len < 100 || packet_len > b.remaining() as u64 {
        return Err(ParserRc::Continue);
    }
    if b.is_error() {
        return Err(ParserRc::Continue);
    }
    let did = &data[did_pos..did_pos + dlen];

    let salt: &[u8; 20] = if is_v2 {
        &SALT_V2
    } else if version == 1 || ((version >> 8) == 0xff0000 && (version & 0xff) >= 33) {
        &SALT_V1
    } else if (version >> 8) == 0xff0000 && (version & 0xff) >= 29 {
        &SALT_DRAFT_29
    } else {
        &SALT_DRAFT_23
    };
    let prk = hmac_sha256(salt, &[did]);
    let mut client = [0u8; 32];
    hkdf_expand_label(&prk, "tls13 client in", &mut client);
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client, if is_v2 { "tls13 quicv2 hp" } else { "tls13 quic hp" }, &mut hp);
    let mut key = [0u8; 16];
    hkdf_expand_label(&client, if is_v2 { "tls13 quicv2 key" } else { "tls13 quic key" }, &mut key);
    let mut iv = [0u8; 12];
    hkdf_expand_label(&client, if is_v2 { "tls13 quicv2 iv" } else { "tls13 quic iv" }, &mut iv);

    b.skip(4);
    let sample = b.ptr(16);
    let Some(sample) = sample.filter(|_| b.not_error()) else { return Err(ParserRc::Continue) };
    let mut mask = GenericArray::clone_from_slice(sample);
    b.rewind(20);
    Aes128::new(GenericArray::from_slice(&hp)).encrypt_block(&mut mask);

    let mut packet0 = flags;
    if packet0 & 0x80 == 0x80 {
        packet0 ^= mask[0] & 0x0f;
    } else {
        packet0 ^= mask[0] & 0x1f;
    }
    let pn_length = ((packet0 & 0x03) + 1) as usize;
    let pn_offset = b.position();
    let mut pn: u64 = 0;
    for i in 0..pn_length {
        let tmp = b.u8().unwrap_or(0);
        pn |= ((tmp ^ mask[i + 1]) as u64) << (8 * (pn_length - 1 - i));
    }
    let mut nonce = iv;
    for i in 0..pn_length {
        nonce[12 - pn_length + i] ^= ((pn >> (8 * (pn_length - 1 - i))) & 0xff) as u8;
    }
    let cipher_len = packet_len as i64 - pn_length as i64 - 16;
    if cipher_len <= 0 || cipher_len > 3000 {
        return Err(ParserRc::Continue);
    }
    let cipher_len = cipher_len as usize;
    let w = b.work();
    if w.len() < cipher_len + 16 {
        return Err(ParserRc::Continue);
    }
    let mut aad = data[..pn_offset + pn_length].to_vec();
    aad[0] = packet0;
    for i in 0..pn_length {
        aad[pn_offset + i] ^= mask[i + 1];
    }
    let mut out = w[..cipher_len].to_vec();
    let tag = Tag::from_slice(&w[cipher_len..cipher_len + 16]);
    let gcm = <Aes128Gcm as aes_gcm::KeyInit>::new(GenericArray::from_slice(&key));
    if gcm.decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut out, tag).is_err() {
        return Err(ParserRc::Continue);
    }
    Ok(out)
}

impl Parser for QuicIetf {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        self.total_packets = self.total_packets.wrapping_add(1);
        if self.total_packets >= 64 {
            return ParserRc::Unregister;
        }
        let len = data.len();
        if !(1100..=3000).contains(&len) || data[0] & 0xc0 != 0xc0 {
            return ParserRc::Continue;
        }
        let out = match decrypt_initial(self, data) {
            Ok(o) => o,
            Err(rc) => return rc,
        };
        let mut b = Bsb::new(&out);
        while b.not_error() && b.remaining() > 1 {
            let typ = b.u8().unwrap_or(0);
            if typ == 0 || typ == 1 {
                continue;
            }
            if typ == 6 {
                s.add_protocol("quic");
                let offset = get_number(&mut b);
                let length = get_number(&mut b);
                if b.is_error() || length > b.remaining() as u64 {
                    break;
                }
                if offset < CBUF as u64 {
                    let off = offset as usize;
                    let to_copy = (length as usize).min(CBUF - off);
                    self.cbuf[off..off + to_copy].copy_from_slice(&b.work()[..to_copy]);
                    for i in off..off + to_copy {
                        self.cmap[i >> 3] |= 1 << (i & 7);
                    }
                    if off + to_copy > self.clen as usize {
                        self.clen = (off + to_copy) as u16;
                    }
                }
                b.skip(length as usize);
                continue;
            }
            break;
        }
        if self.have(4) && self.cbuf[0] == 0x01 {
            let hs_len = 4 + (((self.cbuf[1] as u32) << 16) | ((self.cbuf[2] as u32) << 8) | self.cbuf[3] as u32);
            if hs_len as usize > CBUF {
                return ParserRc::Unregister;
            }
            if self.have(hs_len) {
                tls::process_client_hello(s, &self.cbuf[..hs_len as usize]);
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }
}

fn classify_2445(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() > 100 && (d[0] & 0x83) == 0x01 {
        s.register_parser("quic_2445", Box::new(Q2445));
    }
}

fn classify_4648(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() > 100 && (d[0] & 0xc0) == 0xc0 {
        s.register_parser("quic_4648", Box::new(Q4648));
    }
}

fn classify_5x(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if d.len() > 100 && (d[0] & 0xc0) == 0xc0 {
        s.register_parser("quic_5x", Box::new(Q5x { packets: 0, which: 1 << which }));
    }
}

fn quic_add(s: &mut Session, _d: &[u8], _w: usize, _uw: &'static str) {
    s.add_protocol("quic");
}

fn classify_fb(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if which == 0 && d.len() > 13 {
        s.register_parser("quic_fb", Box::new(FbZero { pb: ParserBuf::default() }));
    }
}

fn classify_ietf(s: &mut Session, _d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_parser("quic_ietf") {
        return;
    }
    s.register_parser("quic_ietf", Box::new(QuicIetf::new()));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Q2445>();
    crate::spill::register_parser::<Q4648>();
    crate::spill::register_parser::<Q5x>();
    crate::spill::register_parser::<FbZero>();
    crate::spill::register_parser::<QuicIetf>();
    c.udp("quic", "", 1, b"Q05", classify_5x);
    c.udp("quic", "", 1, b"Q04", classify_4648);
    c.udp("quic", "", 9, b"Q04", classify_2445);
    c.udp("quic", "", 9, b"Q03", classify_2445);
    c.udp("quic", "", 9, b"Q02", classify_2445);
    c.tcp("fbzero", "", 0, b"\x31QTV", classify_fb);
    c.udp("quic", "", 9, b"PRST", quic_add);

    c.udp("quic", "", 1, b"\x00\x00\x00\x01", classify_ietf); // QUIC v1
    c.udp("quic", "", 1, b"\x6b\x33\x43\xcf", classify_ietf); // QUIC v2
    c.udp("quic", "", 1, b"\xff\x00\x00\x1d", classify_ietf); // draft-29
    c.udp("quic", "", 1, b"\xff\x00\x00\x1c", classify_ietf); // draft-28
    c.udp("quic", "", 1, b"\xff\x00\x00\x1b", classify_ietf); // draft-27
    c.udp("quic", "", 1, b"\xfa\xce\xb0\x02", classify_ietf); // Facebook mvfst (draft-27)

    let r = &mut *c.fields;
    let gh = FieldType::StrGHash;
    let host = r.define("quic", "lotermfield", "host.quic", "QUIC Hostname", "quic.host", "QUIC host header field", gh, flags::CNT);
    r.define("quic", "lotextfield", "host.quic.tokens", "Hostname Tokens", "quic.hostTokens", "QUIC host tokens header field", gh, flags::FAKE);
    let ua = r.define("quic", "termfield", "quic.user-agent", "User-Agent", "quic.useragent", "User-Agent", gh, flags::CNT);
    let version = r.define("quic", "termfield", "quic.version", "Version", "quic.version", "QUIC Version", gh, flags::CNT);
    let _ = FIELDS.set(F { host, ua, version });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    /// RFC 9001 Appendix A.1 key derivation for DCID 0x8394c8f03e515708.
    #[test]
    fn rfc9001_keys() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let prk = hmac_sha256(&SALT_V1, &[&dcid]);
        let mut client = [0u8; 32];
        hkdf_expand_label(&prk, "tls13 client in", &mut client);
        let mut key = [0u8; 16];
        hkdf_expand_label(&client, "tls13 quic key", &mut key);
        let mut iv = [0u8; 12];
        hkdf_expand_label(&client, "tls13 quic iv", &mut iv);
        let mut hp = [0u8; 16];
        hkdf_expand_label(&client, "tls13 quic hp", &mut hp);
        assert_eq!(super::super::util::bsb::hex_lower(&key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(super::super::util::bsb::hex_lower(&iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(super::super::util::bsb::hex_lower(&hp), "9f50449e04a0e810283a1e9933adedd2");
    }

    #[test]
    fn varint() {
        let d = [0x25u8, 0x7b, 0xbd, 0x9d, 0x3f, 0x3e, 0x09, 0xc0];
        let mut b = Bsb::new(&d);
        assert_eq!(get_number(&mut b), 0x25);
        assert_eq!(get_number(&mut b), 15293);
        let mut b = Bsb::new(&d[4..5]);
        assert_eq!(get_number(&mut b), 0x3f);
        let mut b = Bsb::new(&[0xc0u8]);
        assert_eq!(get_number(&mut b), 0);
    }

    #[test]
    fn random_packets_no_panic() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        for i in 0..400usize {
            let mut s = testutil::session_proto(17);
            let len = [0usize, 5, 20, 120, 1100, 1250, 2999, 3001][i % 8];
            let mut d = testutil::rand_bytes(&mut seed, len);
            if !d.is_empty() {
                d[0] |= 0xc0;
            }
            if d.len() > 6 {
                d[1..5].copy_from_slice(&[0, 0, 0, 1]);
                d[5] = 8;
            }
            let _ = QuicIetf::new().parse(&mut s, &d, 0);
            let _ = Q2445.parse(&mut s, &d, 0);
            let _ = Q4648.parse(&mut s, &d, 0);
            let _ = Q5x { packets: 0, which: 0 }.parse(&mut s, &d, 1);
            let _ = FbZero { pb: ParserBuf::default() }.parse(&mut s, &d, 0);
            if d.len() > 30 {
                d[9..13].copy_from_slice(b"CHLO");
                chlo_parser(&mut s, Bsb::new(&d[9..]));
            }
        }
    }

    #[test]
    fn corpus_quic() {
        use crate::parsers::util::testutil::assert_pcap;
        assert_pcap("quicietf", &["\"ja4\":[\"q13d0311h3_55b375c5d22e_3512bcbbc9ec\"]", "\"ja3\":[\"ddfef2ad23ab6dd55307813c2d0b7d58\"]"]);
        assert_pcap("quic43", &["\"host\":[\"r3---sn-n4v7knl6.googlevideo.com\"]", "\"version\":[\"Q043\"]"]);
        assert_pcap("fbzero-android", &["\"host\":[\"graph.facebook.com\"]", "\"fbzero\""]);
    }
}
