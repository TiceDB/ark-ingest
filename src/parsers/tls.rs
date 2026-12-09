//! SSL/TLS (parsers/tls.c): versions, ciphers, session ids, SNI host, JA3/JA3S (+strings), JA4/JA4_r.
//!
//! Arkime's named functions are plain functions here:
//! * `process_client_hello` = "tls_process_client_hello" (handshake message incl. 4 byte header; quic, openvpn)
//! * `process_server_hello` = "tls_process_server_hello" (ServerHello body; openvpn), plus JA4S when `ja4plus=true`

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use md5::{Digest, Md5};
use sha2::Sha256;

use super::util::asn1::Bsb;
use super::util::bsb::{hex_lower, BsbOut};
use super::util::tls_cipher::cipher_name;
use super::{certs, Parser, ParserBuf, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    host: FieldId,
    ver: FieldId,
    cipher: FieldId,
    ja3: FieldId,
    ja3s: FieldId,
    src_id: FieldId,
    dst_id: FieldId,
    ja3_str: FieldId,
    ja3s_str: FieldId,
    ja4: FieldId,
    ja4_raw: FieldId,
    ja4_raw_on: bool,
    ja3_strings: bool,
    /// Arkime 7 (dev7 tls.c): tls.alpn, tls.clientAlpn, tls.group, tls.alert (NONE in the Arkime 6 profile).
    alpn: FieldId,
    client_alpn: FieldId,
    group: FieldId,
    alert: FieldId,
}

/// dev7 tls_add_group.
fn add_group(s: &mut Session, group: u16) {
    let f = f();
    if f.group == FieldId::NONE {
        return;
    }
    let name = match group {
        0x13 => "secp192r1",
        0x15 => "secp224r1",
        0x16 => "secp256k1",
        0x17 => "secp256r1",
        0x18 => "secp384r1",
        0x19 => "secp521r1",
        0x1a => "brainpoolP256r1",
        0x1b => "brainpoolP384r1",
        0x1c => "brainpoolP512r1",
        0x1d => "x25519",
        0x1e => "x448",
        0x100 => "ffdhe2048",
        0x101 => "ffdhe3072",
        0x102 => "ffdhe4096",
        0x103 => "ffdhe6144",
        0x104 => "ffdhe8192",
        0x11eb => "SecP256r1MLKEM768",
        0x11ec => "X25519MLKEM768",
        0x6399 => "X25519Kyber768Draft00",
        0x639a => "SecP256r1Kyber768Draft00",
        g if is_grease(g as u32) => return,
        g => {
            s.add_str(f.group, &format!("0x{g:04x}"));
            return;
        }
    };
    s.add_str(f.group, name);
}

/// dev7 tls_alert_name.
fn alert_name(desc: u8) -> Option<&'static str> {
    Some(match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed",
        22 => "record_overflow",
        30 => "decompression_failure",
        40 => "handshake_failure",
        41 => "no_certificate",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        60 => "export_restriction",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        100 => "no_renegotiation",
        109 => "missing_extension",
        110 => "unsupported_extension",
        111 => "certificate_unobtainable",
        112 => "unrecognized_name",
        113 => "bad_certificate_status_response",
        114 => "bad_certificate_hash_value",
        115 => "unknown_psk_identity",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => return None,
    })
}

static FIELDS: OnceLock<F> = OnceLock::new();
static ENABLED: AtomicBool = AtomicBool::new(false);

fn f() -> &'static F {
    FIELDS.get().expect("tls fields")
}

/// draft-davidben-tls-grease-00
pub fn is_grease(v: u32) -> bool {
    (v & 0x0f) == 0x0a && (v & 0xff) == ((v >> 8) & 0xff)
}

fn session_version(s: &mut Session, ver: u16) {
    let fid = f().ver;
    let v = match ver {
        0x0002 => "SSLv2".to_string(),
        0x0300 => "SSLv3".to_string(),
        0x0301 => "TLSv1".to_string(),
        0x0302 => "TLSv1.1".to_string(),
        0x0303 => "TLSv1.2".to_string(),
        0x0304 => "TLSv1.3".to_string(),
        0x7f00..=0x7fff => format!("TLSv1.3-draft-{:02}", ver & 0xff),
        _ => format!("0x{ver:04x}"),
    };
    s.add_str(fid, &v);
}

fn ja4_version(ver: u16) -> &'static [u8; 2] {
    match ver {
        0x0002 => b"s2",
        0x0300 => b"s3",
        0x0301 => b"10",
        0x0302 => b"11",
        0x0303 => b"12",
        0x0304 => b"13",
        _ => b"00",
    }
}

pub fn two_digit(val: usize) -> [u8; 2] {
    if val >= 99 {
        return *b"99";
    }
    [b'0' + (val / 10) as u8, b'0' + (val % 10) as u8]
}

/// JA4 ALPN chars: first/last byte when both alphanumeric, else hex nibbles.
pub fn alpn_to_ja4alpn(alpn: &[u8]) -> [u8; 2] {
    let first = alpn[0];
    let last = alpn[alpn.len() - 1];
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        [first, last]
    } else {
        let h = hex_lower(&[first, last]).into_bytes();
        [h[0], h[3]]
    }
}

pub fn sha256_12(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    hex_lower(&d[..6])
}

fn md5_hex(data: &[u8]) -> String {
    hex_lower(&Md5::digest(data))
}

/// Named func "tls_process_server_hello".
pub fn process_server_hello(s: &mut Session, data: &[u8]) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    server_hello(s, data);
}

fn server_hello(s: &mut Session, data: &[u8]) {
    super::ja4plus::ja4s(s, data, false);
    let f = f();
    let mut b = Bsb::new(data);
    let ver = b.u16().unwrap_or(0);
    b.skip(32);
    if b.is_error() {
        return;
    }
    let mut add12_later = false;
    if ver != 0x0303 {
        session_version(s, ver);
    } else {
        add12_later = true;
    }
    if (0x0300..=0x0303).contains(&ver) {
        let skiplen = b.u8().unwrap_or(0) as usize;
        if skiplen > 0 && b.remaining() > skiplen {
            let id = hex_lower(&b.work()[..skiplen]);
            s.add_string(f.dst_id, id.as_bytes());
        }
        b.skip(skiplen);
    }
    let cipher = b.u16().unwrap_or(0);
    match cipher_name(cipher) {
        Some(c) => s.add_str(f.cipher, c),
        None => s.add_str(f.cipher, &format!("0x{cipher:04x}")),
    };
    if !(0x0700..0x7f16).contains(&ver) {
        b.skip(1);
    }
    let mut ja3 = BsbOut::new(13000);
    let mut eja3 = BsbOut::new(13000);
    if b.remaining() > 2 {
        let mut etotlen = b.u16().unwrap_or(0) as usize;
        etotlen = etotlen.min(b.remaining());
        let mut eb = b.sub(etotlen);
        while eb.remaining() >= 4 {
            let etype = eb.u16().unwrap_or(0);
            let elen = eb.u16().unwrap_or(0) as usize;
            eja3.sprintf(format!("{etype}-").as_bytes());
            if elen > eb.remaining() {
                break;
            }
            if etype == 0x2b && elen == 2 {
                let sv = eb.u16().unwrap_or(0);
                if sv == 0x0304 {
                    session_version(s, sv);
                    add12_later = false;
                }
                continue;
            }
            if f.alpn != FieldId::NONE && etype == 0x10 {
                // dev7: the selected protocol is recorded, h2 is http2
                let mut ab = eb.sub(elen);
                let llen = ab.u16().unwrap_or(0) as usize;
                ab.shrink_remaining(llen);
                let alen = ab.u8().unwrap_or(0) as usize;
                let astr = ab.ptr(alen);
                if alen > 0
                    && let Some(a) = astr
                    && ab.not_error()
                {
                    s.add_string(f.alpn, a);
                    if a == b"h2" {
                        s.add_protocol("http2");
                    }
                }
                continue;
            }
            if f.group != FieldId::NONE && (etype == 0x33 || etype == 0x28) && elen >= 4 {
                // key_share (0x28 in TLS 1.3 drafts): the server picks one group
                let g = eb.u16().unwrap_or(0);
                eb.skip(elen - 2);
                add_group(s, g);
                continue;
            }
            if etype == 0x10 && elen == 5 && eb.remaining() >= 5 && eb.work()[..5] == *b"\x00\x03\x02\x68\x32" {
                s.add_protocol("http2");
            }
            eb.skip(elen);
        }
        if !eja3.is_empty() {
            eja3.rewind(1);
        }
    }
    if add12_later {
        session_version(s, 0x0303);
    }
    let mut line = format!("{ver},{cipher},").into_bytes();
    line.extend_from_slice(eja3.data());
    ja3.sprintf(&line);
    if ja3.is_error() || eja3.is_error() {
        return;
    }
    if f.ja3_strings {
        s.add_string(f.ja3s_str, ja3.data());
    }
    s.add_str(f.ja3s, &md5_hex(ja3.data()));
}

/// Returns true when a ServerHelloDone(14)-style stop was seen.
fn server_handshake_record(s: &mut Session, data: &[u8]) -> bool {
    let mut r = Bsb::new(data);
    while r.remaining() >= 4 {
        let h = r.work();
        let hlen = r.remaining().min((((h[1] as usize) << 16) | ((h[2] as usize) << 8) | h[3] as usize) + 4);
        match h[0] {
            2 => server_hello(s, &h[4..hlen]),
            11 => certs::process_server_certificate(s, &h[4..hlen]),
            12 if f().group != FieldId::NONE => {
                // dev7: ServerKeyExchange, ECDHE starts with curve_type named_curve(3), the group and the point
                // length; a DHE message starts with the prime length (a 0x03xx prime needs a far longer message)
                let declared = ((h[1] as u32) << 16) | ((h[2] as u32) << 8) | h[3] as u32;
                if hlen >= 8 && h[4] == 3 && (declared < 2 + (((h[4] as u32) << 8) | h[5] as u32) + 6 || h[7] < 0x80) {
                    add_group(s, ((h[5] as u16) << 8) | h[6] as u16);
                }
            }
            14 => return true,
            _ => {}
        }
        r.skip(hlen);
    }
    false
}

const JA4_MAX_CIPHERS: usize = 500;

/// Named func "tls_process_client_hello": `data` starts at the handshake header (type + 3 byte length).
pub fn process_client_hello(s: &mut Session, data: &[u8]) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    client_hello(s, data);
}

fn client_hello(s: &mut Session, data: &[u8]) {
    let len = data.len();
    if len < 7 {
        return;
    }
    let f = f();
    let mut ja3 = BsbOut::new(13000);
    let mut ecfja3 = BsbOut::new(1024);
    let mut eja3 = BsbOut::new(13000);
    let mut ecja3 = BsbOut::new(13000);

    let mut ja4_has_sni = b'i';
    let mut ja4_ciphers: Vec<u16> = Vec::new();
    let mut ja4_num_extensions: usize = 0;
    let mut ja4_extensions: Vec<u16> = Vec::new();
    let mut ja4_algos: Vec<u16> = Vec::new();
    let mut ja4_alpn = *b"00";

    let plen = (len as i64 - 4).min(((data[2] as i64) << 8) | data[3] as i64);
    let mut ver = u16::from_be_bytes([data[4], data[5]]);
    ja3.sprintf(format!("{ver},").as_bytes());

    let mut cb = Bsb::new_len(&data[6..], plen - 2);
    if cb.remaining() > 32 {
        cb.skip(32);
        let mut skiplen: i64 = cb.u8().map(|v| v as i64).unwrap_or(0);
        if skiplen > 0 && cb.remaining() as i64 > skiplen {
            let id = hex_lower(&cb.work()[..skiplen as usize]);
            s.add_string(f.src_id, id.as_bytes());
        }
        cb.skip(skiplen as usize);

        skiplen = cb.u16().map(|v| v as i64).unwrap_or(skiplen);
        while cb.not_error() && skiplen >= 2 {
            let c = cb.u16().unwrap_or(0);
            if !is_grease(c as u32) {
                ja3.sprintf(format!("{c}-").as_bytes());
                if ja4_ciphers.len() < JA4_MAX_CIPHERS {
                    ja4_ciphers.push(c);
                }
            }
            skiplen -= 2;
        }
        cb.skip(skiplen as usize);
        ja3.rewind(1);
        ja3.u8(b',');

        skiplen = cb.u8().map(|v| v as i64).unwrap_or(skiplen);
        cb.skip(skiplen as usize);

        if cb.remaining() >= 6 {
            let mut etotlen = cb.u16().unwrap_or(0) as usize;
            etotlen = etotlen.min(cb.remaining());
            let mut eb = cb.sub(etotlen);
            while eb.remaining() >= 4 {
                let etype = eb.u16().unwrap_or(0);
                let elen = eb.u16().unwrap_or(0) as usize;
                if is_grease(etype as u32) {
                    eb.skip(elen);
                    continue;
                }
                ja4_num_extensions += 1;
                if ja4_extensions.len() < 256 {
                    ja4_extensions.push(etype);
                }
                eja3.sprintf(format!("{etype}-").as_bytes());
                if elen > eb.remaining() {
                    break;
                }
                match etype {
                    0 => {
                        ja4_extensions.pop();
                        let mut b = eb.sub(elen);
                        let mut sni: i64 = 0;
                        sni = b.u16().map(|v| v as i64).unwrap_or(sni);
                        if sni != b.remaining() as i64 {
                            continue;
                        }
                        sni = b.u8().map(|v| v as i64).unwrap_or(sni);
                        if sni != 0 {
                            continue;
                        }
                        sni = b.u16().map(|v| v as i64).unwrap_or(sni);
                        if sni != b.remaining() as i64 {
                            continue;
                        }
                        let w = b.work();
                        s.add_string(f.host, &w[..(sni as usize).min(w.len())]);
                        ja4_has_sni = b'd';
                    }
                    0x000a => {
                        let mut b = eb.sub(elen);
                        let llen = b.u16().unwrap_or(0) as usize;
                        b.shrink_remaining(llen);
                        while b.remaining() >= 2 {
                            let c = b.u16().unwrap_or(0);
                            if !is_grease(c as u32) {
                                ecja3.sprintf(format!("{c}-").as_bytes());
                            }
                        }
                        if !ecja3.is_empty() {
                            ecja3.rewind(1);
                        }
                    }
                    0x000b => {
                        let mut b = eb.sub(elen);
                        let llen = b.u8().unwrap_or(0) as usize;
                        b.shrink_remaining(llen);
                        while b.remaining() >= 1 {
                            let c = b.u8().unwrap_or(0);
                            ecfja3.sprintf(format!("{c}-").as_bytes());
                        }
                        if !ecfja3.is_empty() {
                            ecfja3.rewind(1);
                        }
                    }
                    0x000d => {
                        let mut b = eb.sub(elen);
                        let llen = b.u16().unwrap_or(0) as usize;
                        b.shrink_remaining(llen);
                        while b.remaining() >= 2 {
                            let a = b.u16().unwrap_or(0);
                            if !is_grease(a as u32) && ja4_algos.len() < 256 {
                                ja4_algos.push(a);
                            }
                        }
                    }
                    0x10 => {
                        ja4_extensions.pop();
                        let mut b = eb.sub(elen);
                        let llen = b.u16().unwrap_or(0) as usize;
                        b.shrink_remaining(llen);
                        if f.client_alpn != FieldId::NONE {
                            // dev7: every offered protocol, the first one for JA4
                            let mut first = true;
                            while b.remaining() >= 2 {
                                let alen = b.u8().unwrap_or(0) as usize;
                                let astr = b.ptr(alen);
                                let Some(a) = astr.filter(|_| alen > 0 && b.not_error()) else { break };
                                if first {
                                    ja4_alpn = alpn_to_ja4alpn(a);
                                }
                                first = false;
                                s.add_string(f.client_alpn, a);
                            }
                        } else {
                            let alen = b.u8().unwrap_or(0) as usize;
                            let astr = b.ptr(alen);
                            if alen > 0
                                && let Some(a) = astr
                                && b.not_error()
                            {
                                ja4_alpn = alpn_to_ja4alpn(a);
                            }
                        }
                    }
                    0x2b => {
                        let mut b = eb.sub(elen);
                        let llen = b.u8().unwrap_or(0) as usize;
                        b.shrink_remaining(llen);
                        while b.remaining() >= 2 {
                            let sv = b.u16().unwrap_or(0);
                            if !is_grease(sv as u32) {
                                ver = ver.max(sv);
                            }
                        }
                    }
                    0xffce => {
                        s.add_tag("tls:has_esni");
                        eb.skip(elen);
                    }
                    0xfe0d => {
                        s.add_tag("tls:has_ech");
                        eb.skip(elen);
                    }
                    _ => eb.skip(elen),
                }
            }
            if !eja3.is_empty() {
                eja3.rewind(1);
            }
        }
    }

    if !ja3.is_empty() && ja3.not_error() && ecja3.not_error() && eja3.not_error() && ecfja3.not_error() {
        let mut line = eja3.data().to_vec();
        line.push(b',');
        line.extend_from_slice(ecja3.data());
        line.push(b',');
        line.extend_from_slice(ecfja3.data());
        ja3.sprintf(&line);
        if f.ja3_strings {
            s.add_string(f.ja3_str, ja3.data());
        }
        s.add_str(f.ja3, &md5_hex(ja3.data()));
    }

    let proto = if s.ip_protocol == 6 { b't' } else { b'q' };
    let (ja4, ja4_r) = build_ja4(
        proto,
        ja4_version(ver),
        ja4_has_sni,
        &mut ja4_ciphers,
        ja4_num_extensions,
        &mut ja4_extensions,
        &ja4_algos,
        ja4_alpn,
        5 * 256 + 1 + 5 * 256 + 5 * JA4_MAX_CIPHERS,
    );
    s.add_string(f.ja4, &ja4);
    if f.ja4_raw_on
        && let Some(r) = ja4_r
    {
        s.add_string(f.ja4_raw, &r);
    }
}

/// Shared JA4 / JA4_r construction (tls.c / dtls.c). Returns (ja4, ja4_r if its 4096 byte buffer didn't overflow).
#[allow(clippy::too_many_arguments)]
pub fn build_ja4(
    proto: u8,
    vstr: &[u8; 2],
    has_sni: u8,
    ciphers: &mut [u16],
    num_extensions: usize,
    extensions: &mut [u16],
    algos: &[u16],
    alpn: [u8; 2],
    tmp_cap: usize,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut ja4 = vec![0u8; 36];
    ja4[0] = proto;
    ja4[1] = vstr[0];
    ja4[2] = vstr[1];
    ja4[3] = has_sni;
    ja4[4..6].copy_from_slice(&two_digit(ciphers.len()));
    ja4[6..8].copy_from_slice(&two_digit(num_extensions));
    ja4[8] = alpn[0];
    ja4[9] = alpn[1];
    ja4[10] = b'_';

    let mut r = BsbOut::new(4096);
    r.ptr(&ja4[..11]);

    ciphers.sort_unstable();
    let mut tmp = BsbOut::new(tmp_cap);
    for c in ciphers.iter() {
        tmp.sprintf(format!("{c:04x},").as_bytes());
    }
    if !ciphers.is_empty() {
        tmp.rewind(1);
        r.ptr(tmp.data());
    }
    r.u8(b'_');
    if !tmp.is_empty() {
        ja4[11..23].copy_from_slice(sha256_12(tmp.data()).as_bytes());
    } else {
        ja4[11..23].copy_from_slice(b"000000000000");
    }
    ja4[23] = b'_';

    extensions.sort_unstable();
    let mut tmp = BsbOut::new(tmp_cap);
    for e in extensions.iter() {
        tmp.sprintf(format!("{e:04x},").as_bytes());
    }
    if !extensions.is_empty() {
        tmp.rewind(1);
    }
    if !algos.is_empty() {
        tmp.u8(b'_');
        for a in algos {
            tmp.sprintf(format!("{a:04x},").as_bytes());
        }
        tmp.rewind(1);
    }
    r.ptr(tmp.data());
    r.u8(0);
    if !tmp.is_empty() {
        ja4[24..36].copy_from_slice(sha256_12(tmp.data()).as_bytes());
    } else {
        ja4[24..36].copy_from_slice(b"000000000000");
    }
    let raw = if r.not_error() {
        let d = r.data();
        Some(d[..d.len() - 1].to_vec())
    } else {
        None
    };
    (ja4, raw)
}

fn process_client(s: &mut Session, data: &[u8]) {
    if data.len() > 5 {
        let ssllen = (data.len() - 5).min(((data[3] as usize) << 8) | data[4] as usize);
        client_hello(s, &data[5..5 + ssllen]);
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Tls {
    pb: ParserBuf,
}

impl Tls {
    /// tls_merge_records (Arkime #4547): a Client Hello longer than its record continues in the
    /// following records; once they have all arrived, join their payloads onto the first record.
    /// Returns the length of the joined record to process, or 0 if more data is needed.
    fn merge_records(&mut self, s: &mut Session, which: usize, need: usize) -> usize {
        const TLS_MAX_MERGE: usize = 2048;
        let buf_max = self.pb.buf_max;
        let len = self.pb.len(which);
        if need < 9 {
            return need;
        }
        let buf = self.pb.data_mut(which);
        let hs_len = (((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | buf[8] as usize) + 4;
        if hs_len <= need - 5 || hs_len + 5 > buf_max {
            return need;
        }
        let mut total = need; // length of the joined record
        let mut end = need; // end of the records being joined
        let mut cnt = 0usize;
        while cnt < TLS_MAX_MERGE && hs_len > total - 5 {
            if len < end + 5 {
                return 0;
            }
            if buf[end] != 0x16 || buf[end + 1] != 0x03 || buf[end + 2] > 0x03 {
                break;
            }
            let rec_len = ((buf[end + 3] as usize) << 8) | buf[end + 4] as usize;
            if total + rec_len > buf_max {
                break;
            }
            if len < end + 5 + rec_len {
                return 0;
            }
            total += rec_len;
            end += 5 + rec_len;
            cnt += 1;
        }
        if cnt == 0 {
            return need;
        }
        if cnt == TLS_MAX_MERGE && hs_len > total - 5 {
            s.add_tag("tls:too-many-records");
        }
        // Slide each payload down over the record headers in front of it
        let mut dst = need;
        let mut src = need;
        for _ in 0..cnt {
            let rec_len = ((buf[src + 3] as usize) << 8) | buf[src + 4] as usize;
            buf.copy_within(src + 5..src + 5 + rec_len, dst);
            dst += rec_len;
            src += 5 + rec_len;
        }
        buf[3] = ((total - 5) >> 8) as u8;
        buf[4] = ((total - 5) & 0xff) as u8;
        // Then move the joined record up against what follows, so the rest of the buffer stays put
        let gap = end - total;
        buf.copy_within(0..total, gap);
        self.pb.del(which, gap);
        total
    }

    fn side_done(&mut self, which: usize) -> ParserRc {
        self.pb.clear(which);
        self.pb.flags |= 1 << which;
        if self.pb.flags & 3 == 3 {
            return ParserRc::Unregister;
        }
        ParserRc::Continue
    }
}

impl Parser for Tls {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if self.pb.flags & (1 << which) != 0 {
            return ParserRc::Continue;
        }
        if !self.pb.add(which, data) {
            s.add_tag("tls:record-too-long");
            return ParserRc::Unregister;
        }
        while self.pb.len(which) >= 5 {
            // The window can move (del/compact), so lift the fixed bytes out before acting on the buffer.
            let (b0, b3, b4, b5, b6, blen) = {
                let b = self.pb.data(which);
                (
                    b[0],
                    b[3],
                    b[4],
                    if b.len() >= 6 { b[5] } else { 0 },
                    if b.len() >= 7 { b[6] } else { 0 },
                    b.len(),
                )
            };
            if b0 != 0x16 {
                // dev7: alerts before ChangeCipherSpec are in the clear
                if b0 == 0x15
                    && blen >= 7
                    && b3 == 0
                    && b4 == 2
                    && f().alert != FieldId::NONE
                    && let Some(n) = alert_name(b6)
                {
                    s.add_str(f().alert, n);
                }
                return self.side_done(which);
            }
            let mut need = (((b3 as usize) << 8) | b4 as usize) + 5;
            if need > self.pb.buf_max {
                s.add_tag("tls:record-too-long");
                return ParserRc::Unregister;
            }
            if need > blen {
                return ParserRc::Continue;
            }
            if need >= 6 && (b5 == 1 || b5 == 2) {
                s.add_protocol("tls");
            }
            if self.pb.server_which == -1 && need >= 6 {
                self.pb.server_which = if b5 == 1 { ((which + 1) % 2) as i32 } else { which as i32 };
            }
            if which as i32 == self.pb.server_which {
                if server_handshake_record(s, &self.pb.data(which)[5..need]) {
                    return self.side_done(which);
                }
            } else if need >= 6 && b5 == 1 {
                need = self.merge_records(s, which, need);
                if need == 0 {
                    return ParserRc::Continue;
                }
                process_client(s, &self.pb.data(which)[..need]);
            }
            self.pb.del(which, need);
        }
        ParserRc::Continue
    }

    fn save(&mut self, s: &mut Session, final_: bool) {
        if self.pb.server_which == -1 {
            return;
        }
        let mut which = self.pb.server_which as usize;
        let l = self.pb.len(which);
        if l > 5 && self.pb.data(which)[0] == 0x16 {
            server_handshake_record(s, &self.pb.data(which)[5..l]);
            self.pb.clear(which);
        }
        which = (which + 1) % 2;
        let (b0, b5, blen) = {
            let b = self.pb.data(which);
            (b.first().copied().unwrap_or(0), b.get(5).copied().unwrap_or(0), b.len())
        };
        if final_ && blen >= 6 && b0 == 0x16 && b5 == 1 {
            let need = {
                let b = self.pb.data(which);
                (((b[3] as usize) << 8) | b[4] as usize) + 5
            };
            if need <= blen {
                process_client(s, &self.pb.data(which)[..need]);
                self.pb.clear(which);
            }
        }
    }
}

fn classify(s: &mut Session, data: &[u8], which: usize, _uw: &'static str) {
    let len = data.len();
    if len >= 3 && data[2] > 0x03 {
        return;
    }
    if len >= 6 && data[5] != 1 && data[5] != 2 {
        return;
    }
    if s.has_protocol("tls") || s.has_parser("tls") {
        return;
    }
    if len >= 6 {
        s.add_protocol("tls");
    }
    let mut pb = ParserBuf::new(2048, 65535);
    pb.server_which = if len < 6 {
        -1
    } else if data[5] == 1 {
        ((which + 1) % 2) as i32
    } else {
        which as i32
    };
    s.register_parser("tls", Box::new(Tls { pb }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Tls>();
    let ja4_raw_on = c.cfg.raw.boolean("ja4Raw", false);
    let ja3_strings = c.cfg.raw.boolean("ja3Strings", false);
    let r = &mut *c.fields;
    let mut host = r.by_exp("host.http");
    if host == FieldId::NONE {
        // http.so normally defines this before tls.so loads; same definition so whichever runs first wins.
        host = r.define("http", "lotermfield", "host.http", "HTTP Host", "http.host", "HTTP host header field", FieldType::StrHash, flags::CNT);
    }
    let gh = FieldType::StrGHash;
    let cnt = flags::CNT;
    let ver = r.define("tls", "termfield", "tls.version", "Version", "tls.version", "SSL/TLS version field", gh, cnt);
    let cipher = r.define("tls", "uptermfield", "tls.cipher", "Cipher", "tls.cipher", "SSL/TLS cipher field", gh, cnt);
    let ja3 = r.define("tls", "lotermfield", "tls.ja3", "JA3", "tls.ja3", "SSL/TLS JA3 field", gh, cnt);
    let ja4 = r.define("tls", "lotermfield", "tls.ja4", "JA4", "tls.ja4", "SSL/TLS JA4 field", gh, cnt);
    let ja4_raw = r.define("tls", "lotermfield", "tls.ja4_r", "JA4_r", "tls.ja4_r", "SSL/TLS JA4_r field", gh, cnt);
    let ja3s = r.define("tls", "lotermfield", "tls.ja3s", "JA3S", "tls.ja3s", "SSL/TLS JA3S field", gh, cnt);
    let dst_id = r.define("tls", "lotermfield", "tls.sessionid.dst", "Dst Session Id", "tls.dstSessionId", "SSL/TLS Dst Session Id", gh, 0);
    let src_id = r.define("tls", "lotermfield", "tls.sessionid.src", "Src Session Id", "tls.srcSessionId", "SSL/TLS Src Session Id", gh, 0);
    r.define("general", "lotermfield", "tls.sessionid", "Src or Dst Session Id", "tlsidall", "Shorthand for tls.sessionid.src or tls.sessionid.dst", FieldType::Int, flags::FAKE);
    let (mut ja3s_str, mut ja3_str) = (FieldId::NONE, FieldId::NONE);
    if ja3_strings {
        ja3s_str = r.define("tls", "lotermfield", "tls.ja3sstring", "JA3SSTR", "tls.ja3sstring", "SSL/TLS JA3S String field", gh, cnt);
        ja3_str = r.define("tls", "lotermfield", "tls.ja3string", "JA3STR", "tls.ja3string", "SSL/TLS JA3 String field", gh, cnt);
    }
    let (mut alpn, mut client_alpn, mut group, mut alert) = (FieldId::NONE, FieldId::NONE, FieldId::NONE, FieldId::NONE);
    if c.cfg.arkime7 {
        let sh = FieldType::StrHash;
        alpn = r.define("tls", "termfield", "tls.alpn", "ALPN", "tls.alpn", "SSL/TLS application protocol selected by the server", sh, cnt);
        client_alpn = r.define("tls", "termfield", "tls.alpn.src", "Client ALPN", "tls.clientAlpn", "SSL/TLS application protocols offered by the client", sh, cnt);
        group = r.define("tls", "termfield", "tls.group", "Group", "tls.group", "SSL/TLS key exchange group selected by the server", sh, cnt);
        alert = r.define("tls", "termfield", "tls.alert", "Alert", "tls.alert", "SSL/TLS alerts seen during the handshake", sh, cnt);
    }
    let _ = FIELDS.set(F {
        host,
        ver,
        cipher,
        ja3,
        ja3s,
        src_id,
        dst_id,
        ja3_str,
        ja3s_str,
        ja4,
        ja4_raw,
        ja4_raw_on,
        ja3_strings,
        alpn,
        client_alpn,
        group,
        alert,
    });
    c.tcp("tls", "", 0, b"\x16\x03", classify);
    c.add_named_func("tls_process_client_hello", process_client_hello);
    c.add_named_func("tls_process_server_hello", process_server_hello);
    ENABLED.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_and_alpn() {
        assert!(is_grease(0x0a0a));
        assert!(is_grease(0xfafa));
        assert!(!is_grease(0x0a1a));
        assert_eq!(&alpn_to_ja4alpn(b"h2"), b"h2");
        assert_eq!(&alpn_to_ja4alpn(b"http/1.1"), b"h1");
        assert_eq!(&alpn_to_ja4alpn(b"\xab"), b"ab");
        assert_eq!(&alpn_to_ja4alpn(b"h/"), b"6f");
        assert_eq!(two_digit(5), *b"05");
        assert_eq!(two_digit(150), *b"99");
    }

    #[test]
    fn ja4_known_vector() {
        // FoxIO JA4 README example (Chrome): t13d1516h2_8daaf6152771_e5627efa2ab1
        let mut ciphers: Vec<u16> = vec![
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
            0x002f, 0x0035,
        ];
        let mut exts: Vec<u16> = vec![
            0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01,
            0x000b, 0x000a, 0x0015,
        ];
        let n = exts.len();
        exts.retain(|&e| e != 0 && e != 0x10);
        let algos = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
        let (ja4, raw) = build_ja4(b't', b"13", b'd', &mut ciphers, n, &mut exts, &algos, *b"h2", 5061);
        assert_eq!(std::str::from_utf8(&ja4).unwrap(), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert!(raw.unwrap().starts_with(b"t13d1516h2_002f,0035,009c"));
    }

    #[test]
    fn corpus_https() {
        crate::parsers::util::testutil::assert_pcap(
            "https-generalizedtime",
            &[
                "\"ja3\":[\"8ca01c116f7fa9e77c6e1800eac1bec2\"]",
                "\"ja3s\":[\"9168bbacb9fd42f7f7cf95dc89c9d30c\"]",
                "\"host\":[\"mail.yandex.com\"]",
                "\"cipher\":[\"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"]",
            ],
        );
    }

    #[test]
    fn fuzz_hello() {
        use crate::parsers::util::testutil;
        testutil::init();
        let seed = b"\x01\x00\x00\x30\x03\x03aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x00\x00\x02\x13\x01\x01\x00\x00\x09\x00\x00\x00\x05\x00\x03\x00\x00\x01";
        testutil::fuzz_seed(seed, |s, d| {
            client_hello(s, d);
            server_hello(s, d);
            server_handshake_record(s, d);
            let mut t = Tls { pb: ParserBuf::new(2048, 65535) };
            let _ = t.parse(s, d, 0);
            let _ = t.parse(s, d, 1);
            t.save(s, true);
        });
    }
}
