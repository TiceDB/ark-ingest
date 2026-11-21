//! Port of the NTLMSSP helpers in capture/parsers.c (`arkime_parsers_ntlm_decode`,
//! `arkime_parsers_ntlm_decode_base64`). The ntlm.* fields are defined in `corefields.rs`.

use super::glib::{B64State, base64_decode_step, unichar_to_utf8};
use crate::corefields::core;
use crate::field::{self, FieldId};
use crate::session::Session;

const NTLM_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLM_NEGOTIATE_VERSION: u32 = 0x0200_0000;
const NTLM_MAX_B64: usize = 16384;

fn le16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn le32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

/// glibc iconv "ucs-2le" -> utf-8; None on odd length or surrogates.
fn ucs2le_to_utf8(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len());
    for c in b.chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]) as u32;
        if (0xd800..0xe000).contains(&u) {
            return None;
        }
        unichar_to_utf8(u, &mut out);
    }
    Some(out)
}

fn add_string(s: &mut Session, field: FieldId, b: &[u8], unicode: bool) {
    if b.is_empty() {
        return;
    }
    if unicode {
        if let Some(out) = ucs2le_to_utf8(b) {
            // added with len -1: strlen stops at the first NUL
            s.add_string(field, &out);
        }
    } else {
        s.add_string(field, b);
    }
}

/// `arkime_ntlm_secbuf`
fn secbuf(msg: &[u8], pos: usize) -> Option<&[u8]> {
    let msglen = msg.len();
    if pos > msglen || msglen - pos < 8 {
        return None;
    }
    let slen = le16(msg, pos) as usize;
    let soff = le32(msg, pos + 4) as usize;
    if slen == 0 || soff > msglen || slen > msglen - soff {
        return None;
    }
    Some(&msg[soff..soff + slen])
}

/// `arkime_parsers_ntlm_decode`: decode an NTLMSSP Type 1/2/3 message.
pub fn decode(s: &mut Session, data: &[u8]) {
    let dlen = data.len();
    if dlen < 12 || &data[..8] != b"NTLMSSP\0" {
        return;
    }
    let mtype = le32(data, 8);
    if !(1..=3).contains(&mtype) {
        return;
    }
    let c = core();
    s.add_protocol("ntlm");
    s.add_int(c.ntlm_type, mtype as i32);

    let (flags_off, domain, user, host, target, version) = match mtype {
        1 => (12, 16, 0, 24, 0, 32),
        2 => (20, 0, 0, 0, 12, 48),
        _ => (60, 28, 36, 44, 0, 64),
    };
    if dlen < flags_off + 4 {
        return;
    }
    let flags = le32(data, flags_off);
    let unicode = mtype != 1 && flags & NTLM_NEGOTIATE_UNICODE != 0;
    let user_field = field::registry().user;
    if domain != 0
        && let Some(b) = secbuf(data, domain)
    {
        add_string(s, c.ntlm_domain, b, unicode);
    }
    if user != 0
        && let Some(b) = secbuf(data, user)
    {
        add_string(s, user_field, b, unicode);
    }
    if host != 0
        && let Some(b) = secbuf(data, host)
    {
        add_string(s, c.ntlm_host, b, unicode);
    }
    if target != 0
        && let Some(b) = secbuf(data, target)
    {
        add_string(s, c.ntlm_target, b, unicode);
    }
    if flags & NTLM_NEGOTIATE_VERSION != 0 && dlen >= version && dlen - version >= 8 {
        let v = format!("{}.{}.{}", data[version], data[version + 1], le16(data, version + 2));
        s.add_str(c.ntlm_version, &v);
    }
}

/// `arkime_parsers_ntlm_decode_base64`: returns true when a base64 NTLMSSP blob was dispatched.
pub fn decode_base64(s: &mut Session, b64: &[u8]) -> bool {
    if b64.len() < 11 {
        return false;
    }
    let mut a = 0;
    let mut e = b64.len();
    while a < e && (b64[a] == b' ' || b64[a] == b'\t') {
        a += 1;
    }
    while e > a && matches!(b64[e - 1], b' ' | b'\t' | b'\r' | b'\n') {
        e -= 1;
    }
    let mut b = &b64[a..e];
    if b.len() < 11 || &b[..10] != b"TlRMTVNTUA" {
        return false;
    }
    if b.len() > NTLM_MAX_B64 {
        b = &b[..NTLM_MAX_B64];
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3 + 3);
    base64_decode_step(b, &mut out, &mut B64State::default());
    if out.len() < 12 {
        return false;
    }
    decode(s, &out);
    true
}
