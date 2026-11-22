//! NTLMSSP decoder, a port of `arkime_parsers_ntlm_decode` / `arkime_parsers_ntlm_decode_base64`
//! (capture/parsers.c). The `ntlm.*` fields themselves are defined by the core (`corefields.rs`).
//!
//! * `decode(session, blob)`          : decode an NTLMSSP Type 1/2/3 blob into session fields
//! * `decode_base64(session, text)`   : same for a base64 text line starting with "TlRMTVNTUA"
//! * `ucs2le_to_utf8` / `utf16le_to_utf8` : glib `g_convert(.., "utf-8", "ucs-2le"/"utf-16le", &bread, ..)` equivalents

use crate::corefields::core;
use crate::field::{self, FieldId};
use crate::session::Session;

const NTLM_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLM_NEGOTIATE_VERSION: u32 = 0x0200_0000;

fn push_utf8(out: &mut Vec<u8>, c: u32) {
    if let Some(ch) = char::from_u32(c) {
        let mut b = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
    }
}

/// `g_convert(buf, len, "utf-8", "ucs-2le", &bread, ..)`: `None` on a surrogate code unit (EILSEQ);
/// a trailing odd byte is silently dropped (glib reports partial input only when `bytes_read` is NULL).
pub fn ucs2le_to_utf8(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    for c in b.chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]) as u32;
        if (0xd800..0xe000).contains(&u) {
            return None;
        }
        push_utf8(&mut out, u);
    }
    Some(out)
}

/// `g_convert(buf, len, "utf-8", "utf-16le", &bread, ..)`: surrogate pairs combined, an unpaired
/// surrogate is an error (`None`), an incomplete trailing unit/pair is dropped.
pub fn utf16le_to_utf8(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i + 2 <= b.len() {
        let u = u16::from_le_bytes([b[i], b[i + 1]]) as u32;
        if (0xd800..0xdc00).contains(&u) {
            if i + 4 > b.len() {
                break; // incomplete input
            }
            let l = u16::from_le_bytes([b[i + 2], b[i + 3]]) as u32;
            if !(0xdc00..0xe000).contains(&l) {
                return None;
            }
            push_utf8(&mut out, 0x10000 + ((u - 0xd800) << 10) + (l - 0xdc00));
            i += 4;
            continue;
        }
        if (0xdc00..0xe000).contains(&u) {
            return None;
        }
        push_utf8(&mut out, u);
        i += 2;
    }
    Some(out)
}

/// `arkime_ntlm_add_string`
fn add_string(s: &mut Session, field: FieldId, buf: &[u8], unicode: bool) {
    if buf.is_empty() {
        return;
    }
    if unicode {
        if let Some(out) = ucs2le_to_utf8(buf) {
            s.add_string(field, &out);
        }
    } else {
        s.add_string(field, buf);
    }
}

/// `arkime_ntlm_secbuf`: the payload of the security buffer descriptor at `pos`.
fn secbuf(msg: &[u8], pos: usize) -> Option<&[u8]> {
    if pos > msg.len() || msg.len() - pos < 8 {
        return None;
    }
    let slen = u16::from_le_bytes([msg[pos], msg[pos + 1]]) as usize;
    let soff = u32::from_le_bytes([msg[pos + 4], msg[pos + 5], msg[pos + 6], msg[pos + 7]]) as usize;
    if slen == 0 || soff > msg.len() || slen > msg.len() - soff {
        return None;
    }
    Some(&msg[soff..soff + slen])
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4).map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
}

/// `arkime_parsers_ntlm_decode`: decode an NTLMSSP message (Type 1/2/3) into `ntlm.*` and `user`.
/// Safe on any input; does nothing unless the signature and type match. See [MS-NLMP].
pub fn decode(s: &mut Session, data: &[u8]) {
    if data.len() < 12 || &data[..8] != b"NTLMSSP\0" {
        return;
    }
    let mtype = le32(data, 8).unwrap_or(0);
    if !(1..=3).contains(&mtype) {
        return;
    }
    let f = core();
    s.add_protocol("ntlm");
    s.add_int(f.ntlm_type, mtype as i32);

    // (flags offset, domain, user, host, target, version) ; 0 = absent
    let (flags_at, domain_pos, user_pos, host_pos, target_pos, version_pos) = match mtype {
        1 => (12, 16, 0, 24, 0, 32),
        2 => (20, 0, 0, 0, 12, 48),
        _ => (60, 28, 36, 44, 0, 64),
    };
    let Some(flags) = le32(data, flags_at) else { return };

    // Type 1 OemDomainName/OemWorkstationName are always OEM
    let unicode = mtype != 1 && flags & NTLM_NEGOTIATE_UNICODE != 0;
    let user = field::registry().user;
    for (pos, fid) in [(domain_pos, f.ntlm_domain), (user_pos, user), (host_pos, f.ntlm_host), (target_pos, f.ntlm_target)] {
        if pos != 0
            && let Some(b) = secbuf(data, pos)
        {
            add_string(s, fid, b, unicode);
        }
    }

    // dev7: the challenge's target info AV_PAIR list (u16 id, u16 len, unicode value, ends with MsvAvEOL)
    if mtype == 2
        && f.ntlm_av[1] != FieldId::NONE
        && data.len() >= 48
        && let Some(sb) = secbuf(data, 40)
    {
        let mut o = 0;
        while sb.len() - o >= 4 {
            let id = u16::from_le_bytes([sb[o], sb[o + 1]]) as usize;
            let l = u16::from_le_bytes([sb[o + 2], sb[o + 3]]) as usize;
            o += 4;
            if id == 0 || l > sb.len() - o {
                break;
            }
            if (1..=5).contains(&id) && l > 0 {
                add_string(s, f.ntlm_av[id], &sb[o..o + l], true);
            }
            o += l;
        }
    }

    if flags & NTLM_NEGOTIATE_VERSION != 0 && version_pos != 0 && data.len() >= version_pos + 8 {
        let v = &data[version_pos..];
        let build = u16::from_le_bytes([v[2], v[3]]);
        s.add_str(f.ntlm_version, &format!("{}.{}.{}", v[0], v[1], build));
    }
}

/// glib `g_base64_decode_step` (single call, fresh state): skips non-alphabet bytes, '=' ranks 0.
pub fn g_base64_decode(input: &[u8]) -> Vec<u8> {
    fn rank(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            b'=' => Some(0),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let (mut v, mut i) = (0u32, 0);
    let mut last = [0u8; 2];
    for &c in input {
        let Some(r) = rank(c) else { continue };
        last[1] = last[0];
        last[0] = c;
        v = (v << 6) | r;
        i += 1;
        if i == 4 {
            out.push((v >> 16) as u8);
            if last[1] != b'=' {
                out.push((v >> 8) as u8);
            }
            if last[0] != b'=' {
                out.push(v as u8);
            }
            i = 0;
        }
    }
    out
}

/// `arkime_parsers_ntlm_decode_base64`: returns true if a message was dispatched to `decode`.
pub fn decode_base64(s: &mut Session, b64: &[u8]) -> bool {
    let mut b = b64;
    if b.len() < 11 {
        return false;
    }
    while let [c, rest @ ..] = b {
        if *c == b' ' || *c == b'\t' {
            b = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., c] = b {
        if matches!(*c, b' ' | b'\t' | b'\r' | b'\n') {
            b = rest;
        } else {
            break;
        }
    }
    if b.len() < 11 || !b.starts_with(b"TlRMTVNTUA") {
        return false;
    }
    let b = &b[..b.len().min(16384)];
    let decoded = g_base64_decode(b);
    if decoded.len() < 12 {
        return false;
    }
    decode(s, &decoded);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn charset() {
        assert_eq!(ucs2le_to_utf8(b"A\0B\0C").unwrap(), b"AB");
        assert!(ucs2le_to_utf8(&[0x00, 0xd8, 0x00, 0xdc]).is_none());
        assert_eq!(utf16le_to_utf8(&[0x3d, 0xd8, 0x00, 0xde]).unwrap(), "\u{1f600}".as_bytes());
        assert!(utf16le_to_utf8(&[0x00, 0xdc]).is_none());
        assert_eq!(g_base64_decode(b"TlRMTVNTUAAB"), b"NTLMSSP\0\x01");
        assert_eq!(g_base64_decode(b"YQ=="), b"a");
    }

    #[test]
    fn type3_unicode() {
        let mut m = Vec::from(&b"NTLMSSP\0"[..]);
        m.extend_from_slice(&3u32.to_le_bytes());
        let payload_at = 72u32;
        let dom = "LAB".encode_utf16().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
        let usr = "bob".encode_utf16().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
        let host = "PC1".encode_utf16().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>();
        let mut payload = Vec::new();
        let mut secbufs = Vec::new();
        for (i, part) in [&b""[..], &b""[..], &dom[..], &usr[..], &host[..], &b""[..]].iter().enumerate() {
            let off = payload_at + payload.len() as u32;
            let _ = i;
            secbufs.extend_from_slice(&(part.len() as u16).to_le_bytes());
            secbufs.extend_from_slice(&(part.len() as u16).to_le_bytes());
            secbufs.extend_from_slice(&off.to_le_bytes());
            payload.extend_from_slice(part);
        }
        m.extend_from_slice(&secbufs);
        m.extend_from_slice(&(NTLM_NEGOTIATE_UNICODE | NTLM_NEGOTIATE_VERSION).to_le_bytes());
        m.extend_from_slice(&[10, 0, 0x61, 0x4a, 0, 0, 0, 15]);
        assert_eq!(m.len(), 72);
        m.extend_from_slice(&payload);
        let mut s = testutil::session();
        decode(&mut s, &m);
        let f = core();
        assert!(s.has_protocol("ntlm"));
        assert!(s.has_string(f.ntlm_domain, b"LAB"));
        assert!(s.has_string(f.ntlm_host, b"PC1"));
        assert!(s.has_string(field::registry().user, b"bob"));
        assert!(s.has_string(f.ntlm_version, b"10.0.19041"));
        // truncations and garbage never panic
        for n in 0..m.len() {
            decode(&mut testutil::session(), &m[..n]);
        }
        testutil::fuzz(|s, d| {
            let mut x = Vec::from(&b"NTLMSSP\0"[..]);
            x.extend_from_slice(d);
            decode(s, &x);
            decode_base64(s, d);
        });
    }
}
