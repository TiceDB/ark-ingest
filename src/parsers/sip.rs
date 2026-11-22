//! SIP (parsers/sip.c), UDP datagrams and TCP streams.

use std::sync::OnceLock;

use super::{memstr, Parser, ParserBuf, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    method: FieldId,
    status_code: FieldId,
    call_id: FieldId,
    from: FieldId,
    to: FieldId,
    user_agent: FieldId,
    via: FieldId,
    contact: FieldId,
    user: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

fn f() -> &'static F {
    FIELDS.get().unwrap()
}

/// `arkime_memcasestr`: `needle` must be lowercase.
pub fn memcasestr(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return if needle.is_empty() { Some(0) } else { None };
    }
    (0..=hay.len() - needle.len()).find(|&i| hay[i..i + needle.len()].iter().zip(needle).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

/// `arkime_atoin` (wrapping like the C int arithmetic).
pub fn atoin(s: &[u8]) -> i32 {
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    if i >= s.len() {
        return 0;
    }
    let mut sign = 1i32;
    if s[i] == b'-' {
        sign = -1;
        i += 1;
    } else if s[i] == b'+' {
        i += 1;
    }
    let mut r = 0i32;
    while i < s.len() && s[i].is_ascii_digit() {
        r = r.wrapping_mul(10).wrapping_add((s[i] - b'0') as i32);
        i += 1;
    }
    sign.wrapping_mul(r)
}

/// Returns (line length without EOL, bytes consumed incl. EOL).
fn find_line(d: &[u8]) -> Option<(usize, usize)> {
    for i in 0..d.len() {
        if d[i] == b'\r' && i + 1 < d.len() && d[i + 1] == b'\n' {
            return Some((i, i + 2));
        }
        if d[i] == b'\n' {
            return Some((i, i + 1));
        }
    }
    None
}

fn extract_user(s: &mut Session, value: &[u8]) {
    let uri = match memcasestr(value, b"sip:") {
        Some(p) => p + 4,
        None => match memcasestr(value, b"sips:") {
            Some(p) => p + 5,
            None => return,
        },
    };
    let rest = &value[uri..];
    if rest.is_empty() {
        return;
    }
    let mut ulen = 0;
    for (i, &c) in rest.iter().enumerate() {
        if c == b'@' {
            ulen = i;
            break;
        }
        if c == b'>' || c == b';' || c == b' ' {
            break;
        }
    }
    if ulen > 0 {
        s.add_string(f().user, &rest[..ulen]);
    }
}

fn header_is(name: &[u8], long: &[u8], short: u8) -> bool {
    (name.len() == long.len() && name.eq_ignore_ascii_case(long)) || (short != 0 && name.len() == 1 && name[0].to_ascii_lowercase() == short)
}

/// Returns the Content-Length when this header is one, else -1.
fn parse_header(s: &mut Session, line: &[u8]) -> i32 {
    let colon = line.iter().position(|&c| c == b':');
    // C: colonPos = -1 when absent, so nameLen = -1 -> rejected
    let Some(colon) = colon else { return -1 };
    let mut name_len = colon;
    while name_len > 0 && (line[name_len - 1] == b' ' || line[name_len - 1] == b'\t') {
        name_len -= 1;
    }
    if name_len == 0 {
        return -1;
    }
    let mut vs = colon + 1;
    while vs < line.len() && (line[vs] == b' ' || line[vs] == b'\t') {
        vs += 1;
    }
    if vs >= line.len() {
        return -1;
    }
    let name = &line[..name_len];
    let value = &line[vs..];
    let f = f();
    if header_is(name, b"Call-ID", b'i') {
        s.add_string(f.call_id, value);
    } else if header_is(name, b"From", b'f') {
        s.add_string(f.from, value);
        extract_user(s, value);
    } else if header_is(name, b"To", b't') {
        s.add_string(f.to, value);
        extract_user(s, value);
    } else if header_is(name, b"User-Agent", 0) {
        s.add_string(f.user_agent, value);
    } else if header_is(name, b"Via", b'v') {
        s.add_string(f.via, value);
    } else if header_is(name, b"Contact", b'm') {
        s.add_string(f.contact, value);
    } else if header_is(name, b"Authorization", 0) {
        if let Some(p) = memcasestr(value, b"username=\"") {
            let u = &value[p + 10..];
            if let Some(q) = u.iter().position(|&c| c == b'"') {
                s.add_string(f.user, &u[..q]);
            }
        }
    } else if header_is(name, b"Content-Length", b'l') {
        return atoin(value);
    }
    -1
}

fn is_method(m: &[u8]) -> bool {
    matches!(
        m,
        b"ACK" | b"BYE" | b"CANCEL" | b"INVITE" | b"INFO" | b"MESSAGE" | b"NOTIFY" | b"OPTIONS" | b"PRACK" | b"PUBLISH" | b"REGISTER" | b"REFER" | b"SUBSCRIBE" | b"UPDATE"
    )
}

fn parse_request(s: &mut Session, line: &[u8]) {
    let Some(end) = line.iter().take(20).position(|&c| c == b' ') else { return };
    if end == 0 || !is_method(&line[..end]) {
        return;
    }
    if line.len() < end + 10 {
        return;
    }
    if memstr(line, b"SIP/2.0").is_none() {
        return;
    }
    s.add_string(f().method, &line[..end]);
}

fn parse_response(s: &mut Session, line: &[u8]) {
    if line.len() < 12 || &line[..8] != b"SIP/2.0 " {
        return;
    }
    let code = atoin(&line[8..]);
    if (100..700).contains(&code) {
        s.add_int(f().status_code, code);
    }
}

/// `sip_process`: returns the Content-Length (0 when absent).
fn process(s: &mut Session, d: &[u8]) -> i32 {
    let mut off = 0;
    let mut first = true;
    let mut cl = 0;
    while off < d.len() && (d[off] == b'\r' || d[off] == b'\n') {
        off += 1;
    }
    while off < d.len() {
        let Some((ll, consumed)) = find_line(&d[off..]) else { break };
        if ll == 0 {
            break;
        }
        let line = &d[off..off + ll];
        if first {
            first = false;
            if ll >= 7 && &line[..7] == b"SIP/2.0" {
                parse_response(s, line);
            } else {
                parse_request(s, line);
            }
        } else {
            let c = parse_header(s, line);
            if c >= 0 {
                cl = c;
            }
        }
        off += consumed;
    }
    cl
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SipUdp;

impl Parser for SipUdp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        process(s, d);
        ParserRc::Continue
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SipTcp {
    pb: ParserBuf,
}

impl Parser for SipTcp {
    fn parse(&mut self, s: &mut Session, d: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, d) {
            s.add_tag("sip:headers-too-long");
            return ParserRc::Unregister;
        }
        let mut messages = 0;
        while pb.len(which) > 4 {
            let buf = pb.data(which);
            let skip = buf.iter().take_while(|&&c| c == b'\r' || c == b'\n').count();
            if skip > 0 {
                pb.del(which, skip);
                continue;
            }
            let end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
            let Some(end) = end else {
                if pb.len(which) >= pb.buf_max {
                    s.add_tag("sip:headers-too-long");
                    return ParserRc::Unregister;
                }
                break;
            };
            let cl = process(s, &buf[..end]);
            messages += 1;
            pb.del(which, end);
            if cl > 0 {
                pb.skip(which, cl as usize);
            }
        }
        if messages > 0 || pb.skipping[which] > 0 {
            pb.version = 0;
        } else {
            pb.version = pb.version.wrapping_add(1);
            if pb.version > 200 {
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }
}

/// The classifier's SIP/2.0 check: anywhere in the first 200 bytes, or (Arkime 7) on the
/// request/status line after any leading CRLF keepalives.
fn has_sip20(d: &[u8]) -> bool {
    let w = &d[..d.len().min(200)];
    if !crate::config::arkime7() {
        return memstr(w, b"SIP/2.0").is_some();
    }
    let mut st = 0;
    while st + 2 <= w.len() && w[st] == b'\r' && w[st + 1] == b'\n' {
        st += 2;
    }
    let w = &w[st..];
    match (memstr(w, b"SIP/2.0"), memstr(w, b"\r\n")) {
        (None, _) => false,
        (Some(a), Some(c)) => c >= a,
        (Some(_), None) => true,
    }
}

fn classify_udp(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("sip") || d.len() < 12 || !has_sip20(d) {
        return;
    }
    s.add_protocol("sip");
    s.register_parser("sip", Box::new(SipUdp));
}

fn classify_tcp(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("sip") || d.len() < 12 || !has_sip20(d) {
        return;
    }
    s.add_protocol("sip");
    s.register_parser("sip", Box::new(SipTcp { pb: ParserBuf::default() }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<SipUdp>();
    crate::spill::register_parser::<SipTcp>();
    let d = |c: &mut ParserInit, kind: &str, exp: &str, fr: &str, help: &str, t: FieldType| c.fields.define("sip", kind, exp, fr, exp, help, t, flags::CNT);
    let method = d(c, "termfield", "sip.method", "Method", "SIP method (INVITE, BYE, REGISTER, etc.)", FieldType::StrGHash);
    let status_code = d(c, "integer", "sip.statuscode", "Status Code", "SIP response status codes", FieldType::IntGHash);
    let call_id = d(c, "termfield", "sip.callid", "Call ID", "SIP Call-ID header", FieldType::StrGHash);
    let from = d(c, "termfield", "sip.from", "From", "SIP From header", FieldType::StrGHash);
    let to = d(c, "termfield", "sip.to", "To", "SIP To header", FieldType::StrGHash);
    let user_agent =
        c.fields.define("sip", "termfield", "sip.user-agent", "User-Agent", "sip.useragent", "SIP User-Agent header", FieldType::StrGHash, flags::CNT);
    let via = d(c, "termfield", "sip.via", "Via", "SIP Via headers", FieldType::StrGHash);
    let contact = d(c, "termfield", "sip.contact", "Contact", "SIP Contact header", FieldType::StrGHash);
    // category: user
    let user = d(c, "termfield", "sip.user", "User", "SIP user from URI or auth", FieldType::StrGHash);
    let _ = FIELDS.set(F { method, status_code, call_id, from, to, user_agent, via, contact, user });

    // dev7: any request line, the classify functions verify SIP/2.0
    let v7: &[&[u8]] = &[
        b"SIP/2.0", b"INVITE ", b"ACK ", b"BYE ", b"CANCEL ", b"OPTIONS ", b"REGISTER ", b"PRACK ", b"SUBSCRIBE ", b"NOTIFY ", b"PUBLISH ", b"INFO ",
        b"REFER ", b"MESSAGE ", b"UPDATE ", b"\r\n",
    ];
    let v6: &[&[u8]] = &[b"SIP/2.0", b"INVITE sip:", b"REGISTER sip:", b"OPTIONS sip:", b"NOTIFY sip:", b"\r\n"];
    let list = if c.cfg.arkime7 { v7 } else { v6 };
    for m in list {
        c.udp("sip", "", 0, m, classify_udp);
    }
    for m in list {
        c.tcp("sip", "", 0, m, classify_tcp);
    }
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    const INVITE: &[u8] = b"INVITE sip:bob@biloxi.com SIP/2.0\r\nVia: SIP/2.0/UDP pc33.atlanta.com\r\nFrom: Alice <sip:alice@atlanta.com>;tag=1928301774\r\nTo: Bob <sip:bob@biloxi.com>\r\ni: a84b4c76e66710\r\nContact: <sip:alice@pc33.atlanta.com>\r\nUser-Agent: test/1.0\r\nAuthorization: Digest username=\"alice\", realm=\"x\"\r\nContent-Length: 4\r\n\r\nbody";

    #[test]
    fn udp_invite() {
        let mut s = session_with(17, 5060, 5060);
        super::classify_udp(&mut s, INVITE, 0, "");
        s.process_data(INVITE, 0);
        let r = b"SIP/2.0 200 OK\r\nCall-ID: a84b4c76e66710\r\n\r\n";
        s.process_data(r, 1);
        assert_eq!(strs(&s, "sip.method"), ["INVITE"]);
        assert_eq!(ints(&s, "sip.statuscode"), [200]);
        assert_eq!(strs(&s, "sip.user"), ["alice", "bob"]);
        assert_eq!(strs(&s, "sip.callid"), ["a84b4c76e66710"]);
        assert_eq!(strs(&s, "sip.user-agent"), ["test/1.0"]);
    }

    #[test]
    fn tcp_split_and_body() {
        let mut s = session_with(6, 40000, 5060);
        super::classify_tcp(&mut s, INVITE, 0, "");
        let mut two = INVITE.to_vec();
        two.extend_from_slice(b"\r\nBYE sip:bob@biloxi.com SIP/2.0\r\nCall-ID: zz\r\n\r\n");
        for ch in two.chunks(7) {
            s.process_data(ch, 0);
        }
        assert_eq!(strs(&s, "sip.method"), ["INVITE", "BYE"]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(INVITE, || session_with(17, 5060, 5060), super::classify_udp);
        fuzz_classifier_seed(INVITE, || session_with(6, 40000, 5060), super::classify_tcp);
    }

    #[test]
    fn helpers() {
        assert_eq!(super::atoin(b"  42abc"), 42);
        assert_eq!(super::atoin(b"-7"), -7);
        assert_eq!(super::memcasestr(b"xxSIP:a", b"sip:"), Some(2));
    }
}
