//! SMTP (parsers/smtp.c): commands, headers (`email.*`), MIME parts, base64 attachment
//! md5/sha256 + magic, AUTH LOGIN/PLAIN/NTLM users, STARTTLS hand-off to the TCP classifiers.
//!
//! The per-byte state machine is a literal port; `line` behaves like a glib GString whose C-string
//! view stops at the first NUL.

use std::collections::HashMap;
use std::sync::OnceLock;

use md5::{Digest, Md5};
use sha2::Sha256;

use super::util::glib::{atof, atoin, cstr, inet_aton, is_space as c_isspace};
use super::util::gstr::{B64State, base64_decode_step_state as base64_decode_step, convert_to_utf8, utf8_ok as utf8_validate};
use super::util::{magic, ntlm};
use super::{ParserInit, ParserRc};
use crate::field::{self, flags, FieldId, FieldType};
use crate::session::Session;

const SMTP_MAX_LINE_LEN: usize = 10000;
const SMTP_MAX_BOUNDARIES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hdr {
    Field(FieldId),
    Received,
}

struct Fields {
    id: FieldId,
    ip: FieldId,
    host: FieldId,
    src: FieldId,
    dst: FieldId,
    hh: FieldId,
    sub: FieldId,
    ct: FieldId,
    md5: FieldId,
    sha256: FieldId,
    fname: FieldId,
    magic: FieldId,
    header: FieldId,
    header_value: FieldId,
    hello: FieldId,
    /// Arkime 7 (dev7 smtp.c): email.reply and the reply-to field (NONE in the Arkime 6 profile).
    reply: FieldId,
    reply_to: FieldId,
    headers: HashMap<Vec<u8>, Hdr>,
    ip_headers: Vec<Vec<u8>>,
    parse_all: bool,
    sha: bool,
}
static F: OnceLock<Fields> = OnceLock::new();
fn f() -> &'static Fields {
    F.get().expect("smtp fields")
}

// states
const CMD: u8 = 0;
const CMD_RETURN: u8 = 1;
const AUTHLOGIN: u8 = 2;
const AUTHLOGIN_RETURN: u8 = 3;
const AUTHPLAIN: u8 = 4;
const AUTHPLAIN_RETURN: u8 = 5;
const DATA_HEADER: u8 = 6;
const DATA_HEADER_RETURN: u8 = 7;
const DATA_HEADER_DONE: u8 = 8;
const DATA: u8 = 9;
const DATA_RETURN: u8 = 10;
const IGNORE: u8 = 11;
const TLS_OK: u8 = 12;
const TLS_OK_RETURN: u8 = 13;
const TLS: u8 = 14;
const MIME: u8 = 15;
const MIME_RETURN: u8 = 16;
const MIME_DONE: u8 = 17;
const MIME_DATA: u8 = 18;
const MIME_DATA_RETURN: u8 = 19;

#[derive(Clone)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Smtp {
    boundaries: Vec<Vec<u8>>,
    state: [u8; 2],
    need_status: [bool; 2],
    line: [Vec<u8>; 2],
    b64: [B64State; 2],
    bdat_remaining: [u32; 2],
    #[serde(with = "crate::spill::with::hash2")]
    md5: [Md5; 2],
    #[serde(with = "crate::spill::with::hash2")]
    sha256: [Sha256; 2],
    base64_decode: u8,
    first_in_content: u8,
    seen_headers: u8,
    in_bdat: u8,
    in_ntlm_auth: bool,
}



/// strncasecmp(a, b, n) == 0 where b is a literal of length n without NULs.
fn starts_ci(a: &[u8], lit: &[u8]) -> bool {
    let a = cstr(a);
    a.len() >= lit.len() && a[..lit.len()].eq_ignore_ascii_case(lit)
}

/// `smtp_remove_matching` on a C string; returns the extracted slice.
fn remove_matching(s: &[u8], start: u8, stop: u8) -> &[u8] {
    let s = cstr(s);
    let mut i = 0;
    while i < s.len() && c_isspace(s[i]) {
        i += 1;
    }
    if i < s.len() && s[i] == start {
        i += 1;
    }
    let b = i;
    while i < s.len() && s[i] != stop {
        i += 1;
    }
    &s[b..i]
}

/// `smtp_parse_param_value`
fn parse_param_value(s: &[u8]) -> &[u8] {
    let s = cstr(s);
    let mut i = 0;
    while i < s.len() && c_isspace(s[i]) {
        i += 1;
    }
    if i < s.len() && s[i] == b'"' {
        i += 1;
        let b = i;
        while i < s.len() && s[i] != b'"' {
            i += 1;
        }
        return &s[b..i];
    }
    let b = i;
    while i < s.len() && s[i] != b';' && !c_isspace(s[i]) {
        i += 1;
    }
    &s[b..i]
}

/// `arkime_memcasestr` (needle is lower case)
fn memcasestr_pos(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len()).find(|&p| hay[p..p + needle.len()].iter().zip(needle).all(|(a, b)| a.to_ascii_lowercase() == *b))
}


/// glibc `atoi` (= (int)strtol(s, NULL, 10)) on a C string.
fn atoi(s: &[u8]) -> i32 {
    let s = cstr(s);
    let mut i = 0;
    while i < s.len() && c_isspace(s[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut v: i64 = 0;
    let mut over = false;
    while i < s.len() && s[i].is_ascii_digit() {
        match v.checked_mul(10).and_then(|x| x.checked_add((s[i] - b'0') as i64)) {
            Some(x) => v = x,
            None => over = true,
        }
        i += 1;
    }
    let v = if over {
        if neg { i64::MIN } else { i64::MAX }
    } else if neg {
        -v
    } else {
        v
    };
    v as i32
}

/// `g_base64_decode_inplace` writing over `buf` (up to its first NUL); returns the decoded length.
fn base64_decode_inplace(buf: &mut [u8]) -> usize {
    let (d, n) = super::util::glib::base64_decode_inplace(buf);
    buf[..n].copy_from_slice(&d[..n]);
    n
}

/// `arkime_field_ip_add_str`: inet_aton for dotted strings, inet_pton for IPv6.
pub(crate) fn add_ip_str(s: &mut Session, id: FieldId, ip: &[u8]) {
    let ip = cstr(ip);
    if ip.contains(&b'.') {
        if let Some(a) = inet_aton(ip) {
            match std::str::from_utf8(ip) {
                Ok(t) if crate::session::parse_inet_aton(t).is_some() => {
                    s.add_ip_str(id, t);
                }
                _ => {
                    s.add_ip4(id, a);
                }
            }
        }
    } else if let Ok(t) = std::str::from_utf8(ip) {
        s.add_ip_str(id, t);
    }
}

/// `smtp_email_add_value`
fn add_value(s: &mut Session, id: FieldId, v: &[u8]) {
    let mut v = v;
    while !v.is_empty() && c_isspace(v[0]) {
        v = &v[1..];
    }
    let Some(info) = field::registry().info(id) else { return };
    match info.ftype {
        FieldType::Int | FieldType::IntArray | FieldType::IntArrayUnique | FieldType::IntHash | FieldType::IntGHash => {
            s.add_int(id, atoin(v));
        }
        FieldType::Float | FieldType::FloatArray | FieldType::FloatGHash => {
            let t = &v[..v.len().min(31)];
            s.add_float(id, atof(t) as f32);
        }
        FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash => {
            s.add_string(id, v);
        }
        FieldType::Ip | FieldType::IpGHash => {
            for part in cstr(v).split(|&c| c == b',') {
                add_ip_str(s, id, part);
            }
        }
        FieldType::Object => {}
    }
}


/// `smtp_quoteable_decode_inplace` on a C string; returns the decoded bytes.
fn quoteable_decode(s: &[u8]) -> Vec<u8> {
    let s = cstr(s);
    let g = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'=' => {
                if g(i + 1) != 0 && g(i + 2) != 0 && g(i + 1) != b'\n' {
                    out.push(hex_to_char(g(i + 1), g(i + 2)));
                    i += 2;
                } else {
                    break;
                }
            }
            b'_' => out.push(b' '),
            b'?' => {
                if g(i + 1) == b'=' {
                    break;
                }
                out.push(b'?');
            }
            c => out.push(c),
        }
        i += 1;
    }
    out
}

/// `arkime_hex_to_char[a][b]`: hex digit values, 0 for non-hex characters.
fn hex_to_char(a: u8, b: u8) -> u8 {
    fn v(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    }
    (v(a) << 4) | v(b)
}

/// `smtp_gformat`
fn gformat(fmt: &[u8]) -> Vec<u8> {
    if fmt.eq_ignore_ascii_case(b"ks_c_5601-1987") {
        return b"CP949".to_vec();
    }
    if fmt.eq_ignore_ascii_case(b"windows-1251") {
        return b"CP1251".to_vec();
    }
    if fmt.eq_ignore_ascii_case(b"windows-1252") {
        return b"CP1252".to_vec();
    }
    fmt.to_vec()
}

fn convert(input: &[u8], fmt: &[u8]) -> Option<Vec<u8>> {
    let cs = std::str::from_utf8(fmt).ok()?;
    convert_to_utf8(input, cs)
}

/// `smtp_email_add_encoded`: RFC 2047 decoding. `string` is a C string of `string.len()` bytes;
/// the decode works on a private copy that is modified in place like the C code, and the fallback
/// paths add that (possibly modified) copy.
fn add_encoded(s: &mut Session, pos: FieldId, string: &[u8]) {
    let mut buf = string.to_vec();
    buf.push(0);
    let end = string.len();
    let mut output: Vec<u8> = Vec::new();
    const OUT_MAX: usize = 0xfff;
    let export = |output: &mut Vec<u8>, b: &[u8]| {
        let room = OUT_MAX - output.len();
        output.extend_from_slice(&b[..b.len().min(room)]);
    };
    let fallback = |s: &mut Session, buf: &[u8]| {
        s.add_string(pos, &buf[..end]);
    };
    let mut str_ = 0usize;
    while str_ < end {
        let startq = memchr::memmem::find(cstr(&buf[str_..]), b"=?").map(|x| x + str_);
        if startq != Some(str_) {
            let mut extra = 0;
            let sq = match startq {
                None => end,
                Some(q) => {
                    if str_ + 1 == q && buf[str_] == b' ' {
                        extra = 1;
                    }
                    q
                }
            };
            // glib converts the slice [str+extra, startquestion)
            let (a, b) = (str_ + extra, sq);
            let seg = if a <= b { &buf[a..b] } else { &buf[b..b] };
            match convert(seg, b"CP1252") {
                Some(o) => export(&mut output, &o),
                None => {
                    fallback(s, &buf);
                    return;
                }
            }
            str_ = sq;
            continue;
        }
        // encoded token: "=?charset?e?text?="
        let question = memchr::memchr(b'?', cstr(&buf[str_ + 2..])).map(|x| x + str_ + 2);
        let Some(question) = question.filter(|&q| cstr(&buf[q..]).len() >= 5) else {
            fallback(s, &buf);
            return;
        };
        let Some(endq) = memchr::memmem::find(cstr(&buf[question + 3..]), b"?=").map(|x| x + question + 3) else {
            fallback(s, &buf);
            return;
        };
        let enc = buf[question + 1];
        if question + 3 == endq {
            // empty encoded text
        } else if enc == b'B' || enc == b'b' {
            buf[question] = 0;
            buf[endq] = 0;
            let olen = if buf[question + 3] != 0 && buf[question + 4] != 0 {
                base64_decode_inplace(&mut buf[question + 3..])
            } else {
                0
            };
            let fmt = gformat(cstr(&buf[str_ + 2..]));
            if fmt.eq_ignore_ascii_case(b"utf-8") {
                let d = buf[question + 3..question + 3 + olen].to_vec();
                export(&mut output, &d);
            } else {
                match convert(&buf[question + 3..question + 3 + olen], &fmt) {
                    Some(o) => export(&mut output, &o),
                    None => {
                        fallback(s, &buf);
                        return;
                    }
                }
            }
        } else if enc == b'Q' || enc == b'q' {
            buf[question] = 0;
            let decoded = if buf[question + 3] != 0 && buf[question + 4] != 0 {
                let d = quoteable_decode(&buf[question + 3..]);
                // in place: the decoded bytes overwrite the start and are NUL terminated
                let n = d.len();
                buf[question + 3..question + 3 + n].copy_from_slice(&d);
                buf[question + 3 + n] = 0;
                d
            } else {
                Vec::new()
            };
            let fmt = gformat(cstr(&buf[str_ + 2..]));
            if fmt.eq_ignore_ascii_case(b"utf-8") {
                export(&mut output, &decoded);
            } else {
                match convert(&decoded, &fmt) {
                    Some(o) => export(&mut output, &o),
                    None => {
                        fallback(s, &buf);
                        return;
                    }
                }
            }
        } else {
            fallback(s, &buf);
            return;
        }
        str_ = endq + 2;
    }
    if !utf8_validate(&output) {
        s.add_string(pos, b"Error Decoding");
        return;
    }
    s.add_string(pos, &output);
}

/// `smtp_parse_email_addresses`
fn parse_email_addresses(s: &mut Session, field: FieldId, d: &[u8]) {
    let end = d.len();
    let mut i = 0;
    while i < end {
        while i < end && c_isspace(d[i]) {
            i += 1;
        }
        let mut start = i;
        if i < end && d[i] == b'"' {
            i += 1;
            while i < end && d[i] != b'"' {
                i += 1;
            }
            i += 1;
            while i < end && c_isspace(d[i]) {
                i += 1;
            }
            start = i;
        }
        while i < end && d[i] != b'<' && d[i] != b',' {
            i += 1;
        }
        if i < end && d[i] == b'<' {
            i += 1;
            start = i;
            while i < end && d[i] != b'>' {
                i += 1;
            }
        }
        let st = start.min(end);
        let en = i.min(end).max(st);
        s.add_string_lower(field, &d[st..en]);
        while i < end && d[i] != b',' {
            i += 1;
        }
        if i < end && d[i] == b',' {
            i += 1;
        }
    }
}

/// `smtp_parse_email_received` (modifies `d` like the C code: NULs at ']').
fn parse_email_received(s: &mut Session, d: &mut [u8]) {
    let (ipf, hostf) = (f().ip, f().host);
    let end = d.len();
    let mut i = 0usize;
    let at = |d: &[u8], i: usize| d.get(i).copied().unwrap_or(0);
    while i < end {
        if end - i > 10 {
            if &d[i..i + 5] == b"from " && (i == 0 || d[i - 1] != b'-') {
                i += 5;
                while i < end && c_isspace(d[i]) {
                    i += 1;
                }
                if at(d, i) == b'[' {
                    i += 1;
                    let ipstart = i;
                    while i < end && d[i] != b']' {
                        i += 1;
                    }
                    if i < end {
                        d[i] = 0;
                    }
                    i += 1;
                    let ip = cstr(&d[ipstart.min(end)..]).to_vec();
                    add_ip_str(s, ipf, &ip);
                    continue;
                }
                let mut from = i;
                while i < end && d[i] != b' ' && d[i] != b')' {
                    if d[i] == b'@' {
                        from = i + 1;
                    }
                    i += 1;
                }
                let v = d[from.min(i)..i].to_vec();
                s.add_string_lower(hostf, &v);
            } else if &d[i..i + 3] == b"by " {
                i += 3;
                while i < end && c_isspace(d[i]) {
                    i += 1;
                }
                let mut from = i;
                while i < end && d[i] != b' ' && d[i] != b')' {
                    if d[i] == b'@' {
                        from = i + 1;
                    }
                    i += 1;
                }
                let v = d[from.min(i)..i].to_vec();
                s.add_string_lower(hostf, &v);
            }
        }
        if at(d, i) == b'[' {
            i += 1;
            let ipstart = i;
            while i < end && d[i] != b']' {
                i += 1;
            }
            if i < end {
                d[i] = 0;
            }
            let ip = cstr(&d[ipstart.min(end)..]).to_vec();
            add_ip_str(s, ipf, &ip);
        }
        i += 1;
    }
}

/// AUTH PLAIN payload: authzid NUL authcid NUL passwd -> authcid
fn auth_plain_user(s: &mut Session, b: &[u8], out_len: usize) {
    let out_len = out_len.min(b.len());
    let base = &b[..out_len];
    if let Some(n1) = memchr::memchr(0, base) {
        let user = &base[n1 + 1..];
        if let Some(n2) = memchr::memchr(0, user) {
            s.add_string_lower(field::registry().user, &user[..n2]);
        }
    }
}

impl Smtp {
    fn new() -> Smtp {
        Smtp {
            boundaries: Vec::new(),
            state: [CMD; 2],
            need_status: [false; 2],
            line: [Vec::with_capacity(100), Vec::with_capacity(100)],
            b64: [B64State::default(); 2],
            bdat_remaining: [0; 2],
            md5: [Md5::new(), Md5::new()],
            sha256: [Sha256::new(), Sha256::new()],
            base64_decode: 0,
            first_in_content: 0,
            seen_headers: 0,
            in_bdat: 0,
            in_ntlm_auth: false,
        }
    }

    fn add_boundary(&mut self, line: &[u8], s_off: usize) {
        let rest = &line[s_off.min(line.len())..];
        if let Some(b) = memcasestr_pos(rest, b"boundary=")
            && self.boundaries.len() < SMTP_MAX_BOUNDARIES
        {
            let v = parse_param_value(&rest[b + 9..]).to_vec();
            self.boundaries.push(v);
        }
    }

    /// Returns Some(rc) to leave the parser.
    fn cmd_return(&mut self, s: &mut Session, w: usize, data: &[u8], di: usize) -> (bool, Option<ParserRc>) {
        let fl = f();
        let user = field::registry().user;
        let line = self.line[w].clone();
        let len = line.len();
        let byte = data[di];
        let g = |i: usize| line.get(i).copied().unwrap_or(0);
        if self.in_ntlm_auth {
            let mut b: &[u8] = &line;
            if b.len() > 4 && &b[..4] == b"334 " {
                b = &b[4..];
            }
            if ntlm::decode_base64(s, b) {
                self.state[w] = CMD;
                self.line[w].clear();
                return (byte != b'\n', None);
            }
        }
        let o = (w + 1) % 2;
        if self.need_status[o] {
            self.need_status[o] = false;
            s.add_tag(&format!("smtp:statuscode:{}", atoi(&line)));
            if fl.reply != FieldId::NONE && !line.is_empty() {
                s.add_string(fl.reply, &line[..line.len().min(200)]);
            }
        } else if starts_ci(&line, b"MAIL FROM:") {
            self.state[w] = CMD;
            s.add_string_lower(fl.src, remove_matching(&line[10..], b'<', b'>'));
        } else if starts_ci(&line, b"RCPT TO:") {
            self.state[w] = CMD;
            s.add_string_lower(fl.dst, remove_matching(&line[8..], b'<', b'>'));
        } else if starts_ci(&line, b"DATA") {
            self.state[w] = DATA_HEADER;
            self.seen_headers |= 1 << w;
        } else if starts_ci(&line, b"BDAT") && len > 5 && (line[4] == b' ' || line[4] == b'\t') {
            let n = atoin(&line[5..]);
            if !(0..=(1 << 30)).contains(&n) {
                s.add_tag("smtp:bad-bdat");
                return (false, Some(ParserRc::Unregister));
            }
            self.in_bdat |= 1 << w;
            self.bdat_remaining[w] = n as u32 + 1;
            if self.seen_headers & (1 << w) != 0 {
                self.state[w] = DATA;
            } else {
                self.seen_headers |= 1 << w;
                self.state[w] = DATA_HEADER;
            }
        } else if starts_ci(&line, b"AUTH LOGIN") {
            s.add_tag("smtp:authlogin");
            if len > 11 {
                let mut out_len = 0;
                let mut l = self.line[w].clone();
                l.push(0);
                if g(11) != 0 && g(12) != 0 {
                    out_len = base64_decode_inplace(&mut l[11..]);
                }
                if out_len > 0 {
                    s.add_string_lower(user, &l[11..11 + out_len]);
                }
                self.state[w] = CMD;
            } else {
                self.state[w] = AUTHLOGIN;
            }
        } else if starts_ci(&line, b"AUTH PLAIN") {
            s.add_tag("smtp:authplain");
            if len > 11 {
                let mut out_len = 0;
                let mut l = self.line[w].clone();
                l.push(0);
                if g(11) != 0 && g(12) != 0 {
                    out_len = base64_decode_inplace(&mut l[11..]);
                }
                auth_plain_user(s, &l[11..], out_len);
                self.state[w] = CMD;
            } else {
                self.state[w] = AUTHPLAIN;
            }
        } else if starts_ci(&line, b"AUTH NTLM") {
            s.add_tag("smtp:authntlm");
            self.in_ntlm_auth = true;
            if len > 10 {
                ntlm::decode_base64(s, &line[10..]);
            }
            self.state[w] = CMD;
        } else if starts_ci(&line, b"STARTTLS") {
            s.add_tag("smtp:starttls");
            self.state[w] = TLS;
            self.state[o] = TLS_OK;
            return (false, Some(ParserRc::Continue));
        } else if starts_ci(&line, b"HELO ") || starts_ci(&line, b"EHLO ") {
            s.add_string_lower(fl.hello, cstr(&line[5..]));
            s.rm_protocol("ftp");
            self.state[w] = CMD;
        } else {
            self.state[w] = CMD;
        }
        self.line[w].clear();
        (byte != b'\n', None)
    }

    fn header_done(&mut self, s: &mut Session, w: usize) {
        let fl = f();
        let mut line = self.line[w].clone();
        let len = line.len();
        let Some(colon) = memchr::memchr(b':', cstr(&line)) else {
            self.line[w].clear();
            return;
        };
        let lower = line[..colon].to_ascii_lowercase();
        let hdr = fl.headers.get(&lower).copied();
        s.add_string(fl.hh, &lower);
        let mut consumed = false;
        let g = |l: &[u8], i: usize| l.get(i).copied().unwrap_or(0);
        if let Some(h) = hdr {
            let cpos = colon + 1;
            match h {
                Hdr::Field(id) if id == fl.sub => {
                    if g(&line, 8) != b' ' {
                        s.add_tag("smtp:missing-subject-space");
                        add_encoded(s, fl.sub, cstr(&line[8.min(len)..]));
                    } else {
                        add_encoded(s, fl.sub, cstr(&line[9.min(len)..]));
                    }
                }
                Hdr::Field(id) if id == fl.dst => parse_email_addresses(s, fl.dst, &line[cpos..]),
                Hdr::Field(id) if id == fl.src => parse_email_addresses(s, fl.src, &line[cpos..]),
                Hdr::Field(id) if id == fl.reply_to && id != FieldId::NONE => parse_email_addresses(s, fl.reply_to, &line[cpos..]),
                Hdr::Field(id) if id == fl.id => {
                    let v = remove_matching(&line[cpos..], b'<', b'>').to_vec();
                    s.add_string(fl.id, &v);
                }
                Hdr::Received => parse_email_received(s, &mut line[cpos..]),
                Hdr::Field(id) if id == fl.ct => {
                    let mut so = 13.min(len);
                    while so < len && c_isspace(line[so]) {
                        so += 1;
                    }
                    s.add_string(fl.ct, cstr(&line[so..]));
                    self.add_boundary(&line, so);
                }
                Hdr::Field(id) => add_value(s, id, &line[cpos..]),
            }
            consumed = true;
        }
        if !consumed {
            for h in &fl.ip_headers {
                if lower.eq_ignore_ascii_case(h) {
                    let off = (h.len() + 1).min(len);
                    let ip = remove_matching(&line[off..], b'[', b']').to_vec();
                    add_ip_str(s, fl.ip, &ip);
                    consumed = true;
                }
            }
        }
        if fl.parse_all && !consumed {
            s.add_string(fl.header, &lower);
            add_value(s, fl.header_value, &line[colon + 1..]);
        }
        self.line[w].clear();
    }

    fn mime_done(&mut self, s: &mut Session, w: usize) {
        let fl = f();
        let line = self.line[w].clone();
        let len = line.len();
        if starts_ci(&line, b"content-type:") {
            let mut so = 13;
            while so < len && c_isspace(line[so]) {
                so += 1;
            }
            self.add_boundary(&line, so);
        } else if starts_ci(&line, b"content-disposition:") {
            let mut so = 20;
            while so < len && c_isspace(line[so]) {
                so += 1;
            }
            if let Some(fname) = memcasestr_pos(&line[so..], b"filename=") {
                let m = remove_matching(&line[so + fname + 9..], b'"', b'"').to_vec();
                add_encoded(s, fl.fname, &m);
            }
        } else if starts_ci(&line, b"content-transfer-encoding:") && memcasestr_pos(&line[26..], b"base64").is_some() {
            self.base64_decode |= 1 << w;
        }
        self.line[w].clear();
    }

    fn data_return(&mut self, s: &mut Session, w: usize) {
        let fl = f();
        let bit = 1u8 << w;
        let line = &self.line[w];
        if self.in_bdat & bit == 0 && cstr(line) == b"." {
            self.need_status[w] = true;
            self.state[w] = CMD;
        } else {
            let mut found = false;
            if line.len() >= 2 && line[0] == b'-' && line[1] == b'-' {
                found = self.boundaries.iter().any(|b| line.len() >= b.len() + 2 && &line[2..2 + b.len()] == b.as_slice());
            }
            if found {
                if self.base64_decode & bit != 0 {
                    let md5 = std::mem::replace(&mut self.md5[w], Md5::new()).finalize();
                    let hex: String = md5.iter().map(|b| format!("{b:02x}")).collect();
                    s.add_str(fl.md5, &hex);
                    if fl.sha {
                        let sha = self.sha256[w].clone().finalize();
                        let hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
                        s.add_str(fl.sha256, &hex);
                    }
                }
                self.first_in_content |= bit;
                self.base64_decode &= !bit;
                self.b64[w] = B64State::default();
                self.md5[w] = Md5::new();
                self.sha256[w] = Sha256::new();
                self.state[w] = MIME;
            } else if self.state[w] == MIME_DATA_RETURN {
                if self.base64_decode & bit != 0 && 20000 > line.len() {
                    let mut buf = Vec::with_capacity(line.len());
                    base64_decode_step(line, &mut buf, &mut self.b64[w]);
                    self.md5[w].update(&buf);
                    if fl.sha {
                        self.sha256[w].update(&buf);
                    }
                    if self.first_in_content & bit != 0 {
                        self.first_in_content &= !bit;
                        magic::magic(s, fl.magic, &buf);
                    }
                }
                self.state[w] = MIME_DATA;
            } else {
                self.state[w] = DATA;
            }
        }
        self.line[w].clear();
    }
}

impl super::Parser for Smtp {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let w = which & 1;
        let mut di = 0usize;
        while di < data.len() {
            let c = data[di];
            // `true` = re-process this byte (C `continue`), `false` = consume it (C `break`)
            let again: bool = match self.state[w] {
                AUTHPLAIN | AUTHLOGIN | CMD => {
                    if c == b'\r' {
                        self.state[w] += 1;
                    } else {
                        self.line[w].push(c);
                    }
                    false
                }
                CMD_RETURN => {
                    let (again, rc) = self.cmd_return(s, w, data, di);
                    if let Some(rc) = rc {
                        return rc;
                    }
                    again
                }
                AUTHLOGIN_RETURN => {
                    let mut l = std::mem::take(&mut self.line[w]);
                    l.push(0);
                    let mut out_len = 0;
                    if l[0] != 0 && l.get(1).copied().unwrap_or(0) != 0 {
                        out_len = base64_decode_inplace(&mut l);
                    }
                    if out_len > 0 {
                        s.add_string_lower(field::registry().user, &l[..out_len]);
                    }
                    self.state[w] = CMD;
                    false
                }
                AUTHPLAIN_RETURN => {
                    let mut l = std::mem::take(&mut self.line[w]);
                    l.push(0);
                    let mut out_len = 0;
                    if l[0] != 0 && l.get(1).copied().unwrap_or(0) != 0 {
                        out_len = base64_decode_inplace(&mut l);
                    }
                    auth_plain_user(s, &l, out_len);
                    self.state[w] = CMD;
                    false
                }
                DATA_HEADER => {
                    if c == b'\r' {
                        self.state[w] = DATA_HEADER_RETURN;
                    } else {
                        self.line[w].push(c);
                    }
                    false
                }
                DATA_HEADER_RETURN => {
                    let l = cstr(&self.line[w]);
                    if self.in_bdat & (1 << w) == 0 && l == b"." {
                        self.need_status[w] = true;
                        self.state[w] = CMD;
                    } else if l.is_empty() {
                        self.state[w] = DATA;
                    } else {
                        self.state[w] = DATA_HEADER_DONE;
                    }
                    c != b'\n'
                }
                DATA_HEADER_DONE => {
                    self.state[w] = DATA_HEADER;
                    if c == b' ' || c == b'\t' {
                        self.line[w].push(b' ');
                        false
                    } else {
                        let had_colon = memchr::memchr(b':', cstr(&self.line[w])).is_some();
                        self.header_done(s, w);
                        had_colon && c != b'\n'
                    }
                }
                MIME_DATA | DATA => {
                    if c == b'\r' {
                        self.state[w] += 1;
                    } else {
                        self.line[w].push(c);
                    }
                    false
                }
                MIME_DATA_RETURN | DATA_RETURN => {
                    self.data_return(s, w);
                    c != b'\n'
                }
                IGNORE => return ParserRc::Continue,
                TLS_OK => {
                    if c == b'\r' {
                        self.state[w] = TLS_OK_RETURN;
                    } else {
                        self.line[w].push(c);
                    }
                    false
                }
                TLS_OK_RETURN => {
                    self.state[w] = TLS;
                    c != b'\n'
                }
                TLS => {
                    let rest = &data[di..];
                    if rest.len() > 5 && &rest[..5] == b"EHLO " {
                        self.line[w].clear();
                        self.state[w] = CMD;
                        self.state[(w + 1) % 2] = CMD_RETURN;
                        true
                    } else {
                        self.state[w] = IGNORE;
                        super::classify_tcp(s, rest, which);
                        return ParserRc::Unregister;
                    }
                }
                MIME => {
                    if c == b'\r' {
                        self.state[w] = MIME_RETURN;
                    } else {
                        self.line[w].push(c);
                    }
                    false
                }
                MIME_RETURN => {
                    let l = cstr(&self.line[w]);
                    if l.is_empty() {
                        self.state[w] = MIME_DATA;
                    } else if self.in_bdat & (1 << w) == 0 && l == b"." {
                        self.need_status[w] = true;
                        self.state[w] = CMD;
                    } else {
                        self.state[w] = MIME_DONE;
                    }
                    c != b'\n'
                }
                MIME_DONE => {
                    self.state[w] = MIME;
                    if c == b' ' || c == b'\t' {
                        self.line[w].push(c);
                        false
                    } else {
                        self.mime_done(s, w);
                        c != b'\n'
                    }
                }
                _ => return ParserRc::Continue,
            };
            if again {
                continue;
            }
            if self.line[w].len() > SMTP_MAX_LINE_LEN {
                s.add_tag("smtp:line-too-long");
                return ParserRc::Unregister;
            }
            di += 1;
            if self.in_bdat & (1 << w) != 0 {
                self.bdat_remaining[w] = self.bdat_remaining[w].wrapping_sub(1);
                if self.bdat_remaining[w] == 0 {
                    self.state[w] = CMD;
                    self.in_bdat &= !(1 << w);
                }
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 5 {
        return;
    }
    if &d[..5] == b"HELO "
        || &d[..5] == b"EHLO "
        || ((&d[..4] == b"220 " || &d[..4] == b"220-") && super::g_strstr_len(d, b"SMTP").is_some())
    {
        if s.has_protocol("smtp") {
            return;
        }
        s.add_protocol("smtp");
        s.register_parser("smtp", Box::new(Smtp::new()));
    }
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Smtp>();
    magic::init(c.cfg);
    use FieldType::*;
    use flags::*;
    let r = &mut *c.fields;
    let host = r.define("email", "lotermfield", "host.email", "Email Hostname", "email.host", "Email hostnames", StrHash, CNT);
    r.define("email", "lotextfield", "host.email.tokens", "Hostname Tokens", "email.hostTokens", "Email Hostname Tokens", StrHash, FAKE);
    let ua = r.define("email", "termfield", "email.x-mailer", "X-Mailer Header", "email.useragent", "Email X-Mailer header", StrHash, CNT);
    let src = r.define("email", "lotermfield", "email.src", "Sender", "email.src", "Email from address", StrHash, CNT);
    let dst = r.define("email", "lotermfield", "email.dst", "Receiver", "email.dst", "Email to address", StrHash, CNT);
    let sub = r.define("email", "termfield", "email.subject", "Subject", "email.subject", "Email subject header", StrHash, CNT | FORCE_UTF8);
    let id = r.define("email", "termfield", "email.message-id", "Id", "email.id", "Email Message-Id header", StrHash, CNT);
    let ct = r.define("email", "termfield", "email.content-type", "Content-Type", "email.contentType", "Email content-type header", StrHash, CNT);
    let mv = r.define("email", "termfield", "email.mime-version", "Mime-Version", "email.mimeVersion", "Email Mime-Version header", StrHash, CNT);
    let fname = r.define("email", "termfield", "email.fn", "Filenames", "email.filename", "Email attachment filenames", StrHash, CNT | FORCE_UTF8);
    let md5 = r.define("email", "termfield", "email.md5", "Attach MD5s", "email.md5", "Email attachment MD5s", StrHash, CNT);
    let sha = c.cfg.raw.boolean("supportSha256", false);
    let sha256 = if sha {
        r.define("email", "termfield", "email.sha256", "Attach SHA256s", "email.sha256", "Email attachment SHA256s", StrHash, CNT)
    } else {
        FieldId::NONE
    };
    r.define("email", "termfield", "email.file-content-type", "Attach Content-Type", "email.fileContentType", "Email attachment content types", StrHash, CNT);
    let ip = r.define("email", "ip", "ip.email", "IP", "email.ip", "Email IP address", IpGHash, CNT | IPPRE);
    let hh = r.define("email", "lotermfield", "email.has-header", "Header", "email.header", "Email has the header set", StrHash, CNT);
    let header = r.define("email", "termfield", "email.has-header.name", "Header Field", "email.headerField", "Email has the header field set", StrArray, NODB);
    let header_value = r.define("email", "termfield", "email.has-header.value", "Header Value", "email.headerValue", "Email has the header value", StrArray, CNT);
    let magic = r.define("email", "termfield", "email.bodymagic", "Body Magic", "email.bodyMagic", "The content type of body determined by libfile/magic", StrHash, CNT);
    let hello = r.define("email", "lotermfield", "email.smtp-hello", "SMTP Hello", "email.smtpHello", "SMTP HELO/EHLO", StrHash, CNT);

    let mut headers = HashMap::new();
    for (h, v) in [
        ("cc", Hdr::Field(dst)),
        ("to", Hdr::Field(dst)),
        ("from", Hdr::Field(src)),
        ("message-id", Hdr::Field(id)),
        ("content-type", Hdr::Field(ct)),
        ("subject", Hdr::Field(sub)),
        ("x-mailer", Hdr::Field(ua)),
        ("user-agent", Hdr::Field(ua)),
        ("mime-version", Hdr::Field(mv)),
        ("received", Hdr::Received),
    ] {
        headers.insert(h.as_bytes().to_vec(), v);
    }
    // arkime_config_load_header("headers-email", ...): `name=type:...;count:...` entries
    for key in c.cfg.raw.section_keys("headers-email") {
        let lower = key.to_ascii_lowercase();
        if headers.contains_key(lower.as_bytes()) {
            continue;
        }
        let val = c.cfg.raw.section_str("headers-email", &key).unwrap_or_default();
        let (mut ftype, mut fl) = (StrHash, 0u32);
        let mut kind = "termfield";
        for part in val.split(';') {
            match part.trim() {
                "type:integer" => {
                    ftype = IntHash;
                    kind = "integer";
                }
                "type:ip" => {
                    ftype = IpGHash;
                    kind = "ip";
                }
                "type:float" => {
                    ftype = FloatGHash;
                    kind = "float";
                }
                "count:true" => fl |= CNT,
                "unique:false" => {
                    ftype = match ftype {
                        IntHash => IntArray,
                        FloatGHash => FloatArray,
                        IpGHash => IpGHash,
                        _ => StrArray,
                    }
                }
                _ => {}
            }
        }
        let exp = format!("email.{lower}");
        let db = format!("email.header-{lower}");
        let fid = r.define("email", kind, &exp, &exp, &db, &format!("Email header {lower}"), ftype, fl);
        headers.insert(lower.into_bytes(), Hdr::Field(fid));
    }
    // dev7: built in after the config so an existing [headers-email] definition keeps its field
    let (mut reply, mut reply_to) = (FieldId::NONE, FieldId::NONE);
    if c.cfg.arkime7 {
        reply = r.define("email", "termfield", "email.reply", "Server Reply", "email.reply", "SMTP server reply lines to MAIL, RCPT and DATA", StrHash, CNT);
        if !headers.contains_key(&b"date"[..]) {
            let d = r.define("email", "termfield", "email.date", "Date", "email.date", "Email Date header", StrHash, CNT);
            headers.insert(b"date".to_vec(), Hdr::Field(d));
        }
        if !headers.contains_key(&b"reply-to"[..]) {
            reply_to = r.define("email", "lotermfield", "email.reply-to", "Reply-To", "email.replyTo", "Email Reply-To address", StrHash, CNT);
            headers.insert(b"reply-to".to_vec(), Hdr::Field(reply_to));
        }
        if !headers.contains_key(&b"in-reply-to"[..]) {
            let d = r.define("email", "termfield", "email.in-reply-to", "In-Reply-To", "email.inReplyTo", "Email In-Reply-To header", StrHash, CNT);
            headers.insert(b"in-reply-to".to_vec(), Hdr::Field(d));
        }
    }
    let ip_headers = c
        .cfg
        .raw
        .str_list("smtpIpHeaders", None)
        .unwrap_or_default()
        .into_iter()
        .map(|h| {
            let mut l = h.to_ascii_lowercase().into_bytes();
            if l.last() == Some(&b':') {
                l.pop();
            }
            l
        })
        .collect();
    let parse_all = c.cfg.raw.boolean("parseSMTPHeaderAll", false);

    c.tcp("smtp", "", 0, b"HELO", classify);
    c.tcp("smtp", "", 0, b"EHLO", classify);
    c.tcp("smtp", "", 0, b"220 ", classify);
    c.tcp("smtp", "", 0, b"220-", classify);

    let _ = F.set(Fields {
        id,
        ip,
        host,
        src,
        dst,
        hh,
        sub,
        ct,
        md5,
        sha256,
        fname,
        magic,
        header,
        header_value,
        hello,
        reply,
        reply_to,
        headers,
        ip_headers,
        parse_all,
        sha,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::parsers::util::testutil;
    use crate::parsers::Parser;

    #[test]
    fn corpus() {
        testutil::assert_pcap("smtp-zip", &["\"bodyMagic\":[\"application/zip\"]", "\"md5\":[\"40be8f5100e9beabab293c9d7bacaff0\"]"]);
        testutil::assert_pcap("smtp-subject-gb2312-b", &["\"subject\":"]);
    }

    #[test]
    fn crafted_and_fuzz() {
        let client: &[u8] = b"EHLO me.example\r\nMAIL FROM:<A@B.com>\r\nRCPT TO:<c@d.com>\r\nDATA\r\nSubject: =?utf-8?B?aGk=?=\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Transfer-Encoding: base64\r\n\r\nUEsDBAoAAAAAAA==\r\n--XX--\r\n.\r\nQUIT\r\n";
        let mut s = testutil::session();
        classify(&mut s, client, 0, "");
        assert!(s.has_protocol("smtp"));
        s.process_data(b"220 x SMTP\r\n", 1);
        s.process_data(client, 0);
        assert!(s.has_string(f().src, b"a@b.com"));
        assert!(s.has_string(f().sub, b"hi"));
        assert!(s.has_string(f().magic, b"application/zip"));
        testutil::fuzz_seed(client, |s, d| {
            let mut p = Smtp::new();
            let _ = p.parse(s, d, 0);
            let _ = p.parse(s, d, 1);
            add_encoded(s, f().sub, d);
        });
    }

    #[test]
    fn helpers() {
        assert_eq!(remove_matching(b"  <a@b>", b'<', b'>'), b"a@b");
        assert_eq!(parse_param_value(b"\"xyz\"; q"), b"xyz");
        assert_eq!(parse_param_value(b"abc; q"), b"abc");
        assert_eq!(atoi(b"250 ok"), 250);
        assert_eq!(atoin(b" -12x"), -12);
        assert_eq!(quoteable_decode(b"a=41_b?="), b"aA b");
        assert_eq!(memcasestr_pos(b"xxBoUndary=1", b"boundary="), Some(2));
    }
}
