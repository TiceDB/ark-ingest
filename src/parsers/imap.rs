//! IMAP (parsers/imap.c): FETCH header addresses/subject, SELECT/EXAMINE folders, AUTHENTICATE NTLM.

use std::sync::OnceLock;

use super::util::glib::{is_space as c_isspace, memcasestr};
use super::util::ntlm;
use super::{ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct Fields {
    src: FieldId,
    dst: FieldId,
    subject: FieldId,
    folder: FieldId,
    /// Arkime 7: email.id from the Message-ID header (NONE in the Arkime 6 profile).
    id: FieldId,
}
static F: OnceLock<Fields> = OnceLock::new();
fn f() -> &'static Fields {
    F.get().expect("imap fields")
}

const MAX_LINE: usize = 16384;

#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Imap {
    line: [Vec<u8>; 2],
    server_which: usize,
    in_fetch: bool,
    in_headers: bool,
    in_ntlm_auth: bool,
}

/// strncasecmp(a, lit, n) == 0 (a is bounded by the line length)
fn ci(a: &[u8], lit: &[u8]) -> bool {
    a.len() >= lit.len() && a[..lit.len()].eq_ignore_ascii_case(lit)
}

fn parse_email_address(s: &mut Session, field: FieldId, d: &[u8]) {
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
        while i < end && d[i] != b'<' && d[i] != b',' && d[i] != b'\r' && d[i] != b'\n' {
            i += 1;
        }
        if i < end && d[i] == b'<' {
            i += 1;
            start = i;
            while i < end && d[i] != b'>' {
                i += 1;
            }
        }
        if i > start {
            s.add_string_lower(field, &d[start..i.min(end)]);
        }
        while i < end && d[i] != b',' && d[i] != b'\r' && d[i] != b'\n' {
            i += 1;
        }
        if i < end {
            i += 1;
        }
    }
}

fn parse_header_line(s: &mut Session, line: &[u8]) {
    let len = line.len();
    if len < 3 {
        return;
    }
    let fl = f();
    if len > 5 && ci(line, b"From:") {
        parse_email_address(s, fl.src, &line[5..]);
    } else if len > 3 && (ci(line, b"To:") || ci(line, b"Cc:")) {
        parse_email_address(s, fl.dst, &line[3..]);
    } else if len > 8 && ci(line, b"Subject:") {
        let mut i = 8;
        while i < len && c_isspace(line[i]) {
            i += 1;
        }
        s.add_string(fl.subject, &line[i..]);
    } else if fl.id != FieldId::NONE && len > 11 && ci(line, b"Message-ID:") {
        // dev7: stored without the angle brackets like smtp
        let (mut a, mut e) = (11, len);
        while a < e && (c_isspace(line[a]) || line[a] == b'<') {
            a += 1;
        }
        while e > a && (c_isspace(line[e - 1]) || line[e - 1] == b'>') {
            e -= 1;
        }
        if e > a {
            s.add_string(fl.id, &line[a..e]);
        }
    }
}

fn skip_cmd(line: &[u8]) -> usize {
    let mut i = 0;
    while i < line.len() && !c_isspace(line[i]) {
        i += 1;
    }
    while i < line.len() && c_isspace(line[i]) {
        i += 1;
    }
    i
}

impl Imap {
    fn process_line(&mut self, s: &mut Session, line: &[u8], which: usize) {
        let len = line.len();
        if which != self.server_which && len > 16 {
            let c = skip_cmd(line);
            if len - c >= 17 && ci(&line[c..], b"AUTHENTICATE NTLM") {
                self.in_ntlm_auth = true;
                let rest = c + 17;
                if rest < len && line[rest] == b' ' {
                    ntlm::decode_base64(s, &line[rest + 1..]);
                }
                return;
            }
        }
        if self.in_ntlm_auth {
            let mut b = line;
            if which == self.server_which && b.len() > 2 && b[0] == b'+' && b[1] == b' ' {
                b = &b[2..];
            }
            if ntlm::decode_base64(s, b) {
                return;
            }
        }
        if which == self.server_which {
            if len > 6 && line[0] == b'*' && line[1] == b' ' {
                if memcasestr(line, b"fetch") {
                    self.in_fetch = true;
                    self.in_headers = true;
                }
            } else if self.in_fetch && len > 0 && line[0] == b')' {
                self.in_fetch = false;
                self.in_headers = false;
            } else if self.in_fetch && self.in_headers {
                if len == 0 {
                    self.in_headers = false;
                } else {
                    parse_header_line(s, line);
                }
            }
        } else if len > 7 {
            let c = skip_cmd(line);
            let cmd = &line[c..];
            if ci(cmd, b"SELECT ") || ci(cmd, b"EXAMINE ") {
                let mut fo = c + if ci(cmd, b"SELECT") { 7 } else { 8 };
                while fo < len && c_isspace(line[fo]) {
                    fo += 1;
                }
                let mut fe = len;
                if fo < len && line[fo] == b'"' {
                    fo += 1;
                    fe = memchr::memchr(b'"', &line[fo..]).map(|x| x + fo).unwrap_or(len);
                } else {
                    while fe > fo && c_isspace(line[fe - 1]) {
                        fe -= 1;
                    }
                }
                if fe > fo {
                    s.add_string(f().folder, &line[fo..fe]);
                }
            }
        }
    }
}

impl super::Parser for Imap {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let w = which & 1;
        let mut d = data;
        while !d.is_empty() {
            let Some(nl) = memchr::memchr(b'\n', d) else {
                if self.line[w].len() + d.len() > MAX_LINE {
                    s.add_tag("imap:line-too-long");
                    return ParserRc::Unregister;
                }
                self.line[w].extend_from_slice(d);
                return ParserRc::Continue;
            };
            let mut ll = nl;
            if ll > 0 && d[ll - 1] == b'\r' {
                ll -= 1;
            }
            if !self.line[w].is_empty() {
                if self.line[w].len() + ll > MAX_LINE {
                    s.add_tag("imap:line-too-long");
                    return ParserRc::Unregister;
                }
                let mut l = std::mem::take(&mut self.line[w]);
                l.extend_from_slice(&d[..ll]);
                let mut flen = l.len();
                if flen > 0 && l[flen - 1] == b'\r' {
                    flen -= 1;
                }
                self.process_line(s, &l[..flen], w);
                l.clear();
                self.line[w] = l;
            } else {
                self.process_line(s, &d[..ll], w);
            }
            d = &d[nl + 1..];
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if s.has_protocol("imap") || d.len() < 10 || &d[..5] != b"* OK " || !memcasestr(&d[5..], b"imap") {
        return;
    }
    s.add_protocol("imap");
    s.register_parser("imap", Box::new(Imap { server_which: which, ..Default::default() }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Imap>();
    use FieldType::*;
    use flags::*;
    let r = &mut *c.fields;
    let src = r.define("email", "lotermfield", "email.src", "Sender", "email.src", "Email from address", StrHash, CNT);
    let dst = r.define("email", "lotermfield", "email.dst", "Receiver", "email.dst", "Email to address", StrHash, CNT);
    let subject = r.define("email", "termfield", "email.subject", "Subject", "email.subject", "Email subject header", StrHash, CNT | FORCE_UTF8);
    let folder = r.define("email", "termfield", "email.folder", "Folder", "email.folder", "Email folder/mailbox name", StrHash, CNT);
    let id = if c.cfg.arkime7 {
        r.define("email", "termfield", "email.message-id", "Id", "email.id", "Email Message-Id header", StrHash, CNT)
    } else {
        FieldId::NONE
    };
    c.tcp("imap", "", 0, b"* OK ", classify);
    let _ = F.set(Fields { src, dst, subject, folder, id });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;
    use crate::parsers::Parser;

    #[test]
    fn corpus() {
        testutil::assert_pcap("imap", &["\"folder\":[\"INBOX\"]"]);
    }

    #[test]
    fn crafted_and_fuzz() {
        let mut s = testutil::session();
        classify(&mut s, b"* OK IMAP4rev1 ready\r\n", 1, "");
        assert!(s.has_protocol("imap"));
        s.process_data(b"a1 SELECT \"Sent\"\r\n", 0);
        s.process_data(b"* 1 FETCH (BODY[HEADER] {10}\r\nFrom: \"x\" <X@y.com>\r\nSubject: hello\r\n\r\n)\r\n", 1);
        assert!(s.has_string(f().folder, b"Sent"));
        assert!(s.has_string(f().src, b"x@y.com"));
        assert!(s.has_string(f().subject, b"hello"));
        testutil::fuzz_seed(b"* 1 FETCH x\r\nFrom: a@b\r\n", |s, d| {
            let mut p = Imap::default();
            let _ = p.parse(s, d, 0);
            let _ = p.parse(s, d, 1);
            classify(s, d, 0, "");
        });
    }
}
