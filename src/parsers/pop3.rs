//! POP3 (parsers/pop3.c): USER name and SASL AUTH NTLM blobs.

use super::util::glib::{is_space as c_isspace, memcasestr};
use super::util::ntlm;
use super::{ParserInit, ParserRc};
use crate::field;
use crate::session::Session;

const MAX_LINE: usize = 16384;

#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Pop3 {
    line: [Vec<u8>; 2],
    server_which: usize,
    in_ntlm_auth: bool,
    ntlm_count: u8,
    done: bool,
}

fn ci(a: &[u8], lit: &[u8]) -> bool {
    a.len() >= lit.len() && a[..lit.len()].eq_ignore_ascii_case(lit)
}

impl Pop3 {
    fn process_line(&mut self, s: &mut Session, line: &[u8], which: usize) {
        let len = line.len();
        if which != self.server_which && len >= 9 && ci(line, b"AUTH NTLM") {
            s.add_tag("pop3:authntlm");
            self.in_ntlm_auth = true;
            if len > 10 && line[9] == b' ' && ntlm::decode_base64(s, &line[10..]) {
                self.ntlm_count = self.ntlm_count.wrapping_add(1);
            }
            return;
        }
        if self.in_ntlm_auth {
            let mut b = line;
            if which == self.server_which && b.len() > 2 && b[0] == b'+' && b[1] == b' ' {
                b = &b[2..];
            }
            if ntlm::decode_base64(s, b) {
                self.ntlm_count = self.ntlm_count.wrapping_add(1);
                if self.ntlm_count >= 3 {
                    self.done = true;
                }
                return;
            }
        }
        if which != self.server_which && len > 5 && ci(line, b"USER ") {
            let mut u = &line[5..];
            while !u.is_empty() && c_isspace(u[0]) {
                u = &u[1..];
            }
            while !u.is_empty() && c_isspace(u[u.len() - 1]) {
                u = &u[..u.len() - 1];
            }
            if !u.is_empty() {
                s.add_string_lower(field::registry().user, u);
            }
            self.done = true;
        }
    }
}

impl super::Parser for Pop3 {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let w = which & 1;
        let mut d = data;
        while !d.is_empty() {
            let Some(nl) = memchr::memchr(b'\n', d) else {
                if self.line[w].len() + d.len() > MAX_LINE {
                    s.add_tag("pop3:line-too-long");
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
                    s.add_tag("pop3:line-too-long");
                    return ParserRc::Unregister;
                }
                let mut l = std::mem::take(&mut self.line[w]);
                l.extend_from_slice(&d[..ll]);
                self.process_line(s, &l, w);
                l.clear();
                self.line[w] = l;
            } else {
                self.process_line(s, &d[..ll], w);
            }
            d = &d[nl + 1..];
            if self.done {
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if s.has_protocol("pop3") || d.len() < 8 || &d[..4] != b"+OK " || !memcasestr(&d[4..], b"pop") {
        return;
    }
    s.add_protocol("pop3");
    s.register_parser("pop3", Box::new(Pop3 { server_which: which, ..Default::default() }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Pop3>();
    c.tcp("pop3", "", 0, b"+OK ", classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;
    use crate::parsers::Parser;

    #[test]
    fn corpus() {
        testutil::assert_pcap("pop3-tag", &["\"pop3\""]);
    }

    #[test]
    fn crafted_and_fuzz() {
        let mut s = testutil::session();
        classify(&mut s, b"+OK POP3 ready\r\n", 1, "");
        assert!(s.has_protocol("pop3"));
        s.process_data(b"USER  Bob \r\n", 0);
        assert!(s.has_string(field::registry().user, b"bob"));
        testutil::fuzz_seed(b"AUTH NTLM TlRMTVNTUAABAAAA\r\nUSER x\r\n", |s, d| {
            let mut p = Pop3 { server_which: 1, ..Default::default() };
            let _ = p.parse(s, d, 0);
            let _ = p.parse(s, d, 1);
        });
    }
}
