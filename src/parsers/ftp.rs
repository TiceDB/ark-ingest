//! FTP (parsers/ftp.c): user, commands, filenames, response codes, banner.

use std::sync::OnceLock;

use super::{g_strstr_len, ParserInit, ParserRc};
use crate::field::{self, flags, FieldId, FieldType};
use crate::session::Session;

const FTP_LINE_MAX: usize = 4096;

struct Fields {
    command: FieldId,
    filename: FieldId,
    response_code: FieldId,
    banner: FieldId,
    /// Arkime 7: ftp.responseMsg (NONE in the Arkime 6 profile).
    response_msg: FieldId,
}
static F: OnceLock<Fields> = OnceLock::new();
fn f() -> &'static Fields {
    F.get().expect("ftp fields")
}

#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Ftp {
    line: [Vec<u8>; 2],
    server_which: usize,
    saw_banner: bool,
    saw_command: bool,
}

/// `arkime_field_free_one`
fn free_one(s: &mut Session, id: FieldId) {
    s.clear_field(id);
}

impl Ftp {
    /// Returns true when the session turns out to be SMTP.
    fn client_line(&mut self, s: &mut Session, line: &[u8]) -> bool {
        let mut line = line;
        while !line.is_empty() && (line[0] == b' ' || line[0] == b'\t') {
            line = &line[1..];
        }
        let len = line.len();
        if len < 3 {
            return false;
        }
        let space = memchr::memchr(b' ', line);
        let cmd_len = space.unwrap_or(len);
        if !(3..=8).contains(&cmd_len) {
            return false;
        }
        if !line[..cmd_len].iter().all(|c| c.is_ascii_alphabetic()) {
            return false;
        }
        let cmd = line[..cmd_len].to_ascii_uppercase();
        let cmd = cmd.as_slice();
        if !self.saw_command && (cmd == b"HELO" || cmd == b"EHLO" || cmd == b"LHLO") {
            return true;
        }
        self.saw_command = true;
        let mut arg: &[u8] = match space {
            Some(sp) => &line[sp + 1..],
            None => &[],
        };
        while !arg.is_empty() && (arg[0] == b' ' || arg[0] == b'\t') {
            arg = &arg[1..];
        }
        while !arg.is_empty() && matches!(arg[arg.len() - 1], b'\r' | b' ' | b'\t') {
            arg = &arg[..arg.len() - 1];
        }
        s.add_string(f().command, cmd);
        if arg.is_empty() {
            return false;
        }
        match cmd {
            b"USER" => {
                s.add_string_lower(field::registry().user, arg);
            }
            b"PASS" => s.add_tag("ftp:password"),
            b"RETR" | b"STOR" | b"STOU" | b"APPE" | b"DELE" | b"RNFR" | b"RNTO" | b"MKD" | b"RMD" | b"SIZE" | b"MDTM" => {
                s.add_string(f().filename, arg);
            }
            _ => {}
        }
        false
    }

    fn server_line(&mut self, s: &mut Session, line: &[u8]) {
        let len = line.len();
        if len < 4 || !line[..3].iter().all(|c| c.is_ascii_digit()) {
            return;
        }
        let code = (line[0] - b'0') as i32 * 100 + (line[1] - b'0') as i32 * 10 + (line[2] - b'0') as i32;
        s.add_int(f().response_code, code);
        // dev7: final reply text, skipping the per transfer 150/226 chatter
        if f().response_msg != FieldId::NONE && line[3] == b' ' && len > 4 && code != 150 && code != 226 {
            s.add_string(f().response_msg, &line[..len.min(128)]);
        }
        if !self.saw_banner && code == 220 {
            let mut m = &line[4..];
            while !m.is_empty() && matches!(m[0], b'-' | b' ' | b'\t') {
                m = &m[1..];
            }
            while !m.is_empty() && matches!(m[m.len() - 1], b'\r' | b' ' | b'\t' | b'-') {
                m = &m[..m.len() - 1];
            }
            if !m.is_empty() {
                s.add_string(f().banner, m);
                self.saw_banner = true;
            }
        }
    }
}

impl super::Parser for Ftp {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let w = which & 1;
        let is_server = w == self.server_which;
        let mut d = data;
        while !d.is_empty() {
            let Some(nl) = memchr::memchr(b'\n', d) else {
                if self.line[w].len() + d.len() > FTP_LINE_MAX {
                    self.line[w].clear();
                    return ParserRc::Unregister;
                }
                self.line[w].extend_from_slice(d);
                return ParserRc::Continue;
            };
            if self.line[w].len() + nl > FTP_LINE_MAX {
                self.line[w].clear();
                return ParserRc::Unregister;
            }
            let mut buf = std::mem::take(&mut self.line[w]);
            buf.extend_from_slice(&d[..nl]);
            let mut ll = buf.len();
            if ll > 0 && buf[ll - 1] == b'\r' {
                ll -= 1;
            }
            if ll > 0 {
                if is_server {
                    self.server_line(s, &buf[..ll]);
                } else if self.client_line(s, &buf[..ll]) {
                    let fl = f();
                    free_one(s, fl.banner);
                    free_one(s, fl.command);
                    free_one(s, fl.filename);
                    free_one(s, fl.response_code);
                    s.rm_protocol("ftp");
                    return ParserRc::Unregister;
                }
            }
            buf.clear();
            self.line[w] = buf;
            d = &d[nl + 1..];
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if s.has_protocol("ftp")
        || g_strstr_len(d, b"LMTP").is_some()
        || g_strstr_len(d, b"SMTP").is_some()
        || g_strstr_len(d, b" TLS").is_some()
    {
        return;
    }
    s.add_protocol("ftp");
    s.register_parser("ftp", Box::new(Ftp { server_which: which, ..Default::default() }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ftp>();
    use FieldType::*;
    use flags::*;
    let r = &mut *c.fields;
    let command = r.define("ftp", "uptermfield", "ftp.command", "Command", "ftp.command", "FTP command", StrHash, CNT);
    let filename = r.define(
        "ftp",
        "termfield",
        "ftp.filename",
        "Filename",
        "ftp.filename",
        "FTP filename argument (RETR/STOR/DELE/RNFR/RNTO/MKD/RMD/SIZE/MDTM)",
        StrHash,
        CNT,
    );
    let response_code = r.define("ftp", "integer", "ftp.responseCode", "Response Code", "ftp.responseCode", "FTP response code", IntGHash, CNT);
    let banner = r.define("ftp", "termfield", "ftp.banner", "Banner", "ftp.banner", "FTP server welcome banner", StrHash, CNT);
    c.tcp("ftp", "", 0, b"220 ", classify);
    c.tcp("ftp", "", 0, b"220-", classify);
    let response_msg = if c.cfg.arkime7 {
        c.fields.define("ftp", "termfield", "ftp.responseMsg", "Response Message", "ftp.responseMsg", "FTP server reply lines", StrHash, CNT)
    } else {
        FieldId::NONE
    };
    let _ = F.set(Fields { command, filename, response_code, banner, response_msg });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;
    use crate::parsers::Parser;

    #[test]
    fn corpus() {
        testutil::assert_pcap("ftp", &["\"ftp\":{"]);
    }

    #[test]
    fn crafted_and_fuzz() {
        let mut s = testutil::session();
        classify(&mut s, b"220 Welcome FTP\r\n", 1, "");
        assert!(s.has_protocol("ftp"));
        s.process_data(b"220 Welcome FTP\r\n", 1);
        s.process_data(b"USER Anon\r\nRETR a.txt\r\n", 0);
        assert!(s.has_string(field::registry().user, b"anon"));
        assert!(s.has_string(f().filename, b"a.txt"));
        assert!(s.has_string(f().banner, b"Welcome FTP"));
        testutil::fuzz_seed(b"USER x\r\n220-hi\r\n", |s, d| {
            let mut p = Ftp { server_which: 1, ..Default::default() };
            let _ = p.parse(s, d, 0);
            let _ = p.parse(s, d, 1);
        });
    }
}
