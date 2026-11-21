//! IRC (parsers/irc.c): NICK and JOIN from the client direction.

use std::sync::OnceLock;

use super::{memstr, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

static F: OnceLock<(FieldId, FieldId)> = OnceLock::new();

#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Irc {
    state: u32,
}

/// Value after "JOIN " / "NICK ": up to ' ', '\r' or '\n'.
fn word(d: &[u8], i: &mut usize) -> (usize, usize) {
    let start = *i;
    while *i < d.len() && !matches!(d[*i], b' ' | b'\r' | b'\n') {
        *i += 1;
    }
    (start, *i)
}

impl super::Parser for Irc {
    fn parse(&mut self, s: &mut Session, d: &[u8], which: usize) -> ParserRc {
        if which == 1 {
            return ParserRc::Continue;
        }
        let (nick, chan) = *F.get().expect("irc fields");
        let mut i = 0usize;
        while i < d.len() {
            if self.state & 1 != 0 {
                match memchr::memchr(b'\n', &d[i..]) {
                    Some(p) => {
                        self.state &= !1;
                        i += p + 1;
                        while i < d.len() && d[i] == 0 {
                            i += 1;
                        }
                    }
                    None => return ParserRc::Continue,
                }
            }
            if d.len() - i > 6 && &d[i..i + 5] == b"JOIN " {
                i += 5;
                let (a, b) = word(d, &mut i);
                if a != b {
                    s.add_string(chan, &d[a..b]);
                }
            }
            if d.len() - i > 6 && &d[i..i + 5] == b"NICK " {
                i += 5;
                let (a, b) = word(d, &mut i);
                if a != b {
                    s.add_string(nick, &d[a..b]);
                }
            }
            if i < d.len() {
                self.state |= 1;
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 8 {
        return;
    }
    if d[0] == b':' && memstr(d, b" NOTICE ").is_none() {
        return;
    }
    if d[0] == b'U' && memstr(d, b"\nNICK ").is_none() && memstr(d, b" +iw ").is_none() {
        return;
    }
    if s.has_protocol("irc") {
        return;
    }
    s.add_protocol("irc");
    s.register_parser("irc", Box::new(Irc::default()));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Irc>();
    use FieldType::*;
    use flags::*;
    let nick = c.fields.define("irc", "termfield", "irc.nick", "Nickname", "irc.nick", "Nicknames set", StrGHash, CNT);
    let chan = c.fields.define("irc", "termfield", "irc.channel", "Channel", "irc.channel", "Channels joined", StrGHash, CNT);
    c.tcp("irc", "", 0, b":", classify);
    c.tcp("irc", "", 0, b"NOTICE AUTH", classify);
    c.tcp("irc", "", 0, b"NICK ", classify);
    c.tcp("irc", "", 0, b"USER ", classify);
    c.tcp("irc", "", 0, b"CAP REQ ", classify);
    let _ = F.set((nick, chan));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;
    use crate::parsers::Parser;

    #[test]
    fn corpus() {
        testutil::assert_pcap("irc", &["\"irc\":{"]);
    }

    #[test]
    fn crafted_and_fuzz() {
        let mut s = testutil::session();
        let d = b"NICK bob\r\nUSER bob 0 * :Bob\r\nJOIN #rust\r\n";
        classify(&mut s, d, 0, "");
        assert!(s.has_protocol("irc"));
        s.process_data(d, 0);
        let (nick, chan) = *F.get().unwrap();
        assert!(s.has_string(nick, b"bob"));
        assert!(s.has_string(chan, b"#rust"));
        testutil::fuzz_seed(d, |s, d| {
            let mut p = Irc::default();
            let _ = p.parse(s, d, 0);
            let _ = p.parse(s, d, 0);
        });
    }
}
