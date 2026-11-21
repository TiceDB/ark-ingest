//! Port of parsers/mysql.c: server greeting version + client login user, TLS hand-off.

use std::sync::OnceLock;

use super::{classify_tcp, ParserInit, Parser, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

static FIELDS: OnceLock<(FieldId, FieldId)> = OnceLock::new();

/// C `isprint` (C locale)
fn isprint(c: u8) -> bool {
    (0x20..0x7f).contains(&c)
}

/// `Info_t`
#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Mysql {
    version: Option<Vec<u8>>,
    ssl: bool,
}

impl Parser for Mysql {
    /// `mysql_parser`
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if which != 0 {
            return ParserRc::Continue;
        }
        if self.ssl {
            classify_tcp(s, data, which);
            return ParserRc::Unregister;
        }
        let len = data.len();
        if (len < 35 && len != 8) || data[1] != 0 || data[2] != 0 || data[3] > 2 {
            return ParserRc::Unregister;
        }
        let mysql_len = data[0] as usize | ((data[1] as usize) << 8) | ((data[2] as usize) << 16);
        if mysql_len < 32 || 4 + mysql_len > len {
            return ParserRc::Unregister;
        }
        let end = 4 + mysql_len;
        let mut p = 36;
        while p < end {
            if data[p] == 0 {
                break;
            }
            if !isprint(data[p]) {
                return ParserRc::Unregister;
            }
            p += 1;
        }
        s.add_protocol("mysql");
        let (user, version) = *FIELDS.get().expect("mysql fields");
        if let Some(v) = self.version.take() {
            s.add_string(version, &v);
        }
        if p > 36 {
            s.add_string_lower(user, &data[36..p]);
        }
        if data[5] & 0x08 != 0 {
            self.ssl = true;
            ParserRc::Continue
        } else {
            ParserRc::Unregister
        }
    }
}

fn classify(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if which != 1 || s.has_protocol("mysql") {
        return;
    }
    let mut p = 5;
    while p < d.len() {
        if d[p] == 0 {
            break;
        }
        if !isprint(d[p]) {
            return;
        }
        p += 1;
    }
    if p >= d.len() || p == 5 {
        return;
    }
    s.register_parser("mysql", Box::new(Mysql { version: Some(d[5..p].to_vec()), ssl: false }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Mysql>();
    c.tcp("mysql", "", 1, b"\x00\x00\x00\x0a", classify);
    let r = &mut *c.fields;
    let user = r.define("mysql", "lotermfield", "mysql.user", "User", "mysql.user", "MySQL user name", Str, LINKED_SESSIONS);
    let version = r.define("mysql", "termfield", "mysql.ver", "Version", "mysql.version", "MySQL server version string", Str, LINKED_SESSIONS);
    let _ = FIELDS.set((user, version));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("mysql-allow", &["\"mysql\":{"]);
    }

    #[test]
    fn login_and_fuzz() {
        let greet = b"\x4a\x00\x00\x00\x0a5.7.1\x00\x01\x02";
        let mut login = vec![0u8; 36];
        login[0] = 40;
        login[3] = 1;
        login.extend_from_slice(b"Root\x00\x00\x00\x00");
        let mut s = testutil::session();
        classify(&mut s, greet, 1, "");
        s.process_data(&login, 0);
        let (user, version) = *FIELDS.get().unwrap();
        assert!(s.has_protocol("mysql"));
        assert!(s.has_string(user, b"root"));
        assert!(s.has_string(version, b"5.7.1"));
        testutil::fuzz_seed(&login, |s, d| {
            if d.len() >= 5 {
                classify(s, d, 1, "");
            }
            let mut m = Mysql { version: Some(b"x".to_vec()), ssl: false };
            if d.len() >= 4 {
                m.parse(s, d, 0);
            }
        });
    }
}
