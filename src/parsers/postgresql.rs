//! Port of parsers/postgresql.c: StartupMessage user / database / application_name.

use std::sync::OnceLock;

use super::util::asn1::Bsb;
use super::{ParserInit, Parser, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

static FIELDS: OnceLock<(FieldId, FieldId, FieldId)> = OnceLock::new();

const SSL_REQUEST: &[u8] = b"\x00\x00\x00\x08\x04\xd2\x16\x2f";

/// `Info_t`
#[derive(Clone, Copy)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Postgresql {
    which: usize,
}

fn strnlen(b: &[u8]) -> usize {
    memchr::memchr(0, b).unwrap_or(b.len())
}

impl Parser for Postgresql {
    /// `postgresql_parser`
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if which != self.which {
            return ParserRc::Continue;
        }
        if data == SSL_REQUEST {
            s.add_protocol("postgresql");
            return ParserRc::Continue;
        }
        let Some(plen) = Bsb::new(data).u32() else { return ParserRc::Unregister };
        let plen = plen as i32;
        if plen > data.len() as i32 || plen < 16 {
            return ParserRc::Unregister;
        }
        let mut b = Bsb::new(&data[4..plen as usize]);
        let version = b.u32().unwrap_or(0);
        if version >> 16 != 3 {
            return ParserRc::Unregister;
        }
        let (user, db, app) = *FIELDS.get().expect("postgresql fields");
        while !b.is_error() && b.remaining() > 1 && b.work()[0] != 0 {
            let key = b.work();
            let klen = strnlen(key);
            b.skip(klen + 1);
            if b.is_error() {
                break;
            }
            let value = b.work();
            let vlen = strnlen(value);
            b.skip(vlen + 1);
            if b.is_error() {
                break;
            }
            let value = &value[..vlen];
            match &key[..klen] {
                b"user" => {
                    s.add_string(user, value);
                    s.add_protocol("postgresql");
                }
                b"database" => {
                    s.add_string(db, value);
                }
                b"application_name" => {
                    s.add_string(app, value);
                }
                _ => {}
            }
        }
        ParserRc::Unregister
    }
}

fn classify(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if s.has_protocol("postgresql") {
        return;
    }
    if d.len() == 8 && d[3..8] == SSL_REQUEST[3..] {
        s.register_parser("postgresql", Box::new(Postgresql { which }));
        return;
    }
    if d.len() > 8 && d[4] == 0 && d[5] == 3 && d[6] == 0 {
        let plen = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
        if plen >= 16 && plen as usize <= d.len() {
            s.register_parser("postgresql", Box::new(Postgresql { which }));
        }
    }
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Postgresql>();
    c.tcp("postgresql", "", 0, b"\x00\x00\x00", classify);
    let r = &mut *c.fields;
    let user = r.define("postgresql", "termfield", "postgresql.user", "User", "postgresql.user", "PostgreSQL user name", Str, LINKED_SESSIONS);
    let db = r.define("postgresql", "termfield", "postgresql.db", "Database", "postgresql.db", "PostgreSQL database", Str, LINKED_SESSIONS);
    let app = r.define("postgresql", "termfield", "postgresql.app", "Application", "postgresql.app", "PostgreSQL application", Str, LINKED_SESSIONS);
    let _ = FIELDS.set((user, db, app));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("postgres-good", &["\"postgresql\":{"]);
    }

    #[test]
    fn startup_and_fuzz() {
        let mut p = vec![0, 0, 0, 0, 0, 3, 0, 0];
        p.extend_from_slice(b"user\0bob\0database\0db1\0\0");
        let l = p.len() as u32;
        p[..4].copy_from_slice(&l.to_be_bytes());
        let mut s = testutil::session();
        classify(&mut s, &p, 0, "");
        s.process_data(&p, 0);
        let (user, db, _) = *FIELDS.get().unwrap();
        assert!(s.has_protocol("postgresql"));
        assert!(s.has_string(user, b"bob"));
        assert!(s.has_string(db, b"db1"));
        testutil::fuzz_seed(&p, |s, d| {
            if d.len() >= 3 {
                classify(s, d, 0, "");
            }
            Postgresql { which: 0 }.parse(s, d, 0);
        });
    }
}
