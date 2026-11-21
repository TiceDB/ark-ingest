//! Shared parser helpers.

pub mod asn1;
pub mod bsb;
pub mod oids;
pub mod tls_cipher;

/// Test helpers: a session backed by the global registry built from `oracle/compare.ini`.
#[cfg(test)]
pub mod testutil {
    use crate::config::Config;
    use crate::packet::MProto;
    use crate::session::{Session, SessionId};

    pub fn init() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/oracle/compare.ini")).unwrap();
        let cfg = Config::from_text(&text, "test").unwrap();
        crate::engine::init_globals(&cfg).unwrap();
    }

    pub fn session(ip_protocol: u8) -> Session {
        init();
        let mut s = Session::new(SessionId([0; crate::session::SESSIONID_LEN]), MProto::None, 10000, 0);
        s.ip_protocol = ip_protocol;
        s
    }

    /// Deterministic pseudo random bytes.
    pub fn rand_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                *seed as u8
            })
            .collect()
    }

    /// String values of field `exp` (any string field type).
    pub fn strs(s: &Session, exp: &str) -> Vec<String> {
        use crate::field::FieldVal;
        let id = crate::field::registry().by_exp(exp);
        match s.field(id).map(|f| &f.val) {
            Some(FieldVal::StrHash(m)) => m.keys().map(|k| String::from_utf8_lossy(k).into_owned()).collect(),
            Some(FieldVal::StrGHash(m)) => m.iter().map(|k| String::from_utf8_lossy(k).into_owned()).collect(),
            Some(FieldVal::StrArray(a)) => a.iter().map(|k| String::from_utf8_lossy(k).into_owned()).collect(),
            _ => vec![],
        }
    }
}
