//! Port of parsers/oracle.c: TNS CONNECT packet host / user / service name.

use std::sync::OnceLock;

use super::{g_strstr_len, ParserInit};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

static FIELDS: OnceLock<(FieldId, FieldId, FieldId)> = OnceLock::new();

/// `oracle_get_item`: lowercased text between `needle` and the next ')' in the connect data.
fn get_item(data: &[u8], needle: &[u8]) -> Option<Vec<u8>> {
    let cdlen = ((data[24] as usize) << 8) | data[25] as usize;
    let cdoff = ((data[26] as usize) << 8) | data[27] as usize;
    let start = data.get(cdoff..cdoff + cdlen)?;
    let item = g_strstr_len(start, needle)?;
    let paren = g_strstr_len(&start[item..], b")")?;
    let len = paren.checked_sub(needle.len())?;
    if len == 0 {
        return None;
    }
    let v = &start[item + needle.len()..item + needle.len() + len];
    let v = &v[..memchr::memchr(0, v).unwrap_or(v.len())];
    Some(v.to_ascii_lowercase())
}

fn classify(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    let len = d.len();
    if which != 0 || len <= 27 || len != (((d[0] as usize) << 8) | d[1] as usize) {
        return;
    }
    if (((d[24] as usize) << 8) | d[25] as usize) + (((d[26] as usize) << 8) | d[27] as usize) != len {
        return;
    }
    let (user, host, service) = *FIELDS.get().expect("oracle fields");
    if let Some(v) = get_item(d, b"HOST=") {
        s.add_string(host, &v);
    }
    if let Some(v) = get_item(d, b"USER=") {
        s.add_string(user, &v);
    }
    if let Some(v) = get_item(d, b"SERVICE_NAME=") {
        s.add_string(service, &v);
    }
    s.add_protocol("oracle");
}

pub fn init(c: &mut ParserInit) {
    c.tcp("oracle", "", 2, b"\x00\x00\x01\x00\x00\x00", classify);
    let r = &mut *c.fields;
    let user = r.define("oracle", "lotermfield", "oracle.user", "User", "oracle.user", "Oracle User", Str, LINKED_SESSIONS);
    let host = r.define("oracle", "lotermfield", "oracle.host", "Oracle Host", "oracle.host", "Oracle Host", Str, LINKED_SESSIONS);
    r.define("oracle", "lotextfield", "oracle.host.tokens", "Hostname Tokens", "oracle.hostTokens", "Oracle Hostname Tokens", Str, FAKE);
    let service = r.define("oracle", "lotermfield", "oracle.service", "Service", "oracle.service", "Oracle Service", Str, LINKED_SESSIONS);
    let _ = FIELDS.set((user, host, service));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("oracle", &["\"oracle\":{"]);
    }

    #[test]
    fn connect_and_fuzz() {
        let cd = b"(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=x)(HOST=Box1)(USER=Scott))))";
        let mut p = vec![0u8; 58];
        p[2..8].copy_from_slice(b"\x00\x00\x01\x00\x00\x00");
        p.extend_from_slice(cd);
        let l = p.len() as u16;
        p[0..2].copy_from_slice(&l.to_be_bytes());
        p[24..26].copy_from_slice(&(cd.len() as u16).to_be_bytes());
        p[26..28].copy_from_slice(&58u16.to_be_bytes());
        let mut s = testutil::session();
        classify(&mut s, &p, 0, "");
        let (user, host, service) = *FIELDS.get().unwrap();
        assert!(s.has_protocol("oracle"));
        assert!(s.has_string(user, b"scott"));
        assert!(s.has_string(host, b"box1"));
        assert!(s.has_string(service, b"orcl"));
        testutil::fuzz_seed(&p, |s, d| {
            if d.len() >= 8 {
                classify(s, d, 0, "");
            }
        });
    }
}
