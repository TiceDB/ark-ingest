//! SSDP / UPnP discovery (parsers/ssdp.c): classification + SERVER/USER-AGENT/ST/NT/USN/LOCATION.

use std::sync::OnceLock;

use super::{memstr, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

static F: OnceLock<[FieldId; 6]> = OnceLock::new();

/// `ssdp_copy_header_value` (1023 byte buffer)
fn header_value(v: &[u8]) -> &[u8] {
    let mut v = v;
    while !v.is_empty() && (v[0] == b' ' || v[0] == b'\t') {
        v = &v[1..];
    }
    let mut n = 0;
    while n < v.len() && v[n] != b'\r' && v[n] != b'\n' && n < 1023 {
        n += 1;
    }
    let mut v = &v[..n];
    while !v.is_empty() && (v[v.len() - 1] == b' ' || v[v.len() - 1] == b'\t') {
        v = &v[..v.len() - 1];
    }
    v
}

fn extract(s: &mut Session, d: &[u8]) {
    let f = F.get().expect("ssdp fields");
    let end = d.len();
    let mut p = memchr::memchr(b'\n', d).map(|x| x + 1).unwrap_or(end);
    while p < end {
        let start = p;
        while p < end && d[p] != b'\n' {
            p += 1;
        }
        let mut ll = p - start;
        if ll > 0 && d[start + ll - 1] == b'\r' {
            ll -= 1;
        }
        if ll == 0 {
            break;
        }
        let line = &d[start..start + ll];
        if let Some(colon) = memchr::memchr(b':', line) {
            let name = &line[..colon];
            let idx = [&b"SERVER"[..], b"USER-AGENT", b"ST", b"NT", b"USN", b"LOCATION"]
                .iter()
                .position(|h| name.eq_ignore_ascii_case(h));
            if let Some(i) = idx {
                let v = header_value(&line[colon + 1..]);
                if !v.is_empty() {
                    s.add_string(f[i], v);
                }
            }
        }
        if p < end {
            p += 1;
        }
    }
}

fn kind(d: &[u8]) -> Option<bool> {
    if d.len() < 8 || !matches!(d[0], b'M' | b'N' | b'H') {
        return None;
    }
    let req = d.len() >= 9 && (&d[..9] == b"M-SEARCH " || &d[..9] == b"NOTIFY * ");
    let resp = &d[..7] == b"HTTP/1.";
    if !req && !resp {
        return None;
    }
    Some(resp)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Ssdp;
impl super::Parser for Ssdp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if kind(d).is_some() {
            extract(s, d);
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("ssdp") {
        return;
    }
    let Some(resp) = kind(d) else { return };
    if resp && memstr(d, b"\r\nST:").is_none() && memstr(d, b"\r\nUSN:").is_none() && memstr(d, b"UPnP").is_none() {
        return;
    }
    s.add_protocol("ssdp");
    extract(s, d);
    s.register_parser_uw("ssdp", 0, Box::new(Ssdp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ssdp>();
    use FieldType::*;
    use flags::*;
    let r = &mut *c.fields;
    let server = r.define("ssdp", "termfield", "ssdp.server", "Server", "ssdp.server", "SSDP/UPnP Server header", StrGHash, CNT);
    let ua = r.define("ssdp", "termfield", "ssdp.userAgent", "User Agent", "ssdp.userAgent", "SSDP/UPnP User-Agent header", StrGHash, CNT);
    let st = r.define("ssdp", "termfield", "ssdp.st", "Search Target", "ssdp.st", "SSDP M-SEARCH Search Target", StrGHash, CNT);
    let nt = r.define("ssdp", "termfield", "ssdp.nt", "Notification Type", "ssdp.nt", "SSDP NOTIFY Notification Type", StrGHash, CNT);
    let usn = r.define("ssdp", "termfield", "ssdp.usn", "USN", "ssdp.usn", "SSDP Unique Service Name", StrGHash, CNT);
    let loc = r.define("ssdp", "termfield", "ssdp.location", "Location", "ssdp.location", "SSDP/UPnP Location URL", StrGHash, CNT);
    c.udp("ssdp", "", 0, b"M-SEARCH ", classify);
    c.udp("ssdp", "", 0, b"NOTIFY * ", classify);
    c.udp("ssdp", "", 0, b"HTTP/1.", classify);
    let _ = F.set([server, ua, st, nt, usn, loc]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn crafted_and_fuzz() {
        let d = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST:  ssdp:all \r\nUSER-AGENT: x/1\r\n\r\n";
        let mut s = testutil::session();
        classify(&mut s, d, 0, "");
        assert!(s.has_protocol("ssdp"));
        let f = F.get().unwrap();
        assert!(s.has_string(f[2], b"ssdp:all"));
        assert!(s.has_string(f[1], b"x/1"));
        testutil::fuzz_seed(d, |s, d| {
            classify(s, d, 0, "");
            extract(s, d);
        });
    }
}
