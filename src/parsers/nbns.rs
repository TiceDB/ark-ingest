//! NetBIOS Name Service (parsers/nbns.c, RFC 1001/1002) over UDP 137.

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{ParserInit, ParserRc, PORT_UDP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct Fields {
    name: FieldId,
    query_type: FieldId,
    query_host: FieldId,
    host: FieldId,
    ip: FieldId,
}
static F: OnceLock<Fields> = OnceLock::new();

/// `nbns_decode_label`: 15 first-level-encoded chars (stops at the first invalid pair).
fn decode_label(d: &[u8], strict: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(16);
    for i in (0..30).step_by(2) {
        let (a, b) = (d[i], d[i + 1]);
        if !(b'A'..=b'P').contains(&a) || !(b'A'..=b'P').contains(&b) {
            if strict {
                return None;
            }
            break;
        }
        let c = ((a - b'A') << 4) | (b - b'A');
        if (0x20..=0x7e).contains(&c) {
            out.push(c);
        }
    }
    while out.last() == Some(&b' ') {
        out.pop();
    }
    Some(out)
}

fn skip_scope(bsb: &mut Bsb) {
    while !bsb.is_error() && bsb.remaining() > 0 {
        let l = bsb.u8().unwrap_or(0);
        if l == 0 {
            break;
        }
        bsb.skip(l as i64);
    }
}

/// `nbns_decode_name`
fn decode_name(bsb: &mut Bsb) -> Option<Vec<u8>> {
    let l = bsb.u8().unwrap_or(0);
    if bsb.is_error() || l != 0x20 {
        return None;
    }
    if bsb.remaining() < 32 {
        return None;
    }
    let out = decode_label(bsb.work(), true)?;
    bsb.skip(32);
    skip_scope(bsb);
    Some(out)
}

fn nbns_parser(s: &mut Session, data: &[u8]) {
    let len = data.len();
    let mut bsb = Bsb::new(data);
    if len < 50 {
        return;
    }
    let fl = F.get().expect("nbns fields");
    s.add_protocol("nbns");
    bsb.skip(2);
    let flags_ = bsb.u16().unwrap_or(0);
    let qd = bsb.u16().unwrap_or(0);
    let an = bsb.u16().unwrap_or(0);
    let ns = bsb.u16().unwrap_or(0);
    let ar = bsb.u16().unwrap_or(0);
    let qr = (flags_ >> 15) & 1;
    let mut q = 0;
    while q < qd && !bsb.is_error() {
        q += 1;
        let Some(name) = decode_name(&mut bsb) else { return };
        let qtype = bsb.u16().unwrap_or(0);
        bsb.skip(2);
        if bsb.is_error() {
            return;
        }
        match qtype {
            0x20 => {
                s.add_str(fl.query_type, "NB");
            }
            0x21 => {
                s.add_str(fl.query_type, "NBSTAT");
            }
            _ => {}
        }
        if !name.is_empty() {
            s.add_string(fl.name, &name);
            if qr == 0 {
                s.add_string(fl.query_host, &name);
            }
        }
    }
    let total = an as u32 + ns as u32 + ar as u32;
    let mut a = 0;
    while a < total && !bsb.is_error() {
        a += 1;
        let Some(first) = bsb.u8() else { return };
        let mut name = Vec::new();
        if first & 0xc0 == 0xc0 {
            let Some(second) = bsb.u8() else { return };
            let off = (((first & 0x3f) as usize) << 8) | second as usize;
            if off + 33 <= len && data[off] == 0x20 {
                name = decode_label(&data[off + 1..], false).unwrap_or_default();
            }
        } else if first == 0x20 {
            if bsb.remaining() < 32 {
                return;
            }
            name = decode_label(bsb.work(), false).unwrap_or_default();
            bsb.skip(32);
            skip_scope(&mut bsb);
        } else {
            return;
        }
        let rtype = bsb.u16().unwrap_or(0);
        bsb.skip(6);
        let rdlength = bsb.u16().unwrap_or(0) as usize;
        if bsb.is_error() || rdlength > bsb.remaining() {
            return;
        }
        if !name.is_empty() {
            s.add_string(fl.name, &name);
            s.add_string(fl.host, &name);
        }
        if rtype == 0x20 && rdlength >= 6 {
            let mut rem = rdlength;
            while rem >= 6 && !bsb.is_error() {
                bsb.skip(2);
                let Some(ip) = bsb.ptr(4) else { break };
                rem -= 6;
                s.add_ip4(fl.ip, [ip[0], ip[1], ip[2], ip[3]]);
            }
            if rem > 0 {
                bsb.skip(rem as i64);
            }
        } else {
            bsb.skip(rdlength as i64);
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Nbns;
impl super::Parser for Nbns {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        nbns_parser(s, data);
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("nbns") || d.len() < 50 || d[12] != 0x20 {
        return;
    }
    if !d[13..17].iter().all(|c| (b'A'..=b'P').contains(c)) {
        return;
    }
    s.register_parser_uw("nbns", 0, Box::new(Nbns));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Nbns>();
    use FieldType::*;
    use flags::*;
    let r = &mut *c.fields;
    let name = r.define("nbns", "termfield", "nbns.name", "Name", "nbns.name", "NetBIOS names", StrGHash, CNT);
    let query_type = r.define("nbns", "termfield", "nbns.queryType", "Query Type", "nbns.queryType", "NetBIOS query types", StrGHash, CNT);
    let query_host = r.define("nbns", "termfield", "nbns.queryHost", "Query Host", "nbns.queryHost", "NetBIOS hosts being queried", StrGHash, CNT);
    let host = r.define("nbns", "termfield", "nbns.host", "Host", "nbns.host", "NetBIOS hosts from responses", StrGHash, CNT);
    let ip = r.define("nbns", "ip", "nbns.ip", "IP", "nbns.ip", "IP addresses from NetBIOS responses", IpGHash, CNT);
    c.port("nbns", "", 137, PORT_UDP, classify);
    let _ = F.set(Fields { name, query_type, query_host, host, ip });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("nbns", &["\"nbns\":{"]);
    }

    #[test]
    fn crafted_and_fuzz() {
        // query for "WORKGROUP" (NB)
        let mut q = b"\x80\x01\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20".to_vec();
        let name = b"WORKGROUP      \x00";
        for c in name {
            q.push(b'A' + (c >> 4));
            q.push(b'A' + (c & 0xf));
        }
        q.extend_from_slice(b"\x00\x00\x20\x00\x01");
        let mut s = testutil::session();
        classify(&mut s, &q, 0, "");
        s.process_data(&q, 0);
        let fl = F.get().unwrap();
        assert!(s.has_string(fl.query_host, b"WORKGROUP"));
        assert!(s.has_string(fl.query_type, b"NB"));
        testutil::fuzz_seed(&q, nbns_parser);
    }
}
