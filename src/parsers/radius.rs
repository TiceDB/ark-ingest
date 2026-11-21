//! RADIUS (parsers/radius.c).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{Parser, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    user: FieldId,
    mac: FieldId,
    endpoint_ip: FieldId,
    framed_ip: FieldId,
    msg_type: FieldId,
    nas_ip: FieldId,
    nas_port: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

fn code_name(c: u8) -> Option<&'static str> {
    Some(match c {
        1 => "access-request",
        2 => "access-accept",
        3 => "access-reject",
        4 => "accounting-request",
        5 => "accounting-response",
        11 => "access-challenge",
        12 => "status-server",
        13 => "status-client",
        _ => return None,
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Radius;

impl Parser for Radius {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        let f = FIELDS.get().unwrap();
        let mut len = d.len();
        if len >= 4 {
            len = len.min(((d[2] as usize) << 8) | d[3] as usize);
        }
        let d = &d[..len];
        if let Some(n) = d.first().and_then(|&c| code_name(c)) {
            s.add_str(f.msg_type, n);
        }
        let mut b = Bsb::new(d);
        b.skip(20);
        while b.remaining() > 2 {
            let typ = b.u8().unwrap_or(0);
            let length = b.u8().unwrap_or(0);
            if length < 2 {
                break;
            }
            let Some(v) = b.ptr((length - 2) as usize) else { break };
            match typ {
                1 => {
                    s.add_string(f.user, v);
                }
                4 if v.len() == 4 => {
                    s.add_ip4(f.nas_ip, [v[0], v[1], v[2], v[3]]);
                }
                5 if v.len() == 4 => {
                    s.add_int(f.nas_port, u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as i32);
                }
                8 if v.len() == 4 => {
                    s.add_ip4(f.framed_ip, [v[0], v[1], v[2], v[3]]);
                }
                31 if v.len() == 12 => {
                    let mut m = Vec::with_capacity(17);
                    for i in 0..6 {
                        if i > 0 {
                            m.push(b':');
                        }
                        m.push(v[2 * i].to_ascii_lowercase());
                        m.push(v[2 * i + 1].to_ascii_lowercase());
                    }
                    s.add_string(f.mac, &m);
                }
                66 => {
                    let n = v.iter().position(|&c| c == 0).unwrap_or(v.len());
                    if let Ok(t) = std::str::from_utf8(&v[..n]) {
                        s.add_ip_str(f.endpoint_ip, t);
                    }
                }
                _ => {}
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 20 || d.len() < (((d[2] as usize) << 8) | d[3] as usize) {
        return;
    }
    let (p1, p2) = (s.port1, s.port2);
    let ok = |p: u16| (1812..=1813).contains(&p) || (1645..=1646).contains(&p);
    if ok(p1) || ok(p2) {
        // arkime_parsers_register dedups on (func, uw)
        if !s.has_parser("radius") {
            s.register_parser("radius", Box::new(Radius));
        }
        s.add_protocol("radius");
    }
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Radius>();
    // category: user
    let user = c.fields.define("radius", "termfield", "radius.user", "User", "radius.user", "RADIUS user", FieldType::StrGHash, 0);
    let mac = c.fields.define("radius", "lotermfield", "radius.mac", "MAC", "radius.mac", "RADIUS MAC", FieldType::StrGHash, flags::CNT);
    let endpoint_ip = c.fields.define(
        "radius",
        "ip",
        "radius.endpoint-ip",
        "Endpoint IP",
        "radius.endpointIp",
        "RADIUS endpoint IP addresses for session",
        FieldType::IpGHash,
        flags::CNT,
    );
    let framed_ip = c.fields.define(
        "radius",
        "ip",
        "radius.framed-ip",
        "Framed IP",
        "radius.framedIp",
        "RADIUS framed IP addresses for session",
        FieldType::IpGHash,
        flags::CNT,
    );
    let msg_type =
        c.fields.define("radius", "lotermfield", "radius.msgType", "Msg Type", "radius.msgType", "RADIUS message type", FieldType::StrGHash, flags::CNT);
    let nas_ip = c.fields.define("radius", "ip", "radius.nasIp", "NAS IP", "radius.nasIp", "RADIUS NAS IP address", FieldType::IpGHash, flags::CNT);
    let nas_port = c.fields.define("radius", "integer", "radius.nasPort", "NAS Port", "radius.nasPort", "RADIUS NAS port", FieldType::IntGHash, flags::CNT);
    let _ = FIELDS.set(F { user, mac, endpoint_ip, framed_ip, msg_type, nas_ip, nas_port });
    for m in [b"\x01", b"\x02", b"\x03", b"\x04", b"\x05"] {
        c.udp("radius", "", 0, m, classify);
    }
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    fn req() -> Vec<u8> {
        let mut d = hex("01 07 0000 00000000000000000000000000000000");
        d.extend_from_slice(b"\x01\x07alice");
        d.extend_from_slice(&hex("04 06 0a000001 05 06 00000007"));
        d.extend_from_slice(b"\x1f\x0e00AABBCCDDEE");
        d.extend_from_slice(b"\x42\x0b10.1.2.3\0");
        let l = d.len();
        d[2] = (l >> 8) as u8;
        d[3] = l as u8;
        d.extend_from_slice(b"padding");
        d
    }

    #[test]
    fn access_request() {
        let d = req();
        let mut s = session_with(17, 40000, 1812);
        super::classify(&mut s, &d, 0, "");
        super::classify(&mut s, &d, 1, "");
        s.process_data(&d, 0);
        assert_eq!(s.parsers.len(), 1);
        assert_eq!(strs(&s, "radius.msgType"), ["access-request"]);
        assert_eq!(strs(&s, "radius.user"), ["alice"]);
        assert_eq!(strs(&s, "radius.mac"), ["00:aa:bb:cc:dd:ee"]);
        assert_eq!(ints(&s, "radius.nasPort"), [7]);
        assert_eq!(s.field_count(crate::field::registry().by_exp("radius.endpoint-ip")), 1);
        assert_pcap("radius", &["\"radius\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&req(), || session_with(17, 40000, 1812), super::classify);
    }
}
