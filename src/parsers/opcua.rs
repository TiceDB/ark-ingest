//! OPC UA Binary (parsers/opcua.c). The SenderCertificate of an OPN is handed to the
//! "tls_process_single_certificate" named function (provided by the certs parser).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{call_named_func, ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    endpoint_url: FieldId,
    security_policy: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const HEADER_LEN: usize = 8;
const MAX_MSG: u32 = 16 * 1024 * 1024;
const HEL_PRELUDE: usize = 20;
const MAX_URL: u32 = 4096;
const MAX_CERT: u32 = 16 * 1024;
const MAX_MSGS: i32 = 4;
const BUF_MAX: usize = 32768;

fn msg_len(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[4], p[5], p[6], p[7]])
}

fn valid_header(d: &[u8]) -> bool {
    if d[3] != b'F' && d[3] != b'C' && d[3] != b'A' {
        return false;
    }
    matches!(&d[..3], b"HEL" | b"ACK" | b"ERR" | b"RHE" | b"OPN" | b"CLO" | b"MSG")
}

fn parse_hel(s: &mut Session, p: &[u8]) {
    let f = FIELDS.get().unwrap();
    if p.len() < HEADER_LEN + HEL_PRELUDE + 4 {
        return;
    }
    let mut b = Bsb::new(&p[HEADER_LEN + HEL_PRELUDE..]);
    let Some(url_len) = b.lu32() else { return };
    if url_len == 0 || url_len > MAX_URL || url_len as usize > b.remaining() {
        return;
    }
    s.add_string(f.endpoint_url, &b.work()[..url_len as usize]);
}

fn parse_opn(s: &mut Session, p: &[u8]) {
    let f = FIELDS.get().unwrap();
    if p.len() < HEADER_LEN + 8 {
        return;
    }
    let mut b = Bsb::new(&p[HEADER_LEN..]);
    b.skip(4);
    let Some(slen) = b.lu32() else { return };
    if slen > 0 && slen <= MAX_URL && slen as usize <= b.remaining() {
        s.add_string(f.security_policy, &b.work()[..slen as usize]);
        b.skip(slen as i64);
    } else if slen & 0x8000_0000 == 0 && slen != 0 {
        return;
    }
    let Some(clen) = b.lu32() else { return };
    if clen > 0 && clen <= MAX_CERT && clen as usize <= b.remaining() {
        call_named_func("tls_process_single_certificate", s, &b.work()[..clen as usize]);
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Opcua {
    pb: ParserBuf,
}

impl Parser for Opcua {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, data) {
            return ParserRc::Unregister;
        }
        while pb.len(which) >= HEADER_LEN {
            let p = pb.data(which);
            if !valid_header(p) {
                return ParserRc::Unregister;
            }
            let ml = msg_len(p);
            if !(HEADER_LEN as u32..=MAX_MSG).contains(&ml) || ml as usize > pb.buf_max {
                return ParserRc::Unregister;
            }
            let ml = ml as usize;
            if p.len() < ml {
                return ParserRc::Continue;
            }
            if p[0] == b'H' && p[3] == b'F' {
                parse_hel(s, &p[..ml]);
            } else if p[0] == b'O' && p[3] == b'F' {
                parse_opn(s, &p[..ml]);
            }
            pb.del(which, ml);
            pb.state[which] += 1;
            if pb.state[which] >= MAX_MSGS {
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < HEADER_LEN || !valid_header(d) {
        return;
    }
    let ml = msg_len(d);
    if !(HEADER_LEN as u32..=MAX_MSG).contains(&ml) || s.has_protocol("opcua") {
        return;
    }
    s.add_protocol("opcua");
    s.register_parser("opcua", Box::new(Opcua { pb: ParserBuf::new(1024, BUF_MAX) }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Opcua>();
    c.tcp("opcua", "", 0, b"HELF", classify);
    let r = &mut *c.fields;
    let endpoint_url = r.define(
        "opcua",
        "termfield",
        "opcua.endpointUrl",
        "OPC UA Endpoint URL",
        "opcua.endpointUrl",
        "OPC UA endpoint URL from the Hello message",
        FieldType::StrGHash,
        flags::CNT,
    );
    let security_policy = r.define(
        "opcua",
        "termfield",
        "opcua.securityPolicyUri",
        "OPC UA Security Policy",
        "opcua.securityPolicyUri",
        "OPC UA SecurityPolicyUri from the OpenSecureChannel message",
        FieldType::StrGHash,
        flags::CNT,
    );
    let _ = FIELDS.set(F { endpoint_url, security_policy });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    fn hel() -> Vec<u8> {
        let url = b"opc.tcp://plc:4840";
        let mut m = b"HELF".to_vec();
        m.extend_from_slice(&((8 + 20 + 4 + url.len()) as u32).to_le_bytes());
        m.extend_from_slice(&[0u8; 20]);
        m.extend_from_slice(&(url.len() as u32).to_le_bytes());
        m.extend_from_slice(url);
        m
    }

    #[test]
    fn hello_and_open() {
        let mut s = session_with(6, 40000, 4840);
        let h = hel();
        classify(&mut s, &h, 0, "");
        s.process_data(&h, 0);
        let pol = b"http://opcfoundation.org/UA/SecurityPolicy#None";
        let mut o = b"OPNF".to_vec();
        o.extend_from_slice(&((8 + 4 + 4 + pol.len() + 4) as u32).to_le_bytes());
        o.extend_from_slice(&[0u8; 4]);
        o.extend_from_slice(&(pol.len() as u32).to_le_bytes());
        o.extend_from_slice(pol);
        o.extend_from_slice(&[0xff; 4]);
        s.process_data(&o, 0);
        assert_eq!(strs(&s, "opcua.endpointUrl"), vec!["opc.tcp://plc:4840"]);
        assert_eq!(strs(&s, "opcua.securityPolicyUri"), vec![String::from_utf8_lossy(pol).into_owned()]);
    }

    #[test]
    fn corpus() {
        assert_pcap("opcua_synthetic", &["\"opcua\"", "\"endpointUrl\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&hel(), || session_with(6, 40000, 4840), classify);
    }
}
