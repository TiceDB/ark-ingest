//! ANSI C12.22 (IEEE 1703) ACSE over TCP (parsers/c1222.c).

use std::sync::OnceLock;

use super::util::asn1::{decode_oid, get_sequence, get_tlv, sequence_to_int, Bsb};
use super::{ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    called_ap_title: FieldId,
    calling_ap_title: FieldId,
    called_ap_invocation_id: FieldId,
    calling_ap_invocation_id: FieldId,
    security_mode: FieldId,
    response_control: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const SECURITY_MODES: [&str; 4] = ["cleartext", "cleartext-with-auth", "ciphertext-with-auth", "unknown"];
const RESPONSE_CONTROLS: [&str; 4] = ["always", "on-exception", "never", "unknown"];

fn parse_user_info(s: &mut Session, data: &[u8]) {
    let f = FIELDS.get().unwrap();
    let mut b = Bsb::new(data);
    let Some(outer) = get_tlv(&mut b).value else { return };
    let mut ib = Bsb::new(outer);
    let Some(inner) = get_tlv(&mut ib).value else { return };
    if inner.is_empty() {
        return;
    }
    let fl = inner[0];
    s.add_str(f.security_mode, SECURITY_MODES[((fl >> 2) & 0x03) as usize]);
    s.add_str(f.response_control, RESPONSE_CONTROLS[(fl & 0x03) as usize]);
}

fn parse_message(s: &mut Session, data: &[u8]) {
    let f = FIELDS.get().unwrap();
    for seq in get_sequence(data, 10, false) {
        match seq.tag {
            4 | 8 => {
                let v = sequence_to_int(&seq);
                if v >= 0 {
                    s.add_int(if seq.tag == 4 { f.called_ap_invocation_id } else { f.calling_ap_invocation_id }, v);
                }
            }
            2 | 6 => {
                let mut ob = Bsb::new(seq.value);
                let oid = get_tlv(&mut ob);
                if let Some(v) = oid.value
                    && oid.tag == 6
                {
                    let st = decode_oid(v, 256);
                    s.add_str(if seq.tag == 2 { f.called_ap_title } else { f.calling_ap_title }, &st);
                }
            }
            30 => parse_user_info(s, seq.value),
            _ => {}
        }
    }
}

fn parse(s: &mut Session, data: &[u8]) {
    let mut b = Bsb::new(data);
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return };
    if t.pc == 0 || t.tag != 0 {
        return;
    }
    parse_message(s, v);
}

/// `c1222_peek_total_len`: Some(0) need more, None malformed, Some(n) message length.
fn peek_total_len(d: &[u8]) -> Option<usize> {
    if d.len() < 2 {
        return Some(0);
    }
    if d[0] & 0x1f == 0x1f {
        return None;
    }
    let mut idx = 1;
    let lb = d[idx];
    idx += 1;
    let content: u64 = if lb & 0x80 == 0 {
        lb as u64
    } else {
        let cnt = (lb & 0x7f) as usize;
        if cnt == 0 || cnt > 4 {
            return None;
        }
        if idx + cnt > d.len() {
            return Some(0);
        }
        let mut c = 0u64;
        for _ in 0..cnt {
            c = (c << 8) | d[idx] as u64;
            idx += 1;
        }
        c
    };
    let total = idx as u64 + content;
    if total > i32::MAX as u64 {
        return None;
    }
    Some(total as usize)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct C1222 {
    pb: ParserBuf,
}

impl Parser for C1222 {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        pb.add(which, data);
        while pb.len(which) >= 2 {
            let total = match peek_total_len(pb.data(which)) {
                Some(0) => break,
                None => return ParserRc::Unregister,
                Some(t) => t,
            };
            if total > pb.buf_max {
                return ParserRc::Unregister;
            }
            if total > pb.len(which) {
                break;
            }
            parse(s, &pb.data(which)[..total]);
            pb.del(which, total);
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("c1222") || d.len() < 6 || d[0] != 0x60 {
        return;
    }
    let mut b = Bsb::new(d);
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return };
    if t.pc == 0 || t.tag != 0 {
        return;
    }
    let mut ib = Bsb::new(v);
    let itag = get_tlv(&mut ib).tag;
    if itag != 2 && itag != 4 && itag != 6 {
        return;
    }
    s.add_protocol("c1222");
    s.register_parser("c1222", Box::new(C1222 { pb: ParserBuf::default() }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<C1222>();
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::StrGHash, flags::CNT);
    let g = "c1222";
    let called_ap_title =
        r.define(g, "termfield", "c1222.calledApTitle", "Called AP Title", "c1222.calledApTitle", "C12.22 called AP title OID", t, fl);
    let calling_ap_title = r.define(
        g,
        "termfield",
        "c1222.callingApTitle",
        "Calling AP Title",
        "c1222.callingApTitle",
        "C12.22 calling AP title OID",
        t,
        fl,
    );
    let called_ap_invocation_id = r.define(
        g,
        "integer",
        "c1222.calledApInvocationId",
        "Called AP Invocation ID",
        "c1222.calledApInvocationId",
        "C12.22 called AP invocation identifier",
        FieldType::IntGHash,
        fl,
    );
    let calling_ap_invocation_id = r.define(
        g,
        "integer",
        "c1222.callingApInvocationId",
        "Calling AP Invocation ID",
        "c1222.callingApInvocationId",
        "C12.22 calling AP invocation identifier",
        FieldType::IntGHash,
        fl,
    );
    let security_mode =
        r.define(g, "termfield", "c1222.securityMode", "Security Mode", "c1222.securityMode", "C12.22 EPSEM security mode", t, fl);
    let response_control = r.define(
        g,
        "termfield",
        "c1222.responseControl",
        "Response Control",
        "c1222.responseControl",
        "C12.22 EPSEM response control",
        t,
        fl,
    );
    let _ = FIELDS.set(F {
        called_ap_title,
        calling_ap_title,
        called_ap_invocation_id,
        calling_ap_invocation_id,
        security_mode,
        response_control,
    });
    c.tcp("c1222", "", 0, b"\x60", classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    // 0x60 { [2] { OID 1.2.3 }, [4] { INT 5 }, [6] { OID 2.16.252 }, [30] { [8] { [1] 0x09 } } }
    const MSG: &str = "6019 a204 0602 2a03 a403 020105 a605 0603 6081 7c be05 2803 8101 09";

    #[test]
    fn acse() {
        let mut s = session_with(6, 40000, 1153);
        let d = hex(MSG);
        classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert!(s.has_protocol("c1222"));
        assert_eq!(strs(&s, "c1222.calledApTitle"), vec!["1.2.3"]);
        assert_eq!(strs(&s, "c1222.callingApTitle"), vec!["2.16.252"]);
        assert_eq!(ints(&s, "c1222.calledApInvocationId"), vec![5]);
        assert_eq!(strs(&s, "c1222.securityMode"), vec!["ciphertext-with-auth"]);
        assert_eq!(strs(&s, "c1222.responseControl"), vec!["on-exception"]);
    }

    #[test]
    fn corpus() {
        assert_pcap("c1222", &["\"c1222\"", "\"calledApTitle\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&hex(MSG), || session_with(6, 40000, 1153), classify);
    }
}
