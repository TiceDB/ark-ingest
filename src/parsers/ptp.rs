//! PTP / IEEE 1588v2 (parsers/ptp.c).

use std::sync::OnceLock;

use super::{Parser, ParserInit, ParserRc, PORT_UDP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    msg_type: FieldId,
    clock_id: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

const MSG_TYPES: [&str; 14] = [
    "sync",
    "delay-req",
    "pdelay-req",
    "pdelay-resp",
    "",
    "",
    "",
    "",
    "follow-up",
    "delay-resp",
    "pdelay-resp-follow-up",
    "announce",
    "signaling",
    "management",
];

#[derive(serde::Serialize, serde::Deserialize)]
struct Ptp;

impl Parser for Ptp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        let len = d.len();
        if len < 34 {
            return ParserRc::Continue;
        }
        let msg_len = ((d[2] as usize) << 8) | d[3] as usize;
        if msg_len < 34 || msg_len > len {
            return ParserRc::Continue;
        }
        let f = FIELDS.get().unwrap();
        let t = (d[0] & 0x0f) as usize;
        if t < MSG_TYPES.len() && !MSG_TYPES[t].is_empty() {
            s.add_str(f.msg_type, MSG_TYPES[t]);
        }
        let c = &d[20..28];
        let id = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]
        );
        s.add_str(f.clock_id, &id);
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("ptp") {
        return;
    }
    let len = d.len();
    if len < 34 || d[1] & 0x0f != 2 {
        return;
    }
    let t = d[0] & 0x0f;
    if t as usize >= MSG_TYPES.len() || (t > 3 && t < 8) {
        return;
    }
    let msg_len = ((d[2] as usize) << 8) | d[3] as usize;
    if msg_len < 34 || msg_len > len {
        return;
    }
    s.add_protocol("ptp");
    s.register_parser("ptp", Box::new(Ptp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ptp>();
    let msg_type = c.fields.define("ptp", "termfield", "ptp.msgType", "Message Type", "ptp.msgType", "PTP message type", FieldType::StrGHash, flags::CNT);
    let clock_id = c.fields.define("ptp", "termfield", "ptp.clockId", "Clock ID", "ptp.clockId", "PTP source clock identity", FieldType::StrGHash, flags::CNT);
    let _ = FIELDS.set(F { msg_type, clock_id });
    c.port("ptp", "", 319, PORT_UDP, classify);
    c.port("ptp", "", 320, PORT_UDP, classify);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    const SYNC: &str = "00 02 002c 00 00 0200 0000000000000000 00000000 001b19fffe000001 0001 0005 00 00 000000000000 00000000";

    #[test]
    fn sync() {
        let d = hex(SYNC);
        let mut s = session_with(17, 319, 319);
        super::classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert_eq!(strs(&s, "ptp.msgType"), ["sync"]);
        assert_eq!(strs(&s, "ptp.clockId"), ["00:1b:19:ff:fe:00:00:01"]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&hex(SYNC), || session_with(17, 319, 319), super::classify);
    }
}
