//! PANA, RFC 5191 (parsers/pana.c).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{Parser, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    user: FieldId,
    msg_type: FieldId,
    session_id: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

const MSG_TYPES: [&str; 5] = ["unknown", "client-initiation", "auth", "termination", "notification"];

fn parse_eap(s: &mut Session, d: &[u8]) {
    if d.len() < 5 {
        return;
    }
    let code = d[0];
    let eap_len = ((d[2] as i32) << 8) | d[3] as i32;
    let typ = d[4];
    if (code == 1 || code == 2) && typ == 1 {
        let id_len = eap_len - 5;
        if id_len > 0 && id_len as usize <= d.len() - 5 {
            s.add_string(FIELDS.get().unwrap().user, &d[5..5 + id_len as usize]);
        }
    }
}

fn parse_avps(s: &mut Session, b: &mut Bsb) -> ParserRc {
    while b.remaining() >= 8 {
        let code = b.u16().unwrap_or(0);
        b.skip(2);
        let avp_len = b.u16().unwrap_or(0) as usize;
        b.skip(2);
        if b.is_error() || avp_len > b.remaining() {
            return ParserRc::Unregister;
        }
        if code == 2 {
            parse_eap(s, &b.work()[..avp_len]);
        }
        b.skip(((avp_len + 3) & !3) as u16 as i64);
    }
    ParserRc::Continue
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Pana;

impl Parser for Pana {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < 16 {
            return ParserRc::Unregister;
        }
        let ml = ((d[2] as usize) << 8) | d[3] as usize;
        if ml < 16 || ml > d.len() {
            return ParserRc::Unregister;
        }
        let f = FIELDS.get().unwrap();
        let mut b = Bsb::new(&d[..ml]);
        b.skip(6);
        let msg_type = b.u16().unwrap_or(0) as usize;
        let sid = b.u32().unwrap_or(0);
        b.skip(4);
        if (1..MSG_TYPES.len()).contains(&msg_type) {
            s.add_str(f.msg_type, MSG_TYPES[msg_type]);
        }
        if sid != 0 {
            s.add_str(f.session_id, &format!("{sid:08x}"));
        }
        parse_avps(s, &mut b)
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("pana") || d.len() < 16 {
        return;
    }
    let ml = ((d[2] as usize) << 8) | d[3] as usize;
    if ml != d.len() {
        return;
    }
    let t = ((d[6] as usize) << 8) | d[7] as usize;
    if !(1..MSG_TYPES.len()).contains(&t) {
        return;
    }
    s.add_protocol("pana");
    s.register_parser("pana", Box::new(Pana));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Pana>();
    // category: user
    let user = c.fields.define("pana", "termfield", "pana.user", "User", "pana.user", "PANA/EAP User Identity", FieldType::StrGHash, flags::CNT);
    let msg_type = c.fields.define("pana", "termfield", "pana.msg-type", "Msg Type", "pana.msgType", "PANA Message Type", FieldType::StrGHash, flags::CNT);
    let session_id =
        c.fields.define("pana", "termfield", "pana.session-id", "Session ID", "pana.sessionId", "PANA Session ID", FieldType::StrGHash, flags::CNT);
    let _ = FIELDS.set(F { user, msg_type, session_id });
    c.udp("pana", "", 0, b"\x00\x00", classify);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    // PAR (auth) with EAP-Response/Identity "bob"
    const PAR: &str = "0000 0020 0000 0002 12345678 00000001 0002 0000 0008 0000 02010008 01626f62";

    #[test]
    fn auth() {
        let d = hex(PAR);
        let mut s = session_with(17, 716, 716);
        super::classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert_eq!(strs(&s, "pana.msg-type"), ["auth"]);
        assert_eq!(strs(&s, "pana.session-id"), ["12345678"]);
        assert_eq!(strs(&s, "pana.user"), ["bob"]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&hex(PAR), || session_with(17, 716, 716), super::classify);
    }
}
