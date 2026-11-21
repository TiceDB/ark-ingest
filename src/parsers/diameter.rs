//! Diameter (parsers/diameter.c) over TCP and SCTP.

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{Parser, ParserBuf, ParserInit, ParserRc, PORT_SCTP, PORT_TCP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    origin_host: FieldId,
    origin_realm: FieldId,
    dest_host: FieldId,
    dest_realm: FieldId,
    session_id: FieldId,
    user_name: FieldId,
    cmd_code: FieldId,
    app_id: FieldId,
    result_code: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

const MAX_MSG_LEN: usize = 8192;

fn cmd_name(code: u32) -> Option<&'static str> {
    Some(match code {
        257 => "Capabilities-Exchange",
        258 => "Re-Auth",
        271 => "Accounting",
        272 => "Credit-Control",
        274 => "Abort-Session",
        275 => "Session-Termination",
        280 => "Device-Watchdog",
        282 => "Disconnect-Peer",
        300 => "User-Authorization",
        301 => "Server-Assignment",
        302 => "Location-Info",
        303 => "Multimedia-Auth",
        304 => "Registration-Termination",
        305 => "Push-Profile",
        306 => "User-Data",
        307 => "Profile-Update",
        308 => "Subscribe-Notifications",
        309 => "Push-Notification",
        316 => "Update-Location",
        317 => "Cancel-Location",
        318 => "Authentication-Information",
        319 => "Insert-Subscriber-Data",
        320 => "Delete-Subscriber-Data",
        321 => "Purge-UE",
        322 => "Reset",
        323 => "Notify",
        _ => return None,
    })
}

fn app_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0 => "Common",
        1 => "NASREQ",
        2 => "Mobile-IPv4",
        3 => "Base-Accounting",
        4 => "Credit-Control",
        5 => "EAP",
        6 => "SIP",
        7 => "MIP6I",
        8 => "MIP6A",
        9 => "QoS",
        0xffff_ffff => "Relay",
        16777216 => "3GPP-Cx",
        16777217 => "3GPP-Sh",
        16777236 => "3GPP-Rx",
        16777238 => "3GPP-Gx",
        16777251 => "3GPP-S6a",
        16777252 => "3GPP-S13",
        16777255 => "3GPP-SLg",
        16777264 => "3GPP-SWm",
        16777265 => "3GPP-SWx",
        16777272 => "3GPP-S6b",
        16777291 => "3GPP-SLh",
        _ => return None,
    })
}

fn parse_avps(s: &mut Session, d: &[u8]) {
    let f = FIELDS.get().unwrap();
    let mut b = Bsb::new(d);
    while b.remaining() >= 8 {
        let code = b.u32().unwrap_or(0);
        let fl = b.u8().unwrap_or(0);
        let avp_len = b.u24().unwrap_or(0);
        if avp_len < 8 || b.is_error() {
            break;
        }
        let mut data_len = avp_len - 8;
        if fl & 0x80 != 0 {
            if avp_len < 12 {
                break;
            }
            b.skip(4);
            data_len = avp_len - 12;
        }
        if b.remaining() < data_len as usize {
            break;
        }
        let avp = &b.work()[..data_len as usize];
        b.skip(data_len as i64);
        b.skip(((4 - (avp_len & 3)) & 3) as i64);
        if b.is_error() {
            break;
        }
        match code {
            1 => s.add_string(f.user_name, avp),
            263 => s.add_string(f.session_id, avp),
            264 => s.add_string(f.origin_host, avp),
            283 => s.add_string(f.dest_realm, avp),
            293 => s.add_string(f.dest_host, avp),
            296 => s.add_string(f.origin_realm, avp),
            268 if data_len == 4 => s.add_int(f.result_code, u32::from_be_bytes([avp[0], avp[1], avp[2], avp[3]]) as i32),
            _ => false,
        };
    }
}

/// `diameter_decode_message`; `msg.len()` is the validated message length (>= 20).
fn decode_message(s: &mut Session, msg: &[u8]) {
    let f = FIELDS.get().unwrap();
    let cmd_flags = msg[4];
    let cmd = ((msg[5] as u32) << 16) | ((msg[6] as u32) << 8) | msg[7] as u32;
    let app = u32::from_be_bytes([msg[8], msg[9], msg[10], msg[11]]);
    let ra = if cmd_flags & 0x80 != 0 { "Request" } else { "Answer" };
    let c = match cmd_name(cmd) {
        Some(n) => format!("{n}-{ra} ({cmd})"),
        None => format!("{ra} ({cmd})"),
    };
    s.add_str(f.cmd_code, &c);
    let a = match app_name(app) {
        Some(n) => format!("{n} ({app})"),
        None => format!("{app}"),
    };
    s.add_str(f.app_id, &a);
    if msg.len() > 20 {
        parse_avps(s, &msg[20..]);
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DiameterTcp {
    pb: ParserBuf,
}

impl Parser for DiameterTcp {
    fn parse(&mut self, s: &mut Session, d: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, d) {
            return ParserRc::Unregister;
        }
        while pb.len(which) >= 20 {
            let msg = pb.data(which);
            if msg[0] != 1 {
                return ParserRc::Unregister;
            }
            let ml = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
            if ml < 20 || ml > pb.buf_max {
                return ParserRc::Unregister;
            }
            if msg.len() < ml {
                return ParserRc::Continue;
            }
            decode_message(s, &msg[..ml]);
            pb.del(which, ml);
        }
        ParserRc::Continue
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DiameterSctp;

impl Parser for DiameterSctp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < 20 {
            return ParserRc::Continue;
        }
        if d[0] != 1 {
            return ParserRc::Unregister;
        }
        let ml = ((d[1] as usize) << 16) | ((d[2] as usize) << 8) | d[3] as usize;
        if ml < 20 || ml > d.len() {
            return ParserRc::Unregister;
        }
        decode_message(s, &d[..ml]);
        ParserRc::Continue
    }
}

fn validate(d: &[u8]) -> bool {
    if d.len() < 20 || d[0] != 1 {
        return false;
    }
    let ml = ((d[1] as usize) << 16) | ((d[2] as usize) << 8) | d[3] as usize;
    if !(20..=MAX_MSG_LEN).contains(&ml) || d[4] & 0x0f != 0 {
        return false;
    }
    d[5] != 0 || d[6] != 0 || d[7] != 0
}

fn tcp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if !validate(d) || s.has_protocol("diameter") {
        return;
    }
    s.add_protocol("diameter");
    s.register_parser("diameter", Box::new(DiameterTcp { pb: ParserBuf::new(2048, MAX_MSG_LEN) }));
}

fn sctp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if !validate(d) || s.has_protocol("diameter") {
        return;
    }
    s.add_protocol("diameter");
    s.register_parser("diameter", Box::new(DiameterSctp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<DiameterTcp>();
    crate::spill::register_parser::<DiameterSctp>();
    let mut d = |kind: &str, exp: &str, fr: &str, db: &str, help: &str, t: FieldType| c.fields.define("diameter", kind, exp, fr, db, help, t, flags::CNT);
    let origin_host = d("termfield", "diameter.origin-host", "Origin Host", "diameter.originHost", "Diameter Origin-Host AVP", FieldType::StrGHash);
    let origin_realm = d("termfield", "diameter.origin-realm", "Origin Realm", "diameter.originRealm", "Diameter Origin-Realm AVP", FieldType::StrGHash);
    let dest_host = d("termfield", "diameter.dest-host", "Dest Host", "diameter.destHost", "Diameter Destination-Host AVP", FieldType::StrGHash);
    let dest_realm = d("termfield", "diameter.dest-realm", "Dest Realm", "diameter.destRealm", "Diameter Destination-Realm AVP", FieldType::StrGHash);
    let session_id = d("termfield", "diameter.session-id", "Session ID", "diameter.sessionId", "Diameter Session-Id AVP", FieldType::StrGHash);
    // category: user
    let user_name = d("termfield", "diameter.user", "User", "diameter.user", "Diameter User-Name AVP", FieldType::StrGHash);
    let cmd_code = d("termfield", "diameter.cmd", "Command", "diameter.cmd", "Diameter Command Code", FieldType::StrGHash);
    let app_id = d("termfield", "diameter.app", "Application", "diameter.app", "Diameter Application ID", FieldType::StrGHash);
    let result_code = d(
        "integer",
        "diameter.resultCode",
        "Result Code",
        "diameter.resultCode",
        "Diameter Result-Code AVP (268): 2xxx success, 3xxx protocol error, 4xxx transient failure, 5xxx permanent failure",
        FieldType::IntGHash,
    );
    let _ = FIELDS.set(F { origin_host, origin_realm, dest_host, dest_realm, session_id, user_name, cmd_code, app_id, result_code });

    c.port("diameter", "", 3868, PORT_TCP, tcp_classify);
    c.port("diameter", "", 5658, PORT_TCP, tcp_classify);
    c.port("diameter", "", 3868, PORT_SCTP, sctp_classify);
    c.port("diameter", "", 5658, PORT_SCTP, sctp_classify);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    // CER: Origin-Host "a.b", Result-Code 2001 (in an answer-like test)
    const CER: &str = "01 00002c 80 000101 00000000 00000001 00000002 00000108 40 00000b 612e6200 0000010c 40 00000c 000007d1";

    #[test]
    fn cer() {
        let d = hex(CER);
        let mut s = session_with(6, 40000, 3868);
        super::tcp_classify(&mut s, &d, 0, "");
        s.process_data(&d[..10], 0);
        s.process_data(&d[10..], 0);
        assert_eq!(strs(&s, "diameter.cmd"), ["Capabilities-Exchange-Request (257)"]);
        assert_eq!(strs(&s, "diameter.app"), ["Common (0)"]);
        assert_eq!(strs(&s, "diameter.origin-host"), ["a.b"]);
        assert_eq!(ints(&s, "diameter.resultCode"), [2001]);
    }

    #[test]
    fn robustness() {
        let d = hex(CER);
        fuzz_classifier_seed(&d, || session_with(6, 40000, 3868), super::tcp_classify);
        fuzz_classifier_seed(&d, || session_with(132, 40000, 3868), super::sctp_classify);
    }
}
