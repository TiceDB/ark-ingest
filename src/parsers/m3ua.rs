//! M2UA / M3UA for SS7 over SIGTRAN (parsers/m3ua.c). Dispatches MTP3 user data by service indicator
//! to sub-parsers registered under "m3ua" (03 = SCCP in tcap.rs, 04 = TUP, 05 = ISUP).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{sub_rc, Parser, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

static SI_FIELD: OnceLock<FieldId> = OnceLock::new();

/// Returns the MTP3 message inside an M2UA DATA message.
fn parse_m2ua(d: &[u8]) -> Option<&[u8]> {
    if d.len() < 8 {
        return None;
    }
    let (version, class, typ) = (d[0], d[2], d[3]);
    let ml = u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as usize;
    if version != 1 || class != 6 || typ != 1 || ml < 8 || ml > d.len() {
        return None;
    }
    let mut b = Bsb::new(&d[8..ml]);
    while b.remaining() >= 4 {
        let tag = b.u16().unwrap_or(0);
        let pl = b.u16().unwrap_or(0) as i32;
        if pl < 4 || b.is_error() {
            return None;
        }
        let dl = pl - 4;
        if (tag == 0x0300 || tag == 0x0301) && b.remaining() as i32 >= dl {
            let w = &b.work()[..dl as usize];
            if tag == 0x0301 {
                if dl < 2 {
                    return None;
                }
                return Some(&w[1..]);
            }
            return Some(w);
        }
        b.skip(((dl + 3) & !3) as i64);
    }
    None
}

/// MTP3 header: returns (si, user data).
fn parse_mtp3(d: &[u8]) -> Option<(i32, &[u8])> {
    if d.len() < 5 {
        return None;
    }
    Some(((d[0] & 0x0f) as i32, &d[5..]))
}

/// Returns (si, user data) from an M3UA DATA message.
fn parse_m3ua(d: &[u8]) -> Option<(i32, &[u8])> {
    if d.len() < 8 {
        return None;
    }
    let (version, class, typ) = (d[0], d[2], d[3]);
    let ml = u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as usize;
    if version != 1 || class != 1 || typ != 1 || ml < 8 || ml > d.len() {
        return None;
    }
    let mut b = Bsb::new(&d[8..ml]);
    while b.remaining() >= 4 {
        let tag = b.u16().unwrap_or(0);
        let pl = b.u16().unwrap_or(0) as i32;
        if pl < 4 || b.is_error() {
            return None;
        }
        let dl = pl - 4;
        if tag == 0x0210 && dl >= 12 && b.remaining() as i32 >= dl {
            b.skip(8);
            let si = b.u8().unwrap_or(0) as i32;
            b.skip(3);
            return Some((si, &b.work()[..(dl - 12) as usize]));
        }
        if tag == 0x0002 || tag == 0x0003 {
            let li = if tag == 0x0003 { 1 } else { 0 };
            if dl > li && b.remaining() as i32 >= dl {
                return parse_mtp3(&b.work()[li as usize..dl as usize]);
            }
        }
        b.skip(((dl + 3) & !3) as i64);
    }
    None
}

/// Sub-parser that only tags the protocol named by `uw` (keeps the parser registered).
fn protocol_sub(s: &mut Session, uw: &'static str, _d: &[u8], _which: usize) -> ParserRc {
    s.add_protocol(uw);
    ParserRc::Continue
}

#[derive(serde::Serialize, serde::Deserialize)]
struct M3ua {
    m2ua: bool,
}

impl Parser for M3ua {
    fn parse(&mut self, s: &mut Session, d: &[u8], which: usize) -> ParserRc {
        if d.len() < 8 || d[0] != 1 {
            return ParserRc::Unregister;
        }
        let (class, typ) = if self.m2ua { (6, 1) } else { (1, 1) };
        if d[2] != class || d[3] != typ {
            return ParserRc::Continue;
        }
        let r = if self.m2ua {
            let Some(mtp3) = parse_m2ua(d) else { return ParserRc::Unregister };
            parse_mtp3(mtp3)
        } else {
            parse_m3ua(d)
        };
        let Some((si, user)) = r else { return ParserRc::Unregister };
        if si < 0 {
            return ParserRc::Unregister;
        }
        s.add_int(*SI_FIELD.get().unwrap(), si);
        let key = format!("{si:02x}");
        match sub_rc("m3ua", key.as_bytes()) {
            Some((f, uw)) => f(s, uw, user, which),
            None => ParserRc::Unregister,
        }
    }
}

fn classify_m2ua(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 8 || s.has_protocol("m2ua") || d[0] != 1 {
        return;
    }
    s.add_protocol("m2ua");
    s.register_parser("m2ua", Box::new(M3ua { m2ua: true }));
}

fn classify_m3ua(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 8 || s.has_protocol("m3ua") || d[0] != 1 {
        return;
    }
    s.add_protocol("m3ua");
    s.register_parser("m3ua", Box::new(M3ua { m2ua: false }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<M3ua>();
    c.sctp_protocol("m2ua", "", 2, classify_m2ua);
    c.sctp_protocol("m3ua", "", 3, classify_m3ua);
    c.register_sub_rc("m3ua", b"04", protocol_sub, "tup");
    c.register_sub_rc("m3ua", b"05", protocol_sub, "isup");
    let si = c.fields.define("m3ua", "integer", "m3ua.si", "Service Indicator", "m3ua.si", "MTP3 Service Indicator", FieldType::IntGHash, flags::CNT);
    let _ = SI_FIELD.set(si);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    // M3UA DATA, protocol data: OPC 1, DPC 2, SI 5 (ISUP)
    const DATA: &str = "01 00 01 01 00000020 0210 0018 00000001 00000002 05 02 00 01 0102030405060708";

    #[test]
    fn isup() {
        let d = hex(DATA);
        let mut s = session_with(132, 2905, 2905);
        super::classify_m3ua(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert!(s.has_protocol("m3ua"));
        assert!(s.has_protocol("isup"));
        assert_eq!(ints(&s, "m3ua.si"), [5]);
        assert_pcap("m3ua_synthetic", &["\"m3ua\"", "\"camel\""]);
    }

    #[test]
    fn robustness() {
        let d = hex(DATA);
        fuzz_classifier_seed(&d, || session_with(132, 2905, 2905), super::classify_m3ua);
        let mut m2 = hex("01 00 06 01 00000018 0300 0010 83 01020304 0506070809 00 00 00");
        m2[7] = m2.len() as u8;
        fuzz_classifier_seed(&m2, || session_with(132, 2904, 2904), super::classify_m2ua);
    }
}
