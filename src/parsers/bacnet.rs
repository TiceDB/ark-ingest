//! BACnet/IP (parsers/bacnet.c): BVLC + NPDU + APDU service/object-name extraction.

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{ParserInit, Parser, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    function: FieldId,
    service: FieldId,
    apdu_type: FieldId,
    object_name: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const BVLC_FUNCTIONS: [&str; 13] = [
    "result",
    "write-bdt",
    "read-bdt",
    "read-bdt-ack",
    "forwarded-npdu",
    "register-foreign-device",
    "read-fdt",
    "read-fdt-ack",
    "delete-fdt-entry",
    "distribute-broadcast",
    "original-unicast",
    "original-broadcast",
    "secured-bvll",
];

const APDU_SERVICES: [&str; 30] = [
    "acknowledge-alarm",
    "confirmed-cov-notification",
    "confirmed-event-notification",
    "get-alarm-summary",
    "get-enrollment-summary",
    "subscribe-cov",
    "atomic-read-file",
    "atomic-write-file",
    "add-list-element",
    "remove-list-element",
    "create-object",
    "delete-object",
    "read-property",
    "read-property-conditional",
    "read-property-multiple",
    "write-property",
    "write-property-multiple",
    "device-communication-control",
    "confirmed-private-transfer",
    "confirmed-text-message",
    "reinitialize-device",
    "vt-open",
    "vt-close",
    "vt-data",
    "authenticate",
    "request-key",
    "read-range",
    "life-safety-operation",
    "subscribe-cov-property",
    "get-event-information",
];

const UNCONFIRMED_SERVICES: [&str; 10] = [
    "i-am",
    "i-have",
    "unconfirmed-cov-notification",
    "unconfirmed-event-notification",
    "unconfirmed-private-transfer",
    "unconfirmed-text-message",
    "time-synchronization",
    "who-has",
    "who-is",
    "utc-time-synchronization",
];

const APDU_TYPES: [&str; 8] =
    ["confirmed-request", "unconfirmed-request", "simple-ack", "complex-ack", "segment-ack", "error", "reject", "abort"];

/// `bacnet_parse_object_name`: first CharacterString (application tag 7 / context tag 3).
fn parse_object_name(s: &mut Session, b: &mut Bsb) {
    let f = FIELDS.get().unwrap();
    while b.remaining() >= 3 {
        let tag = b.u8().unwrap_or(0);
        let len_byte = tag & 0x07;
        if tag & 0xf8 != 0x70 && tag & 0xf8 != 0x38 {
            continue;
        }
        let str_len: u32 = if len_byte == 5 {
            if b.remaining() < 1 {
                return;
            }
            let ext = b.u8().unwrap_or(0);
            if ext < 254 {
                ext as u32
            } else if ext == 254 {
                if b.remaining() < 2 {
                    return;
                }
                b.u16().unwrap_or(0) as u32
            } else {
                if b.remaining() < 4 {
                    return;
                }
                b.u32().unwrap_or(0)
            }
        } else if len_byte < 5 {
            len_byte as u32
        } else {
            continue;
        };
        if str_len < 1 || (b.remaining() as u64) < str_len as u64 {
            return;
        }
        b.skip(1); // charset
        let n = (str_len - 1) as usize;
        if n > 0 && n <= b.remaining() {
            s.add_string(f.object_name, &b.work()[..n]);
        }
        return;
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Bacnet;

impl Parser for Bacnet {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        let f = FIELDS.get().unwrap();
        let mut b = Bsb::new(data);
        if b.remaining() < 4 {
            return ParserRc::Continue;
        }
        let typ = b.u8().unwrap_or(0);
        let func = b.u8().unwrap_or(0);
        let blen = b.u16().unwrap_or(0) as usize;
        if blen < 4 || blen > data.len() {
            return ParserRc::Continue;
        }
        if typ != 0x81 && typ != 0x82 {
            return ParserRc::Continue;
        }
        if let Some(name) = BVLC_FUNCTIONS.get(func as usize) {
            s.add_str(f.function, name);
        }
        if func == 0x04 {
            b.skip(if typ == 0x81 { 6 } else { 18 });
        }
        if func != 0x0a && func != 0x0b && func != 0x04 && func != 0x09 {
            return ParserRc::Continue;
        }
        if b.remaining() < 2 {
            return ParserRc::Continue;
        }
        let version = b.u8().unwrap_or(0);
        let control = b.u8().unwrap_or(0);
        if b.is_error() || version != 1 {
            return ParserRc::Continue;
        }
        if control & 0x20 != 0 {
            b.skip(2);
            let dlen = b.u8().unwrap_or(0);
            b.skip(dlen as i64);
            if b.is_error() {
                return ParserRc::Continue;
            }
        }
        if control & 0x08 != 0 {
            b.skip(2);
            let slen = b.u8().unwrap_or(0);
            b.skip(slen as i64);
            if b.is_error() {
                return ParserRc::Continue;
            }
        }
        if control & 0x20 != 0 {
            b.skip(1);
        }
        if control & 0x80 != 0 {
            return ParserRc::Continue;
        }
        if b.remaining() < 1 {
            return ParserRc::Continue;
        }
        let type_byte = b.u8().unwrap_or(0);
        let apdu_type = type_byte & 0xf0;
        if let Some(t) = APDU_TYPES.get((apdu_type >> 4) as usize) {
            s.add_str(f.apdu_type, t);
        }
        match apdu_type {
            0x00 => {
                b.skip(2);
                if type_byte & 0x08 != 0 {
                    b.skip(2);
                }
                if b.remaining() >= 1 {
                    let choice = b.u8().unwrap_or(0);
                    if let Some(n) = APDU_SERVICES.get(choice as usize) {
                        s.add_str(f.service, n);
                    }
                }
            }
            0x10 => {
                if b.remaining() >= 1 {
                    let choice = b.u8().unwrap_or(0);
                    if let Some(n) = UNCONFIRMED_SERVICES.get(choice as usize) {
                        s.add_str(f.service, n);
                    }
                    if choice <= 1 || choice == 7 {
                        parse_object_name(s, &mut b);
                    }
                }
            }
            0x30 => {
                b.skip(1);
                if type_byte & 0x08 != 0 {
                    b.skip(2);
                }
                if b.remaining() >= 1 {
                    let choice = b.u8().unwrap_or(0);
                    if choice == 12 || choice == 14 {
                        parse_object_name(s, &mut b);
                    }
                }
            }
            _ => {}
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("bacnet") {
        return;
    }
    let len = d.len();
    if len < 4 || (d[0] != 0x81 && d[0] != 0x82) {
        return;
    }
    let blen = ((d[2] as usize) << 8) | d[3] as usize;
    if blen < 4 || blen > len || d[1] > 0x0c {
        return;
    }
    s.add_protocol("bacnet");
    s.register_parser("bacnet", Box::new(Bacnet));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Bacnet>();
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::StrGHash, flags::CNT);
    let function = r.define("bacnet", "termfield", "bacnet.function", "Function", "bacnet.function", "BACnet BVLC function", t, fl);
    let service = r.define("bacnet", "termfield", "bacnet.service", "Service", "bacnet.service", "BACnet APDU service", t, fl);
    let apdu_type = r.define("bacnet", "termfield", "bacnet.apdu-type", "APDU Type", "bacnet.apduType", "BACnet APDU type", t, fl);
    let object_name =
        r.define("bacnet", "termfield", "bacnet.object-name", "Object Name", "bacnet.objectName", "BACnet object name", t, fl);
    let _ = FIELDS.set(F { function, service, apdu_type, object_name });
    c.udp("bacnet", "", 0, b"\x81", classify);
    c.udp("bacnet", "", 0, b"\x82", classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    #[test]
    fn i_am_and_who_has() {
        let mut s = session_with(17, 47808, 47808);
        // original-broadcast, NPDU v1, unconfirmed who-has with object name "AB"
        let pkt = hex("810b 0010 0100 1007 3d03 00 41 42 00 00 00");
        classify(&mut s, &pkt, 0, "");
        s.process_data(&pkt, 0);
        assert_eq!(strs(&s, "bacnet.function"), vec!["original-broadcast"]);
        assert_eq!(strs(&s, "bacnet.apdu-type"), vec!["unconfirmed-request"]);
        assert_eq!(strs(&s, "bacnet.service"), vec!["who-has"]);
        assert_eq!(strs(&s, "bacnet.object-name"), vec!["AB"]);
    }

    #[test]
    fn corpus() {
        assert_pcap("bacnet-stack-services", &["\"bacnet\"", "\"apduType\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&hex("810a 0011 0104 0002 0c0c 0200 0001 1955"), || session_with(17, 47808, 47808), classify);
    }
}
