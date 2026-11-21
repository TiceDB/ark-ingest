//! Modbus/TCP (parsers/modbus.c).

use std::sync::OnceLock;

use super::{ParserBuf, ParserInit, Parser, ParserRc, PORT_TCP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    unit_id: FieldId,
    transaction_id: FieldId,
    protocol_id: FieldId,
    function_code: FieldId,
    exception_code: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const HEADER_LEN: usize = 7;

#[derive(serde::Serialize, serde::Deserialize)]
struct Modbus {
    pb: ParserBuf,
}

impl Parser for Modbus {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let f = FIELDS.get().unwrap();
        let pb = &mut self.pb;
        pb.state[which] += 1;
        if !pb.add(which, data) {
            s.add_tag("modbus:frame-too-long");
            return ParserRc::Unregister;
        }
        while pb.len(which) >= HEADER_LEN {
            let b = pb.data(which);
            let transaction_id = u16::from_be_bytes([b[0], b[1]]);
            let protocol_id = u16::from_be_bytes([b[2], b[3]]);
            if protocol_id != 0 {
                return ParserRc::Unregister;
            }
            let mlen = u16::from_be_bytes([b[4], b[5]]) as usize;
            if !(2..=255).contains(&mlen) {
                return ParserRc::Unregister;
            }
            if mlen > b.len() - 6 {
                return ParserRc::Continue;
            }
            let unit_id = b[6];
            let mut function_code = b[7];
            if which as i32 == pb.server_which && function_code & 0x80 != 0 {
                function_code &= 0x7f;
                if mlen >= 3 {
                    s.add_int(f.exception_code, b[8] as i32);
                }
            }
            if which as i32 != pb.server_which {
                s.add_int(f.transaction_id, transaction_id as i32);
                s.add_int(f.function_code, function_code as i32);
            }
            if pb.state[which] == 1 {
                s.add_int(f.unit_id, unit_id as i32);
                s.add_int(f.protocol_id, protocol_id as i32);
            }
            pb.del(which, 6 + mlen);
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < HEADER_LEN {
        return;
    }
    let protocol_id = u16::from_be_bytes([d[2], d[3]]);
    let mlen = u16::from_be_bytes([d[4], d[5]]) as i64;
    if protocol_id != 0 || mlen - 1 != len as i64 - 7 {
        return;
    }
    if s.has_protocol("modbus") {
        return;
    }
    s.add_protocol("modbus");
    let pb = ParserBuf { server_which: if s.port2 == 502 { 1 } else { 0 }, ..ParserBuf::default() };
    s.register_parser("modbus", Box::new(Modbus { pb }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Modbus>();
    c.port("modbus", "", 502, PORT_TCP, classify);
    let r = &mut *c.fields;
    let unit_id = r.define("modbus", "integer", "modbus.unitid", "Modbus Unit ID", "modbus.unitid", "Modbus Unit ID", FieldType::Int, 0);
    let transaction_id = r.define(
        "modbus",
        "integer",
        "modbus.transactionid",
        "Modbus Transaction IDs",
        "modbus.transactionid",
        "Modbus Transaction IDs",
        FieldType::IntGHash,
        flags::CNT,
    );
    let protocol_id = r.define(
        "modbus",
        "integer",
        "modbus.protocolid",
        "Modbus Protocol ID",
        "modbus.protocolid",
        "Modbus Protocol ID (should always be 0)",
        FieldType::Int,
        0,
    );
    let function_code = r.define(
        "modbus",
        "integer",
        "modbus.funccode",
        "Modbus Function Code",
        "modbus.funccode",
        "Modbus Function Codes",
        FieldType::IntGHash,
        flags::CNT,
    );
    let exception_code = r.define(
        "modbus",
        "integer",
        "modbus.exccode",
        "Modbus Exception Code",
        "modbus.exccode",
        "Modbus Exception Codes",
        FieldType::IntGHash,
        flags::CNT,
    );
    let _ = FIELDS.set(F { unit_id, transaction_id, protocol_id, function_code, exception_code });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    const REQ: [u8; 12] = [0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x11, 0x03, 0x00, 0x6b, 0x00, 0x03];

    #[test]
    fn request_and_exception() {
        let mut s = session_with(6, 40000, 502);
        classify(&mut s, &REQ, 0, "");
        assert!(s.has_protocol("modbus"));
        s.process_data(&REQ, 0);
        s.process_data(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x11, 0x83, 0x02], 1);
        assert_eq!(ints(&s, "modbus.transactionid"), vec![1]);
        assert_eq!(ints(&s, "modbus.funccode"), vec![3]);
        assert_eq!(ints(&s, "modbus.exccode"), vec![2]);
        assert_eq!(ints(&s, "modbus.unitid"), vec![17]);
    }

    #[test]
    fn corpus() {
        assert_pcap("modbus", &["\"modbus\"", "\"funccode\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&REQ, || session_with(6, 40000, 502), classify);
    }
}
