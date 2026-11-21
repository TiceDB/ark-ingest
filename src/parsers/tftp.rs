//! TFTP (parsers/tftp.c).

use std::sync::OnceLock;

use super::{Parser, ParserInit, ParserRc, PORT_UDP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    opcode: FieldId,
    filename: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

const OPCODES: [&str; 6] = ["", "rrq", "wrq", "data", "ack", "error"];

#[derive(serde::Serialize, serde::Deserialize)]
struct Tftp;

impl Parser for Tftp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < 4 {
            return ParserRc::Continue;
        }
        let f = FIELDS.get().unwrap();
        let opcode = ((d[0] as usize) << 8) | d[1] as usize;
        if (1..OPCODES.len()).contains(&opcode) {
            s.add_str(f.opcode, OPCODES[opcode]);
        }
        if opcode == 1 || opcode == 2 {
            let fname = &d[2..];
            let n = fname.iter().position(|&c| c == 0).unwrap_or(fname.len());
            if n > 0 {
                s.add_string(f.filename, &fname[..n]);
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("tftp") {
        return;
    }
    let len = d.len();
    if len < 4 || (s.port1 != 69 && s.port2 != 69) {
        return;
    }
    let opcode = ((d[0] as u16) << 8) | d[1] as u16;
    if !(1..=5).contains(&opcode) {
        return;
    }
    if opcode == 1 || opcode == 2 {
        let Some(fname_end) = d[2..].iter().position(|&c| c == 0).map(|p| p + 2) else { return };
        if fname_end < 3 {
            return;
        }
        let Some(mode_end) = d[fname_end + 1..].iter().position(|&c| c == 0).map(|p| p + fname_end + 1) else {
            return;
        };
        if mode_end <= fname_end + 1 {
            return;
        }
    }
    s.add_protocol("tftp");
    s.register_parser("tftp", Box::new(Tftp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Tftp>();
    let opcode = c.fields.define(
        "tftp",
        "termfield",
        "tftp.opcode",
        "Opcode",
        "tftp.opcode",
        "TFTP opcode (rrq, wrq, data, ack, error)",
        FieldType::StrGHash,
        flags::CNT,
    );
    let filename = c.fields.define("tftp", "termfield", "tftp.filename", "Filename", "tftp.filename", "TFTP filename", FieldType::StrGHash, flags::CNT);
    let _ = FIELDS.set(F { opcode, filename });
    c.port("tftp", "", 69, PORT_UDP, classify);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    #[test]
    fn rrq() {
        let mut s = session_with(17, 50000, 69);
        let d = b"\x00\x01boot.img\x00octet\x00";
        super::classify(&mut s, d, 0, "");
        s.process_data(d, 0);
        assert!(s.has_protocol("tftp"));
        assert_eq!(strs(&s, "tftp.opcode"), ["rrq"]);
        assert_eq!(strs(&s, "tftp.filename"), ["boot.img"]);
        assert_pcap("tftp_rrq", &["\"tftp\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(b"\x00\x01boot.img\x00octet\x00", || session_with(17, 50000, 69), super::classify);
    }
}
