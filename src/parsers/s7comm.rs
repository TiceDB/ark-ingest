//! S7comm / S7comm-plus over TPKT/COTP (parsers/s7comm.c).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    rosctr: FieldId,
    func: FieldId,
    func_name: FieldId,
    pdu_ref: FieldId,
    error_class: FieldId,
    error_code: FieldId,
    opcode: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const TPKT_HDR_LEN: usize = 4;
const S7COMM_HDR_LEN: usize = 10;

fn func_name(code: u8) -> Option<&'static str> {
    Some(match code {
        0x00 => "CPU services",
        0x04 => "Read Var",
        0x05 => "Write Var",
        0x1a => "Request download",
        0x1b => "Download block",
        0x1c => "Download ended",
        0x1d => "Start upload",
        0x1e => "Upload",
        0x1f => "End upload",
        0x28 => "PLC Control",
        0x29 => "PLC Stop",
        0xf0 => "Setup communication",
        _ => return None,
    })
}

fn parse_pdu(s: &mut Session, b: &mut Bsb) {
    let f = FIELDS.get().unwrap();
    let Some(proto) = b.u8() else { return };
    if proto == 0x32 {
        if !s.has_protocol("s7comm") {
            s.add_protocol("s7comm");
        }
        if b.remaining() < S7COMM_HDR_LEN - 1 {
            return;
        }
        let rosctr = b.u8().unwrap_or(0);
        s.add_int(f.rosctr, rosctr as i32);
        b.skip(2);
        let pdu_ref = b.u16().unwrap_or(0);
        s.add_int(f.pdu_ref, pdu_ref as i32);
        let param_len = b.u16().unwrap_or(0);
        b.skip(2);
        if b.is_error() {
            return;
        }
        if rosctr == 2 || rosctr == 3 {
            let class = b.u8().unwrap_or(0);
            let code = b.u8().unwrap_or(0);
            if class != 0 {
                s.add_int(f.error_class, class as i32);
            }
            if code != 0 {
                s.add_int(f.error_code, code as i32);
            }
        }
        if param_len >= 1 && b.remaining() >= 1 {
            let fc = b.u8().unwrap_or(0);
            s.add_int(f.func, fc as i32);
            if let Some(n) = func_name(fc) {
                s.add_str(f.func_name, n);
            }
        }
    } else if proto == 0x72 {
        if !s.has_protocol("s7comm-plus") {
            s.add_protocol("s7comm-plus");
        }
        if b.remaining() < 4 {
            return;
        }
        b.skip(1);
        b.skip(2);
        let digest_len = b.u8().unwrap_or(0);
        if b.is_error() {
            return;
        }
        b.skip(digest_len as i64);
        if b.remaining() >= 1 {
            let op = b.u8().unwrap_or(0);
            s.add_int(f.opcode, op as i32);
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct S7comm {
    pb: ParserBuf,
}

impl Parser for S7comm {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, data) {
            s.add_tag("s7comm:frame-too-long");
            return ParserRc::Unregister;
        }
        while pb.len(which) >= TPKT_HDR_LEN {
            let buf = pb.data(which);
            if buf[0] != 3 {
                return ParserRc::Unregister;
            }
            let tpkt_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if tpkt_len < TPKT_HDR_LEN || tpkt_len > pb.buf_max {
                return ParserRc::Unregister;
            }
            if tpkt_len > buf.len() {
                return ParserRc::Continue;
            }
            let mut b = Bsb::new(&buf[TPKT_HDR_LEN..tpkt_len]);
            if b.remaining() >= 2 {
                let cotp_len = b.u8().unwrap_or(0);
                let pdu_type = b.u8().unwrap_or(0) >> 4;
                if cotp_len > 1 {
                    b.skip(cotp_len as i64 - 1);
                }
                if !b.is_error() && pdu_type == 0x0f && b.remaining() >= 1 {
                    parse_pdu(s, &mut b);
                }
            }
            pb.del(which, tpkt_len);
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("s7comm") || s.has_protocol("s7comm-plus") {
        return;
    }
    let len = d.len();
    if len < TPKT_HDR_LEN + 3 || d[0] != 3 || d[1] != 0 {
        return;
    }
    let tpkt_len = u16::from_be_bytes([d[2], d[3]]) as usize;
    if tpkt_len < 7 || tpkt_len > len {
        return;
    }
    let cotp_len = d[4] as usize;
    let pdu_type = d[5] >> 4;
    if pdu_type == 0x0e || pdu_type == 0x0d {
        let mut off = 4 + 2 + 5;
        if off >= len {
            return;
        }
        let mut found = false;
        while off + 2 < len && off < 4 + 1 + cotp_len {
            if d[off] == 0xc1 || d[off] == 0xc2 {
                found = true;
                break;
            }
            off += 2 + d[off + 1] as usize;
        }
        if !found {
            return;
        }
    } else if pdu_type == 0x0f {
        let o = 4 + 1 + cotp_len;
        if o >= len || (d[o] != 0x32 && d[o] != 0x72) {
            return;
        }
    } else {
        return;
    }
    s.register_parser("s7comm", Box::new(S7comm { pb: ParserBuf::default() }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<S7comm>();
    c.tcp("s7comm", "", 0, b"\x03\x00", classify);
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::IntGHash, flags::CNT);
    let rosctr = r.define(
        "s7comm",
        "integer",
        "s7comm.rosctr",
        "S7comm ROSCTR",
        "s7comm.rosctr",
        "S7comm Remote Operating Service Control (1=Job, 2=Ack, 3=Ack_Data, 7=Userdata)",
        t,
        fl,
    );
    let func = r.define("s7comm", "integer", "s7comm.func", "S7comm Function Code", "s7comm.func", "S7comm Function Codes", t, fl);
    let func_name = r.define(
        "s7comm",
        "termfield",
        "s7comm.funcName",
        "S7comm Function Name",
        "s7comm.funcName",
        "S7comm Function Names (Read Var, Write Var, PLC Stop, etc)",
        FieldType::StrGHash,
        fl,
    );
    let pdu_ref =
        r.define("s7comm", "integer", "s7comm.pduref", "S7comm PDU Reference", "s7comm.pduref", "S7comm PDU Reference IDs", t, fl);
    let error_class =
        r.define("s7comm", "integer", "s7comm.errorClass", "S7comm Error Class", "s7comm.errorClass", "S7comm Error Classes", t, fl);
    let error_code =
        r.define("s7comm", "integer", "s7comm.errorCode", "S7comm Error Code", "s7comm.errorCode", "S7comm Error Codes", t, fl);
    let opcode = r.define(
        "s7comm",
        "integer",
        "s7comm.opcode",
        "S7comm-plus Opcode",
        "s7comm.opcode",
        "S7comm-plus Opcodes (0x31=Request, 0x32=Response, 0x33=Notification)",
        t,
        fl,
    );
    let _ = FIELDS.set(F { rosctr, func, func_name, pdu_ref, error_class, error_code, opcode });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    // TPKT + COTP DT + S7 Job "Setup communication"
    const SETUP: &str = "0300 0019 02f080 32 01 0000 0400 0008 0000 f0 00 0001 0001 01e0";

    #[test]
    fn setup_communication() {
        let mut s = session_with(6, 40000, 102);
        let d = hex(SETUP);
        classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert!(s.has_protocol("s7comm"));
        assert_eq!(ints(&s, "s7comm.rosctr"), vec![1]);
        assert_eq!(ints(&s, "s7comm.pduref"), vec![0x400]);
        assert_eq!(ints(&s, "s7comm.func"), vec![0xf0]);
        assert_eq!(strs(&s, "s7comm.funcName"), vec!["Setup communication"]);
    }

    #[test]
    fn corpus() {
        assert_pcap("s7comm_synthetic", &["\"s7comm\"", "\"funcName\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&hex(SETUP), || session_with(6, 40000, 102), classify);
    }
}
