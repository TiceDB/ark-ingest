//! DNP3 link/application layer (parsers/dnp3.c).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    src: FieldId,
    dst: FieldId,
    func: FieldId,
    func_name: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const MIN_LEN: usize = 10;

fn func_name(code: u8) -> Option<&'static str> {
    const LOW: [&str; 34] = [
        "Confirm",
        "Read",
        "Write",
        "Select",
        "Operate",
        "DirectOperate",
        "DirectOperateNoAck",
        "ImmediateFreeze",
        "ImmediateFreezeNoAck",
        "FreezeClear",
        "FreezeClearNoAck",
        "FreezeAtTime",
        "FreezeAtTimeNoAck",
        "ColdRestart",
        "WarmRestart",
        "InitializeData",
        "InitializeApplication",
        "StartApplication",
        "StopApplication",
        "SaveConfiguration",
        "EnableUnsolicited",
        "DisableUnsolicited",
        "AssignClass",
        "DelayMeasure",
        "RecordCurrentTime",
        "OpenFile",
        "CloseFile",
        "DeleteFile",
        "GetFileInfo",
        "AuthenticateFile",
        "AbortFile",
        "ActivateConfig",
        "AuthenticateRequest",
        "AuthenticateError",
    ];
    match code {
        129 => Some("Response"),
        130 => Some("UnsolicitedResponse"),
        131 => Some("AuthenticateResponse"),
        _ => LOW.get(code as usize).copied(),
    }
}

/// Total frame length for a link-layer length byte (header + user data + per-16-byte CRCs).
fn total_len(pdu_len: u8) -> usize {
    let user = pdu_len as usize - 5;
    10 + user + user.div_ceil(16) * 2
}

/// `dnp3_parse_frame`: `frame` is the whole frame; parsing starts after start bytes + length.
fn parse_frame(s: &mut Session, frame: &[u8]) {
    let f = FIELDS.get().unwrap();
    let mut b = Bsb::new(frame);
    b.skip(3);
    b.skip(1); // ctrl
    let dst = b.lu16().unwrap_or(0);
    let src = b.lu16().unwrap_or(0);
    s.add_int(f.src, src as i32);
    s.add_int(f.dst, dst as i32);
    b.skip(2); // header CRC
    if b.remaining() >= 3 {
        b.skip(1);
        b.skip(1);
        let code = b.u8().unwrap_or(0);
        s.add_int(f.func, code as i32);
        if let Some(n) = func_name(code) {
            s.add_str(f.func_name, n);
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Dnp3Tcp {
    pb: ParserBuf,
}

impl Parser for Dnp3Tcp {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, data) {
            s.add_tag("dnp3:frame-too-long");
            return ParserRc::Unregister;
        }
        while pb.len(which) >= MIN_LEN {
            let b = pb.data(which);
            if b[0] != 0x05 || b[1] != 0x64 {
                let n = b.len();
                match (1..n - 1).find(|&i| b[i] == 0x05 && b[i + 1] == 0x64) {
                    Some(i) => {
                        pb.del(which, i);
                        continue;
                    }
                    None => {
                        pb.del(which, n - 1);
                        return ParserRc::Continue;
                    }
                }
            }
            let pdu_len = b[2];
            if pdu_len < 5 {
                pb.del(which, 2);
                continue;
            }
            let total = total_len(pdu_len);
            if total > b.len() {
                return ParserRc::Continue;
            }
            parse_frame(s, &b[..total]);
            pb.del(which, total);
        }
        ParserRc::Continue
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Dnp3Udp;

impl Parser for Dnp3Udp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < MIN_LEN || d[0] != 0x05 || d[1] != 0x64 || d[2] < 5 {
            return ParserRc::Continue;
        }
        let total = total_len(d[2]);
        if total > d.len() {
            return ParserRc::Continue;
        }
        parse_frame(s, &d[..total]);
        ParserRc::Continue
    }
}

fn looks_valid(s: &Session, d: &[u8]) -> bool {
    d.len() >= MIN_LEN && d[0] == 0x05 && d[1] == 0x64 && d[2] >= 5 && !s.has_protocol("dnp3")
}

fn tcp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if !looks_valid(s, d) {
        return;
    }
    s.add_protocol("dnp3");
    s.register_parser("dnp3", Box::new(Dnp3Tcp { pb: ParserBuf::default() }));
}

fn udp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if !looks_valid(s, d) {
        return;
    }
    s.add_protocol("dnp3");
    s.register_parser("dnp3", Box::new(Dnp3Udp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Dnp3Tcp>();
    crate::spill::register_parser::<Dnp3Udp>();
    c.tcp("dnp3", "", 0, b"\x05\x64", tcp_classify);
    c.udp("dnp3", "", 0, b"\x05\x64", udp_classify);
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::IntGHash, flags::CNT);
    let src = r.define("dnp3", "integer", "dnp3.src", "DNP3 Source Address", "dnp3.src", "DNP3 Source Addresses", t, fl);
    let dst = r.define("dnp3", "integer", "dnp3.dst", "DNP3 Destination Address", "dnp3.dst", "DNP3 Destination Addresses", t, fl);
    let func = r.define("dnp3", "integer", "dnp3.func", "DNP3 Function Code", "dnp3.func", "DNP3 Function Codes", t, fl);
    let func_name = r.define(
        "dnp3",
        "termfield",
        "dnp3.funcName",
        "DNP3 Function Name",
        "dnp3.funcName",
        "DNP3 Function Code Names (Read, Write, DirectOperate, Response, etc)",
        FieldType::StrGHash,
        fl,
    );
    let _ = FIELDS.set(F { src, dst, func, func_name });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    // Read request: len 0x0b (6 user bytes), dst 1, src 3
    const FRAME: &str = "0564 0bc4 0100 0300 0000 c0c1 01 3c0206 0000";

    #[test]
    fn read_request() {
        let mut s = session_with(6, 40000, 20000);
        let f = hex(FRAME);
        tcp_classify(&mut s, &f, 0, "");
        // leading garbage forces a resync
        let mut d = vec![0xaa, 0xbb];
        d.extend_from_slice(&f);
        s.process_data(&d, 0);
        assert_eq!(ints(&s, "dnp3.src"), vec![3]);
        assert_eq!(ints(&s, "dnp3.dst"), vec![1]);
        assert_eq!(ints(&s, "dnp3.func"), vec![1]);
        assert_eq!(strs(&s, "dnp3.funcName"), vec!["Read"]);
    }

    #[test]
    fn corpus() {
        assert_pcap("dnp3_synthetic", &["\"dnp3\"", "\"funcName\""]);
    }

    #[test]
    fn robustness() {
        let f = hex(FRAME);
        fuzz_classifier_seed(&f, || session_with(6, 40000, 20000), tcp_classify);
        fuzz_classifier_seed(&f, || session_with(17, 40000, 20000), udp_classify);
    }
}
