//! IEEE C37.118.2 synchrophasor (parsers/synchrophasor.c).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    frame_type: FieldId,
    idcode: FieldId,
    cmd: FieldId,
    station: FieldId,
    data_rate: FieldId,
    num_pmu: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const SYNC: u8 = 0xaa;
const MIN_LEN: usize = 16;
const FRAME_TYPES: [&str; 6] = ["data", "header", "cfg1", "cfg2", "command", "cfg3"];

fn parse_frame(s: &mut Session, data: &[u8]) {
    let f = FIELDS.get().unwrap();
    let len = data.len();
    if len < MIN_LEN {
        return;
    }
    let mut b = Bsb::new(data);
    if b.u8() != Some(SYNC) {
        return;
    }
    let frame_type = (b.u8().unwrap_or(0) >> 4) & 0x07;
    let frame_size = b.u16().unwrap_or(0) as usize;
    if frame_size < MIN_LEN || frame_size > len {
        return;
    }
    if let Some(n) = FRAME_TYPES.get(frame_type as usize) {
        s.add_str(f.frame_type, n);
    }
    let idcode = b.u16().unwrap_or(0);
    s.add_int(f.idcode, idcode as i32);
    b.skip(8);
    let payload_len = frame_size - MIN_LEN;
    if payload_len == 0 || b.remaining() < payload_len + 2 {
        return;
    }
    match frame_type {
        4 => {
            if payload_len >= 2 {
                let cmd = b.u16().unwrap_or(0);
                s.add_int(f.cmd, cmd as i32);
            }
        }
        2 | 3 | 5 => {
            if frame_type == 5 && payload_len >= 6 {
                b.skip(2);
            }
            if b.remaining() < 6 {
                return;
            }
            b.skip(4);
            let num_pmu = b.u16().unwrap_or(0);
            s.add_int(f.num_pmu, num_pmu as i32);
            let mut i = 0u16;
            while i < num_pmu && !b.is_error() {
                i += 1;
                if frame_type == 5 {
                    if b.remaining() < 1 {
                        break;
                    }
                    let nl = b.u8().unwrap_or(0) as usize;
                    if b.remaining() < nl {
                        break;
                    }
                    s.add_string(f.station, &b.work()[..nl]);
                    b.skip(nl as i64);
                } else {
                    if b.remaining() < 16 {
                        break;
                    }
                    let name = &b.work()[..16];
                    let mut nl = 16;
                    while nl > 0 && name[nl - 1] == b' ' {
                        nl -= 1;
                    }
                    if nl > 0 {
                        s.add_string(f.station, &name[..nl]);
                    }
                    b.skip(16);
                }
                b.skip(2);
                if frame_type == 5 {
                    b.skip(16);
                }
                b.skip(2);
                if b.remaining() < 6 {
                    break;
                }
                let phnmr = b.u16().unwrap_or(0) as i64;
                let annmr = b.u16().unwrap_or(0) as i64;
                let dgnmr = b.u16().unwrap_or(0) as i64;
                if frame_type == 5 {
                    let mut j = 0i64;
                    while j < phnmr + annmr + 16 * dgnmr && !b.is_error() {
                        j += 1;
                        let cl = b.u8().unwrap_or(0);
                        b.skip(cl as i64);
                    }
                    b.skip(12 * phnmr + 8 * annmr + 4 * dgnmr);
                    b.skip(21);
                } else {
                    b.skip(16 * phnmr + 16 * annmr + 256 * dgnmr);
                    b.skip(4 * phnmr + 4 * annmr + 4 * dgnmr);
                }
                b.skip(4);
            }
            if !b.is_error() && b.remaining() >= 2 {
                let rate = b.u16().unwrap_or(0);
                s.add_int(f.data_rate, rate as i32);
            }
        }
        _ => {}
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SynchroTcp {
    pb: ParserBuf,
}

impl Parser for SynchroTcp {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, data) {
            s.add_tag("synchrophasor:frame-too-long");
            return ParserRc::Unregister;
        }
        while pb.len(which) >= MIN_LEN {
            let b = pb.data(which);
            if b[0] != SYNC {
                match b.iter().skip(1).position(|&c| c == SYNC) {
                    Some(i) => {
                        pb.del(which, i + 1);
                        continue;
                    }
                    None => {
                        let n = b.len();
                        pb.del(which, n);
                        return ParserRc::Unregister;
                    }
                }
            }
            let frame_size = u16::from_be_bytes([b[2], b[3]]) as usize;
            if frame_size < MIN_LEN {
                pb.del(which, 1);
                continue;
            }
            if frame_size > pb.buf_max {
                return ParserRc::Unregister;
            }
            if frame_size > b.len() {
                return ParserRc::Continue;
            }
            parse_frame(s, &b[..frame_size]);
            pb.del(which, frame_size);
        }
        ParserRc::Continue
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SynchroUdp;

impl Parser for SynchroUdp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < MIN_LEN || d[0] != SYNC {
            return ParserRc::Unregister;
        }
        parse_frame(s, d);
        ParserRc::Continue
    }
}

/// Shared classifier checks; returns the frame size.
fn check(s: &Session, d: &[u8]) -> Option<usize> {
    if d.len() < MIN_LEN || s.has_protocol("synchrophasor") {
        return None;
    }
    let version = d[1] & 0x0f;
    if !(1..=2).contains(&version) || (d[1] >> 4) & 0x07 > 5 {
        return None;
    }
    let fs = u16::from_be_bytes([d[2], d[3]]) as usize;
    if fs < MIN_LEN {
        return None;
    }
    Some(fs)
}

fn tcp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if check(s, d).is_none() {
        return;
    }
    s.add_protocol("synchrophasor");
    s.register_parser("synchrophasor", Box::new(SynchroTcp { pb: ParserBuf::default() }));
}

fn udp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    match check(s, d) {
        Some(fs) if fs <= d.len() => {}
        _ => return,
    }
    s.add_protocol("synchrophasor");
    s.register_parser("synchrophasor", Box::new(SynchroUdp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<SynchroTcp>();
    crate::spill::register_parser::<SynchroUdp>();
    c.tcp("synchrophasor", "", 0, b"\xaa", tcp_classify);
    c.udp("synchrophasor", "", 0, b"\xaa", udp_classify);
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::IntGHash, flags::CNT);
    let g = "synchrophasor";
    let frame_type = r.define(
        g,
        "lotermfield",
        "synchrophasor.frameType",
        "Frame Type",
        "synchrophasor.frameType",
        "Synchrophasor frame types",
        FieldType::StrGHash,
        fl,
    );
    let idcode =
        r.define(g, "integer", "synchrophasor.idcode", "ID Code", "synchrophasor.idcode", "Synchrophasor data stream ID codes", t, fl);
    let cmd = r.define(g, "integer", "synchrophasor.cmd", "Command", "synchrophasor.cmd", "Synchrophasor command codes", t, fl);
    let station = r.define(
        g,
        "termfield",
        "synchrophasor.station",
        "Station Name",
        "synchrophasor.station",
        "Synchrophasor PMU station names",
        FieldType::StrGHash,
        fl,
    );
    let data_rate = r.define(
        g,
        "integer",
        "synchrophasor.dataRate",
        "Data Rate",
        "synchrophasor.dataRate",
        "Synchrophasor data rate (frames/sec)",
        t,
        fl,
    );
    let num_pmu = r.define(
        g,
        "integer",
        "synchrophasor.numPMU",
        "Number of PMUs",
        "synchrophasor.numPMU",
        "Number of PMUs in synchrophasor config",
        t,
        fl,
    );
    let _ = FIELDS.set(F { frame_type, idcode, cmd, station, data_rate, num_pmu });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    // Command frame (type 4, version 1), idcode 7, cmd 2 (turn on transmission)
    const CMD: &str = "aa41 0012 0007 00000000 00000000 0002 0000";

    #[test]
    fn command_frame() {
        let mut s = session_with(6, 40000, 4712);
        let d = hex(CMD);
        tcp_classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert_eq!(strs(&s, "synchrophasor.frameType"), vec!["command"]);
        assert_eq!(ints(&s, "synchrophasor.idcode"), vec![7]);
        assert_eq!(ints(&s, "synchrophasor.cmd"), vec![2]);
    }

    #[test]
    fn corpus() {
        assert_pcap("synchrophasor_synthetic", &["\"synchrophasor\"", "\"station\""]);
    }

    #[test]
    fn robustness() {
        let d = hex(CMD);
        fuzz_classifier_seed(&d, || session_with(6, 40000, 4712), tcp_classify);
        fuzz_classifier_seed(&d, || session_with(17, 40000, 4712), udp_classify);
    }
}
