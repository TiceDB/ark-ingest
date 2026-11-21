//! EtherNet/IP encapsulation + CIP service/class extraction (parsers/enip.c).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{ParserBuf, ParserInit, Parser, ParserRc, PORT_TCP, PORT_UDP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    command: FieldId,
    status: FieldId,
    service: FieldId,
    class: FieldId,
    vendor: FieldId,
    product: FieldId,
    device_type: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const HEADER_LEN: usize = 24;

fn command_name(cmd: u16) -> Option<&'static str> {
    Some(match cmd {
        0x0000 => "NOP",
        0x0004 => "ListServices",
        0x0063 => "ListIdentity",
        0x0064 => "ListInterfaces",
        0x0065 => "RegisterSession",
        0x0066 => "UnRegisterSession",
        0x006f => "SendRRData",
        0x0070 => "SendUnitData",
        0x0072 => "IndicateStatus",
        0x0073 => "Cancel",
        _ => return None,
    })
}

fn service_name(svc: u8) -> Option<&'static str> {
    Some(match svc & 0x7f {
        0x01 => "Get_Attributes_All",
        0x02 => "Set_Attributes_All",
        0x03 => "Get_Attribute_List",
        0x04 => "Set_Attribute_List",
        0x05 => "Reset",
        0x06 => "Start",
        0x07 => "Stop",
        0x08 => "Create",
        0x09 => "Delete",
        0x0a => "Multiple_Service_Packet",
        0x0d => "Apply_Attributes",
        0x0e => "Get_Attribute_Single",
        0x10 => "Set_Attribute_Single",
        0x11 => "Find_Next_Object_Instance",
        0x14 => "Error_Response",
        0x15 => "Restore",
        0x16 => "Save",
        0x17 => "NoOp",
        0x18 => "Get_Member",
        0x19 => "Set_Member",
        0x1a => "Insert_Member",
        0x1b => "Remove_Member",
        0x1c => "GroupSync",
        0x4b => "Execute_PCCC",
        0x4c => "Read_Tag",
        0x4d => "Write_Tag",
        0x4e => "Forward_Close",
        0x52 => "Read_Tag_Fragmented",
        0x53 => "Write_Tag_Fragmented",
        0x54 => "Forward_Open",
        0x55 => "Get_Connection_Owner",
        0x5b => "Large_Forward_Open",
        _ => return None,
    })
}

fn class_name(cls: u32) -> Option<&'static str> {
    Some(match cls {
        0x01 => "Identity",
        0x02 => "Message Router",
        0x03 => "DeviceNet",
        0x04 => "Assembly",
        0x05 => "Connection",
        0x06 => "Connection Manager",
        0x07 => "Register",
        0x08 => "Discrete Input Point",
        0x09 => "Discrete Output Point",
        0x0a => "Analog Input Point",
        0x0b => "Analog Output Point",
        0x0e => "Presence Sensing",
        0x0f => "Parameter",
        0x10 => "Parameter Group",
        0x1d => "Discrete Input Group",
        0x1e => "Discrete Output Group",
        0x1f => "Discrete Group",
        0x20 => "Analog Input Group",
        0x21 => "Analog Output Group",
        0x22 => "Analog Group",
        0x23 => "Position Sensor",
        0x24 => "Position Controller Supervisor",
        0x25 => "Position Controller",
        0x26 => "Block Sequencer",
        0x27 => "Command Block",
        0x28 => "Motor Data",
        0x29 => "Control Supervisor",
        0x2a => "AC/DC Drive",
        0x2b => "Acknowledge Handler",
        0x2c => "Overload",
        0x2d => "Softstart",
        0x2e => "Selection",
        0x30 => "S-Device Supervisor",
        0x31 => "S-Analog Sensor",
        0x32 => "S-Analog Actuator",
        0x33 => "S-Single Stage Controller",
        0x34 => "S-Gas Calibration",
        0x35 => "Trip Point",
        0x37 => "File",
        0x38 => "S-Partial Pressure",
        0x39 => "Safety Supervisor",
        0x3a => "Safety Validator",
        0x3b => "Safety Discrete Output Point",
        0x3c => "Safety Discrete Output Group",
        0x3d => "Safety Discrete Input Point",
        0x3e => "Safety Discrete Input Group",
        0x3f => "Safety Dual Channel Output",
        0x40 => "S-Sensor Calibration",
        0x41 => "Event Log",
        0x42 => "Motion Device Axis",
        0x43 => "Time Sync",
        0x44 => "Modbus",
        0xf0 => "ControlNet",
        0xf1 => "ControlNet Keeper",
        0xf2 => "ControlNet Scheduling",
        0xf3 => "Connection Configuration",
        0xf4 => "Port",
        0xf5 => "TCP/IP Interface",
        0xf6 => "EtherNet Link",
        0xf7 => "CompoNet",
        0xf8 => "CompoNet Repeater",
        _ => return None,
    })
}

fn vendor_name(v: u16) -> Option<&'static str> {
    Some(match v {
        0x0001 => "Rockwell Automation/Allen-Bradley",
        0x0002 => "Namco Controls Corp.",
        0x0005 => "Schneider Electric",
        0x000c => "Festo",
        0x0017 => "OMRON",
        0x001a => "Hitachi",
        0x002a => "Mitsubishi Electric",
        0x0031 => "Siemens",
        0x0036 => "Bosch Rexroth",
        0x004d => "Lenze",
        0x005a => "Beckhoff",
        0x0064 => "Yaskawa",
        0x0090 => "Pilz",
        0x0100 => "Phoenix Contact",
        0x011b => "WAGO",
        0x012e => "Rockwell Automation",
        _ => return None,
    })
}

const NO_CLASS: u32 = 0xffff_ffff;

/// `cip_extract_class`: first class id in a CIP request path.
fn extract_class(path: &[u8]) -> u32 {
    let mut b = Bsb::new(path);
    while b.remaining() > 0 && !b.is_error() {
        let seg = b.u8().unwrap_or(0);
        let seg_type = seg & 0xe0;
        let log_fmt = seg & 0x03;
        let log_kind = seg & 0x1c;
        match seg_type {
            0x20 => {
                if log_kind == 0 {
                    return match log_fmt {
                        0 => b.u8().unwrap_or(0) as u32,
                        1 => {
                            b.skip(1);
                            b.lu16().unwrap_or(0) as u32
                        }
                        2 => {
                            b.skip(1);
                            b.lu32().unwrap_or(0)
                        }
                        _ => NO_CLASS,
                    };
                }
                match log_fmt {
                    0 => b.skip(1),
                    1 => b.skip(3),
                    2 => b.skip(5),
                    _ => return NO_CLASS,
                }
            }
            0x80 => {
                let dlen = b.u8().unwrap_or(0) as i64;
                b.skip(dlen + (dlen & 1));
            }
            0x00 => {
                if seg & 0x0f == 0x0f {
                    b.skip(2);
                }
                if seg & 0x10 != 0 {
                    let ls = b.u8().unwrap_or(0) as i64;
                    b.skip(ls + (ls & 1));
                } else {
                    b.skip(1);
                }
            }
            _ => return NO_CLASS,
        }
    }
    NO_CLASS
}

fn add_cip(s: &mut Session) {
    if !s.has_protocol("cip") {
        s.add_protocol("cip");
    }
}

fn record_cip_service(s: &mut Session, svc: u8, path: &[u8]) {
    let f = FIELDS.get().unwrap();
    add_cip(s);
    match service_name(svc) {
        Some(n) => s.add_str(f.service, n),
        None => s.add_str(f.service, &format!("Service-0x{:02x}", svc & 0x7f)),
    };
    if !path.is_empty() {
        let cls = extract_class(path);
        if cls != NO_CLASS {
            match class_name(cls) {
                Some(n) => s.add_str(f.class, n),
                None => s.add_str(f.class, &format!("Class-0x{cls:02x}")),
            };
        }
    }
}

fn parse_send_data(s: &mut Session, b: &mut Bsb) {
    let f = FIELDS.get().unwrap();
    b.skip(4);
    b.skip(2);
    let count = b.lu16().unwrap_or(0);
    if b.is_error() || count == 0 || count > 16 {
        return;
    }
    let mut i = 0;
    while i < count && !b.is_error() {
        i += 1;
        let typ = b.lu16().unwrap_or(0);
        let ilen = b.lu16().unwrap_or(0) as usize;
        if b.is_error() || ilen > b.remaining() {
            return;
        }
        let item = &b.work()[..ilen];
        b.skip(ilen as i64);
        if typ != 0xb1 && typ != 0xb2 {
            continue;
        }
        let mut ib = Bsb::new(item);
        if typ == 0xb1 {
            ib.skip(2);
        }
        let Some(svc) = ib.u8() else { continue };
        if svc & 0x80 != 0 {
            s.add_str(f.service, service_name(svc).unwrap_or("Reply"));
            add_cip(s);
        } else {
            let path_size = ib.u8().unwrap_or(0) as usize;
            let path_bytes = (path_size * 2).min(ib.remaining());
            let path = &ib.work()[..path_bytes];
            record_cip_service(s, svc, path);
        }
    }
}

fn parse_list_identity(s: &mut Session, b: &mut Bsb) {
    let f = FIELDS.get().unwrap();
    let count = b.lu16().unwrap_or(0);
    if b.is_error() || count == 0 || count > 8 {
        return;
    }
    let mut i = 0;
    while i < count && !b.is_error() {
        i += 1;
        let typ = b.lu16().unwrap_or(0);
        let ilen = b.lu16().unwrap_or(0) as usize;
        if b.is_error() || ilen > b.remaining() {
            return;
        }
        let item = &b.work()[..ilen];
        b.skip(ilen as i64);
        if typ != 0x000c {
            continue;
        }
        let mut ib = Bsb::new(item);
        ib.skip(2);
        ib.skip(16);
        let vendor = ib.lu16().unwrap_or(0);
        let device_type = ib.lu16().unwrap_or(0);
        ib.skip(2);
        ib.skip(2);
        ib.skip(2);
        ib.skip(4);
        let name_len = ib.u8().unwrap_or(0) as usize;
        if ib.is_error() {
            return;
        }
        match vendor_name(vendor) {
            Some(n) => s.add_str(f.vendor, n),
            None => s.add_str(f.vendor, &format!("Vendor-{vendor}")),
        };
        s.add_str(f.device_type, &format!("DeviceType-0x{device_type:04x}"));
        if name_len > 0 && name_len <= ib.remaining() {
            s.add_string(f.product, &ib.work()[..name_len]);
        }
    }
}

fn parse_message(s: &mut Session, data: &[u8]) {
    let f = FIELDS.get().unwrap();
    let mut b = Bsb::new(data);
    let command = b.lu16().unwrap_or(0);
    let length = b.lu16().unwrap_or(0) as usize;
    b.skip(4);
    let status = b.lu32().unwrap_or(0);
    b.skip(8);
    b.skip(4);
    if b.is_error() {
        return;
    }
    if let Some(n) = command_name(command) {
        s.add_str(f.command, n);
    }
    s.add_int(f.status, status as i32);
    if length == 0 || length > b.remaining() {
        return;
    }
    let mut body = Bsb::new(&b.work()[..length]);
    match command {
        0x0063 => {
            if status == 0 {
                parse_list_identity(s, &mut body);
            }
        }
        0x006f | 0x0070 => parse_send_data(s, &mut body),
        _ => {}
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct EnipTcp {
    pb: ParserBuf,
}

impl Parser for EnipTcp {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, data) {
            s.add_tag("enip:frame-too-long");
            return ParserRc::Unregister;
        }
        while pb.len(which) >= HEADER_LEN {
            let b = pb.data(which);
            let command = u16::from_le_bytes([b[0], b[1]]);
            let length = u16::from_le_bytes([b[2], b[3]]) as usize;
            if command_name(command).is_none() {
                return ParserRc::Unregister;
            }
            let total = HEADER_LEN + length;
            if total > pb.buf_max {
                s.add_tag("enip:message-too-long");
                return ParserRc::Unregister;
            }
            if total > b.len() {
                return ParserRc::Continue;
            }
            parse_message(s, &b[..total]);
            pb.del(which, total);
        }
        ParserRc::Continue
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct EnipUdp;

impl Parser for EnipUdp {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        if data.len() >= HEADER_LEN {
            parse_message(s, data);
        }
        ParserRc::Continue
    }
}

fn looks_valid(d: &[u8]) -> bool {
    if d.len() < HEADER_LEN {
        return false;
    }
    if command_name(u16::from_le_bytes([d[0], d[1]])).is_none() {
        return false;
    }
    u16::from_le_bytes([d[2], d[3]]) as usize + HEADER_LEN <= 65535
}

fn tcp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("enip") || !looks_valid(d) {
        return;
    }
    s.add_protocol("enip");
    s.register_parser("enip", Box::new(EnipTcp { pb: ParserBuf::default() }));
}

fn udp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("enip") || !looks_valid(d) {
        return;
    }
    let length = u16::from_le_bytes([d[2], d[3]]) as usize;
    if HEADER_LEN + length != d.len() {
        return;
    }
    s.add_protocol("enip");
    s.register_parser("enip", Box::new(EnipUdp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<EnipTcp>();
    crate::spill::register_parser::<EnipUdp>();
    c.port("enip", "", 44818, PORT_TCP, tcp_classify);
    c.port("enip", "", 44818, PORT_UDP, udp_classify);
    c.port("enip", "", 2222, PORT_UDP, udp_classify);
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::StrGHash, flags::CNT);
    let command = r.define(
        "enip",
        "termfield",
        "enip.command",
        "ENIP Command",
        "enip.command",
        "ENIP encapsulation command (e.g. ListIdentity, RegisterSession, SendRRData)",
        t,
        fl,
    );
    let status =
        r.define("enip", "integer", "enip.status", "ENIP Status", "enip.status", "ENIP encapsulation status codes", FieldType::IntGHash, fl);
    let service = r.define(
        "enip",
        "termfield",
        "enip.service",
        "CIP Service",
        "enip.service",
        "CIP service name (e.g. Get_Attribute_Single, Read_Tag, Forward_Open)",
        t,
        fl,
    );
    let class = r.define(
        "enip",
        "termfield",
        "enip.class",
        "CIP Class",
        "enip.class",
        "CIP object class name (e.g. Identity, Message Router)",
        t,
        fl,
    );
    let vendor = r.define(
        "enip",
        "termfield",
        "enip.vendor",
        "ENIP Vendor",
        "enip.vendor",
        "ENIP vendor name (looked up from vendor id, or Vendor-N if unknown)",
        t,
        fl,
    );
    let product = r.define(
        "enip",
        "termfield",
        "enip.product",
        "ENIP Product",
        "enip.product",
        "ENIP product name string from a ListIdentity response",
        t,
        fl,
    );
    let device_type = r.define(
        "enip",
        "termfield",
        "enip.device-type",
        "ENIP Device Type",
        "enip.deviceType",
        "ENIP device type from ListIdentity",
        t,
        fl,
    );
    let _ = FIELDS.set(F { command, status, service, class, vendor, product, device_type });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    fn rr_data() -> Vec<u8> {
        // SendRRData, unconnected item with Get_Attribute_Single on class 0x01 instance 1 attr 7
        let cip = hex("0e 03 2001 2401 3007");
        let mut body = hex("00000000 0a00 0200 0000 0000 b200");
        body.extend_from_slice(&(cip.len() as u16).to_le_bytes());
        body.extend_from_slice(&cip);
        let mut m = hex("6f00");
        m.extend_from_slice(&(body.len() as u16).to_le_bytes());
        m.extend_from_slice(&[0u8; 20]);
        m.extend_from_slice(&body);
        m
    }

    #[test]
    fn send_rr_data() {
        let mut s = session_with(6, 40000, 44818);
        let m = rr_data();
        tcp_classify(&mut s, &m, 0, "");
        s.process_data(&m, 0);
        assert!(s.has_protocol("enip") && s.has_protocol("cip"));
        assert_eq!(strs(&s, "enip.command"), vec!["SendRRData"]);
        assert_eq!(strs(&s, "enip.service"), vec!["Get_Attribute_Single"]);
        assert_eq!(strs(&s, "enip.class"), vec!["Identity"]);
        assert_eq!(ints(&s, "enip.status"), vec![0]);
    }

    #[test]
    fn corpus() {
        assert_pcap("arkime_synthetic", &["\"enip\"", "\"cip\""]);
    }

    #[test]
    fn robustness() {
        let m = rr_data();
        fuzz_classifier_seed(&m, || session_with(6, 40000, 44818), tcp_classify);
        fuzz_classifier_seed(&m, || session_with(17, 40000, 44818), udp_classify);
    }
}
