//! Port of parsers/dcerpc.c: DCE/RPC connection-oriented PDUs (bind interfaces, opnums,
//! message types, NTLMSSP auth trailers). Known interface UUIDs live in the "dcerpc" sub-parser
//! registry (`ParserInit::register_sub("dcerpc", uuid, add_protocol_sub, name)`); other parsers
//! may register more.

use std::sync::OnceLock;

use super::util::asn1::Bsb;
use super::util::ntlm;
use super::{add_protocol_sub, subs, ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

struct F {
    uuid: FieldId,
    interface: FieldId,
    opnum: FieldId,
    version: FieldId,
    msg_type: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();
fn f() -> &'static F {
    FIELDS.get().expect("dcerpc fields")
}

const DCERPC_REQUEST: u8 = 0;
const DCERPC_BIND: u8 = 11;
const DCERPC_ALTER_CTX: u8 = 14;

fn msg_type_name(t: u8) -> Option<&'static str> {
    Some(match t {
        0 => "request",
        2 => "response",
        3 => "fault",
        11 => "bind",
        12 => "bind-ack",
        13 => "bind-nak",
        14 => "alter-context",
        15 => "alter-context-resp",
        17 => "shutdown",
        18 => "co-cancel",
        19 => "orphaned",
        _ => return None,
    })
}

fn u16x(b: &mut Bsb, le: bool) -> Option<u16> {
    if le { b.u16le() } else { b.u16() }
}

/// `dcerpc_format_uuid`
fn format_uuid(b: &mut Bsb, le: bool) -> Option<String> {
    let d1 = if le { b.u32le() } else { b.u32() };
    let d2 = u16x(b, le);
    let d3 = u16x(b, le);
    let d4 = b.ptr(8);
    if b.is_error() {
        return None;
    }
    let (d1, d2, d3, d4) = (d1?, d2?, d3?, d4?);
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
    ))
}

/// `dcerpc_parse_bind`
fn parse_bind(s: &mut Session, b: &mut Bsb, le: bool) {
    b.skip(8);
    let num_ctx = b.u8().unwrap_or(0);
    b.skip(3);
    if b.is_error() {
        return;
    }
    let ff = f();
    let mut i = 0;
    while i < num_ctx && b.remaining() >= 44 {
        b.skip(2);
        let num_trans = b.u8().unwrap_or(0) as usize;
        b.skip(1);
        if b.is_error() {
            return;
        }
        let uuid = format_uuid(b, le);
        let ver = u16x(b, le);
        b.skip(2);
        let (Some(uuid), Some(ver)) = (uuid, ver) else { return };
        if b.is_error() {
            return;
        }
        s.add_str(ff.uuid, &uuid);
        if let Some(&(_, name)) = subs("dcerpc").and_then(|t| t.get(uuid.as_bytes())) {
            s.add_str(ff.interface, name);
            s.add_protocol(name);
        }
        s.add_str(ff.version, &ver.to_string());
        b.skip(num_trans * 20);
        i += 1;
    }
}

/// `dcerpc_process_pdu` (`data` is one whole fragment, at least 16 bytes)
fn process_pdu(s: &mut Session, data: &[u8]) {
    let mut b = Bsb::new(data);
    b.skip(2);
    let pkt_type = b.u8().unwrap_or(0);
    b.skip(1);
    let data_rep = b.u8().unwrap_or(0);
    b.skip(11);
    if b.is_error() {
        return;
    }
    let ff = f();
    if let Some(n) = msg_type_name(pkt_type) {
        s.add_str(ff.msg_type, n);
    }
    let le = data_rep & 0x10 != 0;
    match pkt_type {
        DCERPC_BIND | DCERPC_ALTER_CTX => parse_bind(s, &mut b, le),
        DCERPC_REQUEST => {
            b.skip(6);
            if let Some(op) = u16x(&mut b, le) {
                s.add_int(ff.opnum, op as i32);
            }
        }
        _ => {}
    }

    let auth_len = if le { u16::from_le_bytes([data[10], data[11]]) } else { u16::from_be_bytes([data[10], data[11]]) } as usize;
    let len = data.len();
    if auth_len > 0 && len >= 16 + 8 + auth_len {
        let off = len - auth_len - 8;
        let blob = &data[off + 8..off + 8 + auth_len];
        if data[off] == 10 && auth_len >= 8 && &blob[..8] == b"NTLMSSP\0" {
            ntlm::decode(s, blob);
        }
    }
}

#[derive(Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Dcerpc {
    pb: ParserBuf,
}

impl Parser for Dcerpc {
    /// `dcerpc_parser`
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        if !self.pb.add(which, data) {
            return ParserRc::Unregister;
        }
        while self.pb.len(which) >= 16 {
            let buf = self.pb.data(which);
            let le = buf[4] & 0x10 != 0;
            let frag_len = if le { u16::from_le_bytes([buf[8], buf[9]]) } else { u16::from_be_bytes([buf[8], buf[9]]) } as usize;
            if frag_len < 16 {
                s.add_tag("dcerpc:bad-fraglen");
                return ParserRc::Unregister;
            }
            if frag_len > self.pb.buf_max {
                s.add_tag("dcerpc:fragment-too-long");
                return ParserRc::Unregister;
            }
            if buf.len() < frag_len {
                return ParserRc::Continue;
            }
            process_pdu(s, &buf[..frag_len]);
            self.pb.del(which, frag_len);
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 16 || d[0] != 5 || d[1] != 0 || d[2] > 19 {
        return;
    }
    if crate::config::arkime7() {
        // dev7: byte 4 is the data representation (integer order / char set 0 or 1), frag_length >= 16
        if d[4] & 0xee != 0 {
            return;
        }
        let frag_len = if d[4] & 0x10 != 0 { u16::from_le_bytes([d[8], d[9]]) } else { u16::from_be_bytes([d[8], d[9]]) };
        if frag_len < 16 {
            return;
        }
    }
    if s.has_protocol("dcerpc") {
        return;
    }
    s.add_protocol("dcerpc");
    s.register_parser("dcerpc", Box::<Dcerpc>::default());
}

/// Known interfaces: (uuid, protocol/interface name)
const INTERFACES: &[(&str, &str)] = &[
    ("e3514235-4b06-11d1-ab04-00c04fc2dcd2", "drsuapi"),
    ("12345778-1234-abcd-ef00-0123456789ac", "samr"),
    ("12345678-1234-abcd-ef00-01234567cffb", "netlogon"),
    ("367abb81-9844-35f1-ad32-98f038001003", "svcctl"),
    ("4b324fc8-1670-01d3-1278-5a47bf6ee188", "srvsvc"),
    ("1ff70682-0a51-30e8-076d-740be8cee98b", "atsvc"),
    ("338cd001-2244-31f1-aaaa-900038001003", "winreg"),
    ("c681d488-d850-11d0-8c52-00c04fd90f7e", "efsrpc"),
    ("df1941c5-fe89-4e79-bf10-463657acf44d", "efsr"),
    ("12345678-1234-abcd-ef00-0123456789ab", "rprn"),
    ("76f03f96-cdfd-44fc-a22c-64950a001209", "par"),
    ("4fc742e0-4a10-11cf-8273-00aa004ae673", "dfsnm"),
    ("a8e0653c-2744-4389-a61d-7373df8b2292", "fsrvp"),
    ("9556dc99-828c-11cf-a37e-00aa003240c7", "wmi"),
    ("91ae6020-9e3c-11cf-8d7c-00aa00c091be", "icertpassage"),
    ("d99e6e71-fc88-11d0-b498-00a0c90312f3", "icertrequestd"),
    ("7f1343fe-50a9-4927-a778-0c5859517bac", "icertrequestd2"),
    ("3dde7c30-165d-11d1-ab8f-00805f14db40", "bkrp"),
    ("f6beaff7-1e19-4fbb-9f8f-b89e2018337c", "even6"),
    ("897e2e5f-93f3-4376-9c9c-fd2277495c27", "frs2"),
    ("99fcfec4-5260-101b-bbcb-00aa0021347a", "ioxidresolver"),
    ("12345778-1234-abcd-ef00-0123456789ab", "lsarpc"),
    ("6bffd098-a112-3610-9833-46c3f87e345a", "wkssvc"),
    ("3919286a-b10c-11d0-9ba8-00c04fd92ef5", "dssetup"),
    ("e1af8308-5d1f-11c9-91a4-08002b14a0fa", "epmapper"),
    ("86d35949-83c9-4044-b424-db363231fd0c", "itaskscheduler"),
    ("00000131-0000-0000-c000-000000000046", "iremunknown"),
    ("00000134-0000-0000-c000-000000000046", "iremunknown2"),
    ("000001a0-0000-0000-c000-000000000046", "isystemactivator"),
    ("ccd8c074-d0e5-4a40-92b4-d074faa6ba28", "witness"),
    ("afa8bd80-7d8a-11c9-bef4-08002b102989", "mgmt"),
    ("f5cc5a18-4264-101a-8c59-08002b2f8426", "nspi"),
    ("82273fdc-e32a-18c3-3f78-827929dc23ea", "even"),
    ("a4f1db00-ca47-1067-b31f-00dd010662da", "mapi"),
    ("f309ad18-d86a-11d0-a075-00c04fb68820", "iwbemlevel1login"),
    ("5a7b91f8-ff00-11d0-a9b2-00c04fb6e6fc", "msrp"),
    ("50abc2a4-574d-40b3-9d66-ee4fd5fba076", "dnsserver"),
];

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Dcerpc>();
    for (uuid, name) in INTERFACES {
        c.register_sub("dcerpc", uuid.as_bytes(), add_protocol_sub, name);
    }
    let r = &mut *c.fields;
    let uuid = r.define("dcerpc", "termfield", "dcerpc.uuid", "UUID", "dcerpc.uuid", "DCE/RPC interface UUID", StrHash, CNT);
    let interface = r.define("dcerpc", "termfield", "dcerpc.interface", "Interface", "dcerpc.interface", "DCE/RPC interface name", StrHash, CNT);
    let msg_type = r.define("dcerpc", "termfield", "dcerpc.msgType", "Message Type", "dcerpc.msgType", "DCE/RPC message type", StrHash, CNT);
    let opnum = r.define("dcerpc", "integer", "dcerpc.opnum", "Opnum", "dcerpc.opnum", "DCE/RPC operation number", IntGHash, CNT);
    let version = r.define("dcerpc", "termfield", "dcerpc.version", "Version", "dcerpc.version", "DCE/RPC interface version", StrHash, CNT);
    let _ = FIELDS.set(F { uuid, interface, opnum, version, msg_type });

    c.tcp("dcerpc", "", 0, b"\x05\x00\x0b", classify);
    c.tcp("dcerpc", "", 0, b"\x05\x00\x00", classify);
    c.tcp("dcerpc", "", 0, b"\x05\x00\x02", classify);
    c.tcp("dcerpc", "", 0, b"\x05\x00\x0c", classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("dcerpc_synthetic", &["\"dcerpc\":{", "\"drsuapi\""]);
    }

    #[test]
    fn bind_and_fuzz() {
        let mut p = vec![5, 0, 11, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        p.extend_from_slice(&[0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0]);
        p.extend_from_slice(&[0, 0, 1, 0]);
        // e3514235-4b06-11d1-ab04-00c04fc2dcd2 (LE)
        p.extend_from_slice(&[0x35, 0x42, 0x51, 0xe3, 0x06, 0x4b, 0xd1, 0x11, 0xab, 0x04, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2]);
        p.extend_from_slice(&[4, 0, 0, 0]);
        p.extend_from_slice(&[0u8; 20]);
        let l = p.len() as u16;
        p[8..10].copy_from_slice(&l.to_le_bytes());
        let mut s = testutil::session();
        classify(&mut s, &p, 0, "");
        s.process_data(&p, 0);
        assert!(s.has_protocol("drsuapi"));
        assert!(s.has_string(f().uuid, b"e3514235-4b06-11d1-ab04-00c04fc2dcd2"));
        assert!(s.has_string(f().version, b"4"));
        testutil::fuzz_seed(&p, |s, d| {
            classify(s, d, 0, "");
            let mut x = Dcerpc::default();
            x.parse(s, d, 0);
            if d.len() >= 16 {
                process_pdu(s, d);
            }
        });
    }
}
