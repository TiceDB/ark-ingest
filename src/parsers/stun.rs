//! STUN / TURN (parsers/stun.c), UDP datagrams, TCP framing and the text "RSP/" variant.

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{memstr, Parser, ParserBuf, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    message_type: FieldId,
    mapped_ip: FieldId,
    mapped_port: FieldId,
    xor_mapped_ip: FieldId,
    xor_mapped_port: FieldId,
    xor_relayed_ip: FieldId,
    xor_relayed_port: FieldId,
    xor_peer_ip: FieldId,
    xor_peer_port: FieldId,
    username: FieldId,
    software: FieldId,
    realm: FieldId,
    error_code: FieldId,
    attributes: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

const MAGIC: u32 = 0x2112_A442;
const CLASSES: [&str; 4] = ["Request", "Indication", "Response", "Error"];

fn method_name(m: u32) -> Option<&'static str> {
    Some(match m {
        0x01 => "Binding",
        0x03 => "Allocate",
        0x04 => "Refresh",
        0x06 => "Send",
        0x07 => "Data",
        0x08 => "CreatePermission",
        0x09 => "ChannelBind",
        0x0A => "Connect",
        0x0B => "ConnectionBind",
        0x0C => "ConnectionAttempt",
        0x80 => "GooglePing",
        _ => return None,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_address(s: &mut Session, b: &mut Bsb, attr_len: usize, ip_f: FieldId, port_f: FieldId, xor: u32, txn: Option<&[u8]>, check_nat: bool) {
    if attr_len < 8 {
        return;
    }
    b.skip(1);
    let family = b.u8().unwrap_or(0);
    let mut port = b.u16().unwrap_or(0);
    if xor != 0 {
        port ^= (xor >> 16) as u16;
    }
    s.add_int(port_f, port as i32);
    if family == 1 {
        let mut ip = b.u32().unwrap_or(0);
        if xor != 0 {
            ip ^= xor;
        }
        let a = ip.to_be_bytes();
        s.add_ip4(ip_f, a);
        if check_nat && !(s.is_v4() && (a == s.addr1_v4() || a == s.addr2_v4())) {
            s.add_tag("stun:nat-discovered");
        }
    } else if family == 2 && attr_len >= 20 {
        let Some(p) = b.ptr(16) else { return };
        let mut ip6 = [0u8; 16];
        ip6.copy_from_slice(p);
        if xor != 0
            && let Some(t) = txn
        {
            let mut x = [0u8; 16];
            x[..4].copy_from_slice(&xor.to_be_bytes());
            x[4..].copy_from_slice(&t[..12]);
            for i in 0..16 {
                ip6[i] ^= x[i];
            }
        }
        s.add_ip6(ip_f, ip6);
        if check_nat && !(!s.is_v4() && (ip6 == s.addr1 || ip6 == s.addr2)) {
            s.add_tag("stun:nat-discovered");
        }
    }
}

/// `stun_parser`: one STUN message (UDP datagram or a framed TCP message).
fn parse_msg(s: &mut Session, d: &[u8]) -> ParserRc {
    let len = d.len();
    if len < 20 {
        return ParserRc::Unregister;
    }
    let msg_type = ((d[0] as u32) << 8) | d[1] as u32;
    let msg_len = ((d[2] as usize) << 8) | d[3] as usize;
    let cookie = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
    let txn = &d[8..20];
    if cookie != MAGIC {
        if msg_len + 20 != len {
            return ParserRc::Unregister;
        }
    } else if msg_len + 20 > len {
        return ParserRc::Unregister;
    }
    let f = FIELDS.get().unwrap();
    let mut b = Bsb::new(&d[20..20 + msg_len]);
    let method = (msg_type & 0x000F) | ((msg_type & 0x00E0) >> 1) | ((msg_type & 0x3E00) >> 2);
    let class = ((msg_type & 0x0010) >> 4) | ((msg_type & 0x0100) >> 7);
    if let Some(m) = method_name(method) {
        s.add_str(f.message_type, &format!("{m} {}", CLASSES[class as usize]));
    }
    while b.remaining() >= 4 {
        let at = b.u16().unwrap_or(0);
        let al = b.u16().unwrap_or(0) as usize;
        if al > b.remaining() {
            break;
        }
        let attr = &b.work()[..al];
        let mut ab = Bsb::new(attr);
        match at {
            0x0001 => parse_address(s, &mut ab, al, f.mapped_ip, f.mapped_port, 0, None, false),
            0x0020 | 0x8020 => parse_address(s, &mut ab, al, f.xor_mapped_ip, f.xor_mapped_port, MAGIC, Some(txn), true),
            0x0016 => parse_address(s, &mut ab, al, f.xor_relayed_ip, f.xor_relayed_port, MAGIC, Some(txn), false),
            0x0012 => parse_address(s, &mut ab, al, f.xor_peer_ip, f.xor_peer_port, MAGIC, Some(txn), false),
            0x0006 => {
                if al > 0 && al < 513 {
                    s.add_string(f.username, attr);
                }
            }
            0x8022 => {
                if al > 0 && al < 763 {
                    s.add_string(f.software, attr);
                }
            }
            0x0014 => {
                if al > 0 && al < 763 {
                    s.add_string(f.realm, attr);
                }
            }
            0x0025 => {
                s.add_str(f.attributes, "use-candidate");
            }
            0x8029 => {
                s.add_str(f.attributes, "ice-controlled");
            }
            0x802A => {
                s.add_str(f.attributes, "ice-controlling");
            }
            0x8028 => {
                s.add_str(f.attributes, "fingerprint");
            }
            0x0009 => {
                if al >= 4 {
                    s.add_int(f.error_code, attr[2] as i32 * 100 + attr[3] as i32);
                }
            }
            _ => {}
        }
        b.skip(((al + 3) & !3) as i64);
    }
    ParserRc::Continue
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StunUdp;

impl Parser for StunUdp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        parse_msg(s, d)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StunTcp {
    pb: ParserBuf,
}

impl Parser for StunTcp {
    fn parse(&mut self, s: &mut Session, d: &[u8], which: usize) -> ParserRc {
        let pb = &mut self.pb;
        if !pb.add(which, d) {
            // arkime_parsers_unregister + return 0
            return ParserRc::Unregister;
        }
        while pb.len(which) >= 4 {
            let buf = pb.data(which);
            let msg_len = ((buf[2] as usize) << 8) | buf[3] as usize;
            if buf[0] & 0xC0 == 0x40 {
                pb.skip(which, 4 + ((msg_len + 3) & !3));
                continue;
            }
            if buf.len() < 20 {
                return ParserRc::Continue;
            }
            if msg_len + 20 > pb.buf_max {
                s.add_tag("stun:message-too-long");
                return ParserRc::Unregister;
            }
            if buf.len() < msg_len + 20 {
                return ParserRc::Continue;
            }
            parse_msg(s, &buf[..msg_len + 20]);
            pb.del(which, msg_len + 20);
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < 20 || s.has_protocol("stun") {
        return;
    }
    if d[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        let msg_len = ((d[2] as usize) << 8) | d[3] as usize;
        if msg_len + 20 != len {
            return;
        }
        if d[0] != 0 && d[0] != 1 {
            return;
        }
    }
    s.add_protocol("stun");
    s.register_parser("stun", Box::new(StunUdp));
}

fn tcp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 20 || s.has_protocol("stun") {
        return;
    }
    if d[4..8] != [0x21, 0x12, 0xa4, 0x42] || d[0] & 0xC0 != 0 {
        return;
    }
    s.add_protocol("stun");
    s.register_parser("stun", Box::new(StunTcp { pb: ParserBuf::default() }));
}

fn rsp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("stun") {
        return;
    }
    if d.len() > 7 && memstr(&d[7..], b"STUN").is_some() {
        s.add_protocol("stun");
    }
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<StunUdp>();
    crate::spill::register_parser::<StunTcp>();
    let mut d = |kind: &str, exp: &str, fr: &str, db: &str, help: &str, t: FieldType| c.fields.define("stun", kind, exp, fr, db, help, t, flags::CNT);
    let message_type = d("termfield", "stun.type", "Message Type", "stun.type", "STUN message type", FieldType::StrGHash);
    let mapped_ip = d("ip", "stun.mapped-ip", "Mapped IP", "stun.mappedIp", "STUN MAPPED-ADDRESS IP", FieldType::IpGHash);
    let mapped_port = d("integer", "stun.mapped-port", "Mapped Port", "stun.mappedPort", "STUN MAPPED-ADDRESS port", FieldType::IntGHash);
    let xor_mapped_ip =
        d("ip", "stun.xor-mapped-ip", "XOR Mapped IP", "stun.xorMappedIp", "STUN XOR-MAPPED-ADDRESS IP (external/NAT IP)", FieldType::IpGHash);
    let xor_mapped_port = d("integer", "stun.xor-mapped-port", "XOR Mapped Port", "stun.xorMappedPort", "STUN XOR-MAPPED-ADDRESS port", FieldType::IntGHash);
    // category: user
    let username = d("termfield", "stun.username", "Username", "stun.username", "STUN username (ICE credentials)", FieldType::StrGHash);
    let software = d("termfield", "stun.software", "Software", "stun.software", "STUN software attribute", FieldType::StrGHash);
    let realm = d("termfield", "stun.realm", "Realm", "stun.realm", "STUN realm", FieldType::StrGHash);
    let error_code = d("integer", "stun.error", "Error Code", "stun.error", "STUN error code", FieldType::IntGHash);
    let xor_relayed_ip = d(
        "ip",
        "stun.xor-relayed-ip",
        "XOR Relayed IP",
        "stun.xorRelayedIp",
        "TURN XOR-RELAYED-ADDRESS IP (relay server allocated address)",
        FieldType::IpGHash,
    );
    let xor_relayed_port =
        d("integer", "stun.xor-relayed-port", "XOR Relayed Port", "stun.xorRelayedPort", "TURN XOR-RELAYED-ADDRESS port", FieldType::IntGHash);
    let xor_peer_ip = d(
        "ip",
        "stun.xor-peer-ip",
        "XOR Peer IP",
        "stun.xorPeerIp",
        "TURN XOR-PEER-ADDRESS IP (remote peer relayed through TURN server)",
        FieldType::IpGHash,
    );
    // category: port, aliases: ["stun.xor-peer-port"]
    let xor_peer_port = d("integer", "stun.xorPeerPort", "XOR Peer Port", "stun.xorPeerPort", "TURN XOR-PEER-ADDRESS port", FieldType::IntGHash);
    let attributes = d(
        "termfield",
        "stun.attributes",
        "Attributes",
        "stun.attributes",
        "STUN/TURN protocol attributes/flags (fingerprint, ice-controlled, ice-controlling, use-candidate)",
        FieldType::StrGHash,
    );
    let _ = FIELDS.set(F {
        message_type,
        mapped_ip,
        mapped_port,
        xor_mapped_ip,
        xor_mapped_port,
        xor_relayed_ip,
        xor_relayed_port,
        xor_peer_ip,
        xor_peer_port,
        username,
        software,
        realm,
        error_code,
        attributes,
    });

    for m in [b"\x00\x01\x00", b"\x00\x03\x00", b"\x01\x01\x00"] {
        c.udp("stun", "", 0, m, classify);
    }
    for m in [b"\x00\x01\x00", b"\x00\x03\x00", b"\x00\x04\x00", b"\x00\x08\x00", b"\x00\x09\x00", b"\x01\x01\x00", b"\x01\x03\x00"] {
        c.tcp("stun", "", 0, m, tcp_classify);
    }
    c.udp("stun", "", 0, b"RSP/", rsp_classify);
    c.tcp("stun", "", 0, b"RSP/", rsp_classify);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    // Binding success response with XOR-MAPPED-ADDRESS 192.0.2.1:32853 and SOFTWARE "test"
    const RESP: &str = "0101 0014 2112a442 b7e7a701bc34d686fa87dfae 0020 0008 0001 a147 e112a643 8022 0004 74657374";

    #[test]
    fn binding_response() {
        let d = hex(RESP);
        let mut s = session_with(17, 3478, 40000);
        super::classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert_eq!(strs(&s, "stun.type"), ["Binding Response"]);
        assert_eq!(ints(&s, "stun.xor-mapped-port"), [32853]);
        assert_eq!(strs(&s, "stun.software"), ["test"]);
        assert_eq!(s.field_count(crate::field::registry().by_exp("stun.xor-mapped-ip")), 1);
    }

    #[test]
    fn robustness() {
        let d = hex(RESP);
        fuzz_classifier_seed(&d, || session_with(17, 3478, 40000), super::classify);
        fuzz_classifier_seed(&d, || session_with(6, 40000, 3478), super::tcp_classify);
    }
}
