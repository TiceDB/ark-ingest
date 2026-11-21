//! Port of parsers/rdp.c: RDP connection setup (TPKT/X.224 cookie, negotiation, MCS client core data)
//! and the MS-RDPEUDP SYN identifier.

use std::sync::OnceLock;

use super::util::asn1::Bsb;
use super::util::ntlm::utf16le_to_utf8;
use super::{ParserBuf, ParserInit, Parser, ParserRc, PORT_UDP};
use crate::field::{self, flags::*, FieldId, FieldType::*};
use crate::session::Session;

struct F {
    client_name: FieldId,
    keyboard_layout: FieldId,
    client_build: FieldId,
    requested_protocols: FieldId,
    selected_protocol: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();
fn f() -> &'static F {
    FIELDS.get().expect("rdp fields")
}

const RDP_STATE_GOT_REQUEST: i32 = 1;
const RDP_STATE_GOT_CONFIRM: i32 = 2;
const RDP_STATE_GOT_MCS: i32 = 3;

const TYPE_RDP_NEG_REQ: u8 = 0x01;
const TYPE_RDP_NEG_RSP: u8 = 0x02;
const TYPE_RDP_NEG_FAILURE: u8 = 0x03;

fn keyboard_layout(k: u32) -> Option<&'static str> {
    Some(match k {
        0x0401 => "ar-SA",
        0x0404 => "zh-TW",
        0x0405 => "cs-CZ",
        0x0407 => "de-DE",
        0x0408 => "el-GR",
        0x0409 => "en-US",
        0x040c => "fr-FR",
        0x040d => "he-IL",
        0x040e => "hu-HU",
        0x0410 => "it-IT",
        0x0411 => "ja-JP",
        0x0412 => "ko-KR",
        0x0413 => "nl-NL",
        0x0415 => "pl-PL",
        0x0416 => "pt-BR",
        0x0418 => "ro-RO",
        0x0419 => "ru-RU",
        0x041b => "sk-SK",
        0x041e => "th-TH",
        0x041f => "tr-TR",
        0x0422 => "uk-UA",
        0x0429 => "fa-IR",
        0x042a => "vi-VN",
        0x0804 => "zh-CN",
        0x0809 => "en-GB",
        0x0816 => "pt-PT",
        0x0c0a => "es-ES",
        _ => return None,
    })
}

/// `rdp_add_protocols`
fn add_protocols(s: &mut Session, field: FieldId, p: u32) {
    if p == 0 {
        s.add_str(field, "rdp");
    }
    for (bit, name) in [(0x01, "ssl"), (0x02, "nla"), (0x04, "rdstls"), (0x08, "nla-ext")] {
        if p & bit != 0 {
            s.add_str(field, name);
        }
    }
}

/// `rdp_parse_client_core_data`
fn parse_client_core_data(s: &mut Session, b: &mut Bsb) {
    if b.remaining() < 134 {
        return;
    }
    b.skip(12);
    let layout = b.u32le().unwrap_or(0);
    let build = b.u32le().unwrap_or(0);
    let Some(name) = b.ptr(32) else { return };
    let ff = f();
    if let Some(mut out) = utf16le_to_utf8(name) {
        while out.last() == Some(&0) {
            out.pop();
        }
        if !out.is_empty() {
            s.add_string(ff.client_name, &out);
        }
    }
    if let Some(n) = keyboard_layout(layout) {
        s.add_str(ff.keyboard_layout, n);
    } else if layout > 0 {
        s.add_str(ff.keyboard_layout, &format!("0x{layout:04x}"));
    }
    if build > 0 {
        s.add_int(ff.client_build, build as i32);
    }
}

/// `rdp_parse_gcc_user_data`
fn parse_gcc_user_data(s: &mut Session, b: &mut Bsb) {
    while b.remaining() >= 4 && !b.is_error() {
        let typ = b.u16le().unwrap_or(0);
        let length = b.u16le().unwrap_or(0) as usize;
        if length < 4 || length > b.remaining() + 4 {
            break;
        }
        let mut block = b.sub(length - 4);
        if typ == 0xC001 {
            parse_client_core_data(s, &mut block);
        }
    }
}

/// `rdp_parse_mcs_connect`: find the "Duca" GCC user data marker.
fn parse_mcs_connect(s: &mut Session, b: &Bsb) {
    if b.remaining() < 30 {
        return;
    }
    let p = b.work();
    let remaining = p.len();
    for i in 0..remaining.saturating_sub(4) {
        if &p[i..i + 4] == b"Duca" {
            let mut g = Bsb::new(&p[i + 4..]);
            parse_gcc_user_data(s, &mut g);
            break;
        }
    }
}

#[derive(Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Rdp {
    pb: ParserBuf,
}

impl Parser for Rdp {
    /// `rdp_parser`
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        if !self.pb.add(which, data) {
            s.add_tag("rdp:frame-too-long");
            return ParserRc::Unregister;
        }
        let ff = f();
        while self.pb.len(which) >= 4 {
            let buf = self.pb.data(which);
            if buf[0] != 3 {
                return ParserRc::Unregister;
            }
            let tpkt_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if !(7..=8192).contains(&tpkt_len) {
                return ParserRc::Unregister;
            }
            if tpkt_len > buf.len() {
                break;
            }
            let mut fb = Bsb::new(&buf[4..tpkt_len]);
            fb.skip(1);
            let x224 = fb.u8().unwrap_or(0);
            if x224 == 0xE0 {
                fb.skip(5);
                if fb.remaining() >= 17 && fb.work().starts_with(b"Cookie: mstshash=") {
                    fb.skip(17);
                    let start = fb.work();
                    let n = start.iter().position(|&c| c == b'\r' || c == b'\n').unwrap_or(start.len());
                    if n > 0 {
                        s.add_string_lower(field::registry().user, &start[..n]);
                    }
                    fb.skip(n);
                    if fb.remaining() >= 2 {
                        fb.skip(2);
                    }
                }
                if fb.remaining() >= 8 && fb.u8() == Some(TYPE_RDP_NEG_REQ) {
                    fb.skip(3);
                    let p = fb.u32le().unwrap_or(0);
                    add_protocols(s, ff.requested_protocols, p);
                }
                self.pb.state[which] = RDP_STATE_GOT_REQUEST;
            } else if x224 == 0xD0 {
                fb.skip(5);
                if fb.remaining() >= 8 && fb.u8() == Some(TYPE_RDP_NEG_RSP) {
                    fb.skip(3);
                    let p = fb.u32le().unwrap_or(0);
                    add_protocols(s, ff.selected_protocol, p);
                }
                self.pb.state[which] = RDP_STATE_GOT_CONFIRM;
            } else if x224 == 0xF0 {
                fb.skip(1);
                if fb.remaining() >= 2 {
                    let t1 = fb.u8().unwrap_or(0);
                    let t2 = fb.u8().unwrap_or(0);
                    if t1 == 0x7f && t2 == 0x65 {
                        if let Some(lb) = fb.u8()
                            && lb & 0x80 != 0
                        {
                            fb.skip((lb & 0x7f) as usize);
                        }
                        parse_mcs_connect(s, &fb);
                        self.pb.state[which] = RDP_STATE_GOT_MCS;
                    }
                }
            }
            self.pb.del(which, tpkt_len);

            let st = self.pb.state;
            if st[0] >= RDP_STATE_GOT_CONFIRM && st[1] >= RDP_STATE_GOT_CONFIRM {
                return ParserRc::Unregister;
            }
            if st[which] == RDP_STATE_GOT_MCS && st[which ^ 1] >= RDP_STATE_GOT_CONFIRM {
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }
}

fn udp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() >= 8 && d[..4] == [0xff; 4] {
        s.add_protocol("rdpudp");
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("rdp") || d.len() < 12 {
        return;
    }
    if d[0] != 3 || d[1] != 0 {
        return;
    }
    let tpkt_len = u16::from_be_bytes([d[2], d[3]]) as usize;
    if tpkt_len > d.len() + 100 {
        return;
    }
    if d[5] != 0xE0 && d[5] != 0xD0 {
        return;
    }
    let cookie = d.len() >= 28 && &d[11..28] == b"Cookie: mstshash=";
    if !cookie && !matches!(d[11], TYPE_RDP_NEG_REQ | TYPE_RDP_NEG_RSP | TYPE_RDP_NEG_FAILURE) {
        return;
    }
    s.add_protocol("rdp");
    s.register_parser("rdp", Box::<Rdp>::default());
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Rdp>();
    let r = &mut *c.fields;
    let client_name = r.define("rdp", "termfield", "rdp.client-name", "Client Name", "rdp.clientName", "RDP client computer name", StrGHash, CNT);
    let keyboard_layout = r.define("rdp", "termfield", "rdp.keyboard-layout", "Keyboard Layout", "rdp.keyboardLayout", "RDP client keyboard layout", StrGHash, CNT);
    let client_build = r.define("rdp", "integer", "rdp.client-build", "Client Build", "rdp.clientBuild", "RDP client build number", IntGHash, CNT);
    let requested_protocols = r.define("rdp", "termfield", "rdp.requested-protocols", "Requested Protocols", "rdp.requestedProtocols", "RDP requested security protocols", StrGHash, CNT);
    let selected_protocol = r.define("rdp", "termfield", "rdp.selected-protocol", "Selected Protocol", "rdp.selectedProtocol", "RDP selected security protocol", StrGHash, CNT);
    let _ = FIELDS.set(F { client_name, keyboard_layout, client_build, requested_protocols, selected_protocol });

    c.tcp("rdp", "", 0, b"\x03\x00", classify);
    c.port("rdpudp", "", 3389, PORT_UDP, udp_classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        // Connection Request / Confirm payloads from socks5-rdp.pcap (behind socks, so fed directly)
        let req = hex("0300002924e00000000000436f6f6b69653a206d737473686173683d5858580d0a0100080000000000");
        let cc = hex("030000130ed000001234000200080000000000");
        let mut s = testutil::session();
        classify(&mut s, &req, 0, "");
        s.process_data(&req, 0);
        s.process_data(&cc, 1);
        assert!(s.has_protocol("rdp"));
        assert!(s.has_string(field::registry().user, b"xxx"));
        assert!(s.has_string(f().requested_protocols, b"rdp"));
        assert!(s.has_string(f().selected_protocol, b"rdp"));
    }

    fn hex(h: &str) -> Vec<u8> {
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn connection_request_and_fuzz() {
        let mut p = b"\x03\x00\x00\x00\x00\xe0\x00\x00\x00\x00\x00Cookie: mstshash=Alice\r\n\x01\x00\x08\x00\x03\x00\x00\x00".to_vec();
        let l = p.len() as u16;
        p[2..4].copy_from_slice(&l.to_be_bytes());
        p[4] = (p.len() - 5) as u8;
        let mut s = testutil::session();
        classify(&mut s, &p, 0, "");
        assert!(s.has_protocol("rdp"));
        s.process_data(&p, 0);
        assert!(s.has_string(field::registry().user, b"alice"));
        assert!(s.has_string(f().requested_protocols, b"ssl"));
        assert!(s.has_string(f().requested_protocols, b"nla"));
        testutil::fuzz_seed(&p, |s, d| {
            classify(s, d, 0, "");
            udp_classify(s, d, 0, "");
            let mut r = Rdp::default();
            r.parse(s, d, 0);
            r.parse(s, d, 1);
            parse_mcs_connect(s, &Bsb::new(d));
        });
    }
}
