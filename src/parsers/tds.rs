//! Port of parsers/tds.c: TDS 4.2/5.0 and 7.x logins (user name, NTLMSSP via SSPI).

use super::util::ntlm::{self, ucs2le_to_utf8};
use super::{ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{self, FieldId};
use crate::session::Session;

fn user_field() -> FieldId {
    field::registry().user
}

/// `tds7_add_string_field`
fn add_string_field(s: &mut Session, field: FieldId, data: &[u8], offset: usize, chars: usize) {
    if chars == 0 {
        return;
    }
    let byte_len = chars * 2;
    if offset + byte_len > data.len() {
        return;
    }
    if let Some(utf8) = ucs2le_to_utf8(&data[offset..offset + byte_len]) {
        s.add_string_lower(field, &utf8);
    }
}

#[derive(Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Tds {
    pb: ParserBuf,
}

impl Parser for Tds {
    /// `tds_parser`
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        if !self.pb.add(which, data) {
            s.add_tag("tds:packet-too-long");
            return ParserRc::Unregister;
        }
        if self.pb.version == 7 {
            let ptr = self.pb.data(which);
            let mut pos = 0usize;
            while pos + 8 <= ptr.len() {
                let pkt_type = ptr[pos];
                let pkt_len = u16::from_be_bytes([ptr[pos + 2], ptr[pos + 3]]) as usize;
                if pkt_len < 8 || pkt_len > self.pb.buf_max {
                    s.add_tag("tds:packet-too-long");
                    return ParserRc::Unregister;
                }
                if pos + pkt_len > ptr.len() {
                    break;
                }
                if pkt_type == 0x10 && which == 0 {
                    if pkt_len >= 8 + 86 {
                        let pkt = &ptr[pos + 8..pos + pkt_len];
                        let le16 = |i: usize| u16::from_le_bytes([pkt[i], pkt[i + 1]]) as usize;
                        add_string_field(s, user_field(), pkt, le16(40), le16(42));
                        let sspi_off = le16(78);
                        let mut sspi_len = le16(80);
                        if sspi_len == 0xFFFF && pkt.len() >= 94 {
                            sspi_len = u32::from_le_bytes([pkt[90], pkt[91], pkt[92], pkt[93]]) as usize;
                        }
                        if sspi_len >= 12 && sspi_off <= pkt.len() && sspi_len <= pkt.len() - sspi_off {
                            ntlm::decode(s, &pkt[sspi_off..sspi_off + sspi_len]);
                        }
                    }
                } else if pkt_type == 0x11 && pkt_len > 8 {
                    ntlm::decode(s, &ptr[pos + 8..pos + pkt_len]);
                }
                pos += pkt_len;
            }
            if pos > 0 {
                self.pb.del(which, pos);
            }
        } else {
            let b = self.pb.data(0);
            if b.len() > 598 {
                let n = b[69] as usize;
                s.add_string_lower(user_field(), &b[39..39 + n]);
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if which != 0 || s.has_protocol("tds") {
        return;
    }
    let mut p = Tds::default();
    if d[0] == 0x10 || d[0] == 0x12 {
        if d.len() < 50 {
            return;
        }
        p.pb.version = 7;
    } else if d[0] == 0x02 {
        if d.len() < 512 {
            return;
        }
        p.pb.version = 0;
    } else {
        return;
    }
    s.add_protocol("tds");
    s.register_parser("tds", Box::new(p));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Tds>();
    c.tcp("tds", "", 0, b"\x02\x00\x02\x00\x00\x00\x01\x00", classify);
    c.tcp("tds7", "", 0, b"\x10\x01", classify);
    c.tcp("tds7", "", 0, b"\x12\x01", classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("tds7", &["\"tds\""]);
        testutil::assert_pcap("tds5", &["\"tds\""]);
    }

    #[test]
    fn login7_and_fuzz() {
        let mut body = vec![0u8; 94];
        let user: Vec<u8> = "SA".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        body[40..42].copy_from_slice(&94u16.to_le_bytes());
        body[42..44].copy_from_slice(&2u16.to_le_bytes());
        body.extend_from_slice(&user);
        let mut p = vec![0x10, 0x01, 0, 0, 0, 0, 1, 0];
        p.extend_from_slice(&body);
        let l = p.len() as u16;
        p[2..4].copy_from_slice(&l.to_be_bytes());
        let mut s = testutil::session();
        classify(&mut s, &p, 0, "");
        s.process_data(&p, 0);
        assert!(s.has_protocol("tds"));
        assert!(s.has_string(user_field(), b"sa"));
        testutil::fuzz_seed(&p, |s, d| {
            if d.len() >= 2 {
                classify(s, d, 0, "");
            }
            for v in [0, 7] {
                let mut t = Tds::default();
                t.pb.version = v;
                t.parse(s, d, 0);
                t.parse(s, d, 1);
            }
        });
    }
}
