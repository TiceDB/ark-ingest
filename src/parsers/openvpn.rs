//! OpenVPN (parsers/openvpn.c): HARD_RESET_CLIENT_V2 classification (UDP and TCP framing) and
//! extraction of the inner TLS handshake from P_CONTROL_V1 records, handed to the TLS/cert parsers.

use super::util::asn1::Bsb;
use super::{certs, tls, Parser, ParserBuf, ParserInit, ParserRc};
use crate::session::Session;

const OP_CONTROL_V1: u8 = 4;
const OP_DATA_V1: u8 = 6;
const OP_DATA_V2: u8 = 9;
const BUF_MAX: usize = 65535;
const MAX_FRAMES: u16 = 256;

fn hmac_from_len(len: usize) -> i32 {
    match len {
        14 => 0,
        38 => 16,
        42 => 20,
        54 => 32,
        86 => 64,
        _ => -1,
    }
}

/// Hmac size of a valid HARD_RESET_CLIENT_V2 record body, -1 otherwise.
fn validate_client_hardreset(d: &[u8]) -> i32 {
    let len = d.len();
    if len < 14 || d[0] != 0x38 {
        return -1;
    }
    let h = hmac_from_len(len);
    if h < 0 {
        return -1;
    }
    if d[len - 5..].iter().any(|&b| b != 0) {
        return -1;
    }
    h
}

#[derive(serde::Serialize, serde::Deserialize)]
struct OpenVpn {
    tls: ParserBuf,
    tcp: Option<ParserBuf>,
    frames: u16,
    hmac_size: u8,
}

const UNREG: i32 = -1;

impl OpenVpn {
    fn consume_tls(&mut self, s: &mut Session, which: usize) -> i32 {
        while self.tls.len(which) >= 5 {
            let buf = &self.tls.buf[which];
            let ctype = buf[0];
            let reclen = ((buf[3] as usize) << 8) | buf[4] as usize;
            if ctype != 0x16 {
                return UNREG;
            }
            if buf.len() - 5 < reclen {
                return 0;
            }
            let mut hb = Bsb::new(&buf[5..5 + reclen]);
            while hb.remaining() >= 4 {
                let hstart = hb.position();
                let htype = hb.u8().unwrap_or(0);
                let hlen = hb.u24().unwrap_or(0) as usize;
                let body = hb.ptr(hlen);
                let Some(body) = body.filter(|_| hb.not_error()) else { return UNREG };
                match htype {
                    1 => tls::process_client_hello(s, &hb.buf()[hstart..hstart + hlen + 4]),
                    2 => tls::process_server_hello(s, body),
                    11 => certs::process_server_certificate(s, body),
                    _ => {}
                }
            }
            self.tls.del(which, 5 + reclen);
        }
        0
    }

    fn process_record(&mut self, s: &mut Session, p: &[u8], which: usize) -> i32 {
        self.frames = self.frames.wrapping_add(1);
        if self.frames > MAX_FRAMES {
            return UNREG;
        }
        let mut b = Bsb::new(p);
        let Some(op) = b.u8() else { return 0 };
        let opcode = op >> 3;
        if opcode == OP_DATA_V1 || opcode == OP_DATA_V2 {
            return UNREG;
        }
        if opcode != OP_CONTROL_V1 {
            return 0;
        }
        b.skip(8);
        if self.hmac_size != 0 {
            b.skip(self.hmac_size as usize + 8);
        }
        let arrlen = b.u8().unwrap_or(0);
        b.skip(arrlen as usize * 4);
        if arrlen > 0 {
            b.skip(8);
        }
        b.skip(4);
        if b.is_error() {
            return UNREG;
        }
        let ss = b.work();
        if ss.is_empty() {
            return 0;
        }
        if !self.tls.add(which, ss) {
            return UNREG;
        }
        self.consume_tls(s, which)
    }
}

impl Parser for OpenVpn {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let Some(mut tcp) = self.tcp.take() else {
            return if self.process_record(s, data, which) != 0 { ParserRc::Unregister } else { ParserRc::Continue };
        };
        let rc = (|| {
            if !tcp.add(which, data) {
                return ParserRc::Unregister;
            }
            while tcp.len(which) >= 2 {
                let buf = &tcp.buf[which];
                let rlen = ((buf[0] as usize) << 8) | buf[1] as usize;
                if rlen == 0 {
                    return ParserRc::Unregister;
                }
                if buf.len() - 2 < rlen {
                    return ParserRc::Continue;
                }
                if self.process_record(s, &buf[2..2 + rlen], which) != 0 {
                    return ParserRc::Unregister;
                }
                tcp.del(which, 2 + rlen);
            }
            ParserRc::Continue
        })();
        self.tcp = Some(tcp);
        rc
    }
}

fn register(s: &mut Session, is_tcp: bool, hmac: i32) {
    if s.has_parser("openvpn") {
        return;
    }
    let ov = OpenVpn {
        tls: ParserBuf::new(2048, BUF_MAX),
        tcp: if is_tcp { Some(ParserBuf::new(2048, BUF_MAX)) } else { None },
        frames: 0,
        hmac_size: hmac as u8,
    };
    s.register_parser("openvpn", Box::new(ov));
}

fn udp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("openvpn") {
        return;
    }
    let h = validate_client_hardreset(d);
    if h < 0 {
        return;
    }
    s.add_protocol("openvpn");
    register(s, false, h);
}

fn tcp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("openvpn") || d.len() < 3 {
        return;
    }
    let rlen = ((d[0] as usize) << 8) | d[1] as usize;
    if rlen + 2 > d.len() {
        return;
    }
    let h = validate_client_hardreset(&d[2..2 + rlen]);
    if h < 0 {
        return;
    }
    s.add_protocol("openvpn");
    register(s, true, h);
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<OpenVpn>();
    c.udp("openvpn", "", 0, b"\x38", udp_classify);
    c.tcp("openvpn", "", 0, b"\x00\x0e\x38", tcp_classify);
    c.tcp("openvpn", "", 0, b"\x00\x26\x38", tcp_classify);
    c.tcp("openvpn", "", 0, b"\x00\x2a\x38", tcp_classify);
    c.tcp("openvpn", "", 0, b"\x00\x36\x38", tcp_classify);
    c.tcp("openvpn", "", 0, b"\x00\x56\x38", tcp_classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn hardreset() {
        let mut d = vec![0u8; 14];
        d[0] = 0x38;
        d[1] = 7;
        assert_eq!(validate_client_hardreset(&d), 0);
        d[13] = 1;
        assert_eq!(validate_client_hardreset(&d), -1);
        let mut d = vec![0u8; 42];
        d[0] = 0x38;
        assert_eq!(validate_client_hardreset(&d), 20);
        assert_eq!(validate_client_hardreset(&d[..41]), -1);
    }

    #[test]
    fn random_no_panic() {
        let mut seed = 5u64;
        for i in 0..300usize {
            let mut s = testutil::session_proto(if i % 2 == 0 { 6 } else { 17 });
            let mut ov = OpenVpn {
                tls: ParserBuf::new(2048, BUF_MAX),
                tcp: if i % 2 == 0 { Some(ParserBuf::new(2048, BUF_MAX)) } else { None },
                frames: 0,
                hmac_size: [0u8, 16, 20, 32, 64][i % 5],
            };
            for j in 0..10 {
                let mut d = testutil::rand_bytes(&mut seed, (i * 31 + j * 17) % 600);
                if d.len() > 30 {
                    d[0] = (OP_CONTROL_V1 << 3) | 1;
                    d[9] = 0;
                    d[14] = 0x16;
                }
                if ov.parse(&mut s, &d, j & 1) == ParserRc::Unregister {
                    break;
                }
            }
        }
    }

    #[test]
    fn corpus_openvpn() {
        crate::parsers::util::testutil::assert_pcap(
            "openvpn_synthetic",
            &["\"openvpn\"", "\"ja3\":[\"feb53fe05f3e7852942a6e3cb98e8b45\"]", "\"ja4\":[\"t12d030200_f81807f6db74_b9a491fefe05\"]"],
        );
    }
}
