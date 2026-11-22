//! DTLS over UDP (parsers/dtls.c): protocol, JA4 ("d" prefix) from the ClientHello, certificates.
//! Handshake fragments are reassembled per direction. Arkime's "dtls_process_server_hello" named
//! function (closed ja4plus plugin) is `ja4plus::ja4s`: JA4S of the ServerHello when `ja4plus=true`.

use std::sync::OnceLock;

use super::tls::{alpn_to_ja4alpn, build_ja4, is_grease};
use super::util::asn1::Bsb;
use super::{certs, Parser, ParserBuf, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    ja4: FieldId,
    ja4_raw: FieldId,
    ja4_raw_on: bool,
}

static FIELDS: OnceLock<F> = OnceLock::new();

fn ja4_version(ver: u16) -> &'static [u8; 2] {
    match ver {
        0x0002 => b"s2",
        0x0300 => b"s3",
        0x0301 => b"10",
        0x0302 => b"11",
        0x0303 => b"12",
        0x0304 => b"13",
        0xfeff => b"d1",
        0xfefd => b"d2",
        0xfefc => b"d3",
        _ => b"00",
    }
}

/// dtls_process_client_hello (body without the handshake header)
fn client_hello(s: &mut Session, data: &[u8]) {
    let Some(f) = FIELDS.get() else { return };
    let mut has_sni = b'i';
    let mut ciphers: Vec<u16> = Vec::new();
    let mut num_ext: usize = 0;
    let mut exts: Vec<u16> = Vec::new();
    let mut algos: Vec<u16> = Vec::new();
    let mut alpn = *b"00";

    let mut cb = Bsb::new(data);
    let mut ver = cb.u16().unwrap_or(0);
    if cb.is_error() || cb.remaining() <= 32 {
        return;
    }
    cb.skip(32);
    let mut skiplen: i64 = cb.u8().map(|v| v as i64).unwrap_or(0);
    cb.skip(skiplen as usize);
    skiplen = cb.u8().map(|v| v as i64).unwrap_or(skiplen);
    cb.skip(skiplen as usize);
    skiplen = cb.u16().map(|v| v as i64).unwrap_or(skiplen);
    while cb.not_error() && skiplen >= 2 {
        let c = cb.u16().unwrap_or(0);
        if !is_grease(c as u32) && ciphers.len() < 256 {
            ciphers.push(c);
        }
        skiplen -= 2;
    }
    cb.skip(skiplen as usize);
    skiplen = cb.u8().map(|v| v as i64).unwrap_or(skiplen);
    cb.skip(skiplen as usize);

    if cb.remaining() >= 6 {
        let etotlen = (cb.u16().unwrap_or(0) as usize).min(cb.remaining());
        let mut eb = cb.sub(etotlen);
        while eb.remaining() >= 4 {
            let etype = eb.u16().unwrap_or(0);
            let elen = eb.u16().unwrap_or(0) as usize;
            if is_grease(etype as u32) {
                eb.skip(elen);
                continue;
            }
            num_ext += 1;
            if exts.len() < 256 {
                exts.push(etype);
            }
            if elen > eb.remaining() {
                break;
            }
            match etype {
                0 => {
                    exts.pop();
                    let mut b = eb.sub(elen);
                    let mut sni: i64 = 0;
                    sni = b.u16().map(|v| v as i64).unwrap_or(sni);
                    if sni != b.remaining() as i64 {
                        continue;
                    }
                    sni = b.u8().map(|v| v as i64).unwrap_or(sni);
                    if sni != 0 {
                        continue;
                    }
                    sni = b.u16().map(|v| v as i64).unwrap_or(sni);
                    if sni != b.remaining() as i64 {
                        continue;
                    }
                    has_sni = b'd';
                }
                0x000d => {
                    let mut b = eb.sub(elen);
                    let llen = b.u16().unwrap_or(0) as usize;
                    b.shrink_remaining(llen);
                    while b.remaining() >= 2 {
                        let a = b.u16().unwrap_or(0);
                        if !is_grease(a as u32) && algos.len() < 256 {
                            algos.push(a);
                        }
                    }
                }
                0x10 => {
                    exts.pop();
                    let mut b = eb.sub(elen);
                    b.skip(2);
                    let alen = b.u8().unwrap_or(0) as usize;
                    let astr = b.ptr(alen);
                    if alen > 0
                        && let Some(a) = astr
                        && b.not_error()
                    {
                        alpn = alpn_to_ja4alpn(a);
                    }
                }
                0x2b => {
                    let mut b = eb.sub(elen);
                    let llen = b.u8().unwrap_or(0) as usize;
                    b.shrink_remaining(llen);
                    while b.remaining() >= 2 {
                        let sv = b.u16().unwrap_or(0);
                        if !is_grease(sv as u32) {
                            // DTLS versions are inverted: the newest offered is the smallest
                            ver = if ver == 0 { sv } else { sv.min(ver) };
                        }
                    }
                }
                _ => eb.skip(elen),
            }
        }
    }

    let (ja4, raw) = build_ja4(b'd', ja4_version(ver), has_sni, &mut ciphers, num_ext, &mut exts, &algos, alpn, 5 * 256 * 3 + 1);
    s.add_string(f.ja4, &ja4);
    if f.ja4_raw_on
        && let Some(r) = raw
    {
        s.add_string(f.ja4_raw, &r);
    }
}

fn handshake(s: &mut Session, typ: u8, data: &[u8]) {
    match typ {
        1 => client_hello(s, data),
        2 => super::ja4plus::ja4s(s, data, true),
        11 => certs::process_server_certificate(s, data),
        _ => {}
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Dtls {
    pb: ParserBuf,
}

/// dtls_fragment: append in order, true once the whole message is buffered (`state` = (msgSeq << 8 | type) + 1).
#[allow(clippy::too_many_arguments)]
fn fragment(pb: &mut ParserBuf, which: usize, typ: u8, seq: u16, hlen: u32, off: u32, data: &[u8], flen: u32) -> bool {
    if hlen as usize > pb.buf_max || off as u64 + flen as u64 > hlen as u64 {
        return false;
    }
    let key = (((seq as i32) << 8) | typ as i32) + 1;
    if pb.state[which] != key {
        pb.buf[which].clear();
        pb.state[which] = key;
    }
    let len = pb.len(which);
    if off as usize > len {
        return false;
    }
    let end = (off + flen) as usize;
    if end > len {
        let from = len - off as usize;
        pb.add(which, &data[from..from + (end - len)]);
    }
    pb.len(which) >= hlen as usize
}

impl Parser for Dtls {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if data.len() < 13 {
            return ParserRc::Continue;
        }
        if data[0] != 22 {
            return ParserRc::Unregister;
        }
        let mut bb = Bsb::new(data);
        while bb.not_error() && bb.remaining() >= 13 {
            bb.skip(11);
            let tlen = bb.u16().unwrap_or(0) as usize;
            if tlen > bb.remaining() {
                return ParserRc::Continue;
            }
            let mut msg = bb.sub(tlen);
            while bb.not_error() && msg.not_error() && msg.remaining() > 12 {
                let typ = msg.u8().unwrap_or(0);
                let hlen = msg.u24().unwrap_or(0);
                let seq = msg.u16().unwrap_or(0);
                let off = msg.u24().unwrap_or(0);
                let flen = msg.u24().unwrap_or(0);
                if msg.is_error() || flen as usize > msg.remaining() {
                    break;
                }
                let w = msg.work();
                if off == 0 && flen >= hlen {
                    handshake(s, typ, &w[..flen as usize]);
                } else if fragment(&mut self.pb, which, typ, seq, hlen, off, w, flen) {
                    let m = std::mem::take(&mut self.pb.buf[which]);
                    handshake(s, typ, &m[..(hlen as usize).min(m.len())]);
                    self.pb.state[which] = 0;
                }
                msg.skip(flen as usize);
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, data: &[u8], _which: usize, _uw: &'static str) {
    if data.len() < 100 || data[13] != 1 {
        return;
    }
    if s.has_parser("dtls") {
        return;
    }
    s.add_protocol("dtls");
    s.register_parser("dtls", Box::new(Dtls { pb: ParserBuf::new(1024, 0xffff) }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Dtls>();
    c.udp("dtls", "", 0, b"\x16\x01\x00", classify);
    c.udp("dtls", "", 0, b"\x16\xfe\xff", classify);
    c.udp("dtls", "", 0, b"\x16\xfe\xfe", classify);
    c.udp("dtls", "", 0, b"\x16\xfe\xfd", classify);
    let ja4_raw_on = c.cfg.raw.boolean("ja4Raw", false);
    let r = &mut *c.fields;
    let gh = FieldType::StrGHash;
    let ja4 = r.define("tls", "lotermfield", "tls.ja4", "JA4", "tls.ja4", "SSL/TLS JA4 field", gh, flags::CNT);
    let ja4_raw = r.define("tls", "lotermfield", "tls.ja4_r", "JA4_r", "tls.ja4_r", "SSL/TLS JA4_r field", gh, flags::CNT);
    let _ = FIELDS.set(F { ja4, ja4_raw, ja4_raw_on });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_reassembly() {
        let mut b = ParserBuf::new(1024, 0xffff);
        assert!(!fragment(&mut b, 0, 1, 0, 10, 0, b"abcde", 5));
        assert!(!fragment(&mut b, 0, 1, 0, 10, 7, b"hij", 3)); // gap
        assert!(fragment(&mut b, 0, 1, 0, 10, 3, b"defghij", 7));
        assert_eq!(b.buf[0], b"abcdefghij");
        assert!(!fragment(&mut b, 0, 1, 0, 10, 8, b"xxxx", 4)); // past end
    }

    #[test]
    fn client_hello_garbage_no_panic() {
        let mut x: u32 = 99;
        for len in 0..400usize {
            let mut d = vec![0u8; len];
            for v in d.iter_mut() {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *v = x as u8;
            }
            let mut b = ParserBuf::new(1024, 0xffff);
            let _ = fragment(&mut b, 1, d.first().copied().unwrap_or(0), 0, len as u32, 0, &d, len as u32 / 2);
        }
    }

    #[test]
    fn corpus_dtls() {
        crate::parsers::util::testutil::assert_pcap("wireshark-dtls0", &["\"ja4\":[\"d00i270000_fd1a708466c1_000000000000\"]", "\"dtls\""]);
    }

    #[test]
    fn fuzz_dtls() {
        crate::parsers::util::testutil::fuzz_seed(b"\x16\xfe\xff\x00\x00\x00\x00\x00\x00\x00\x00\x00\x20\x01\x00\x00\x14\x00\x00\x00\x00\x00\x00\x14", |s, d| {
            client_hello(s, d);
            let mut p = Dtls { pb: ParserBuf::new(1024, 0xffff) };
            let _ = p.parse(s, d, 0);
            let _ = p.parse(s, d, 1);
        });
    }
}
