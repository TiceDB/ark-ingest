//! WebSocket parser (capture/parsers/websocket.c). Not a classifier: the http parser hands the
//! connection over (sub-parser "websocket") after a 101 with `Upgrade: websocket`.

use std::sync::OnceLock;

use super::util::glib;
use super::{ParserBuf, ParserInit, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

const TEXT_SAMPLE_MAX: usize = 256;
const OPCODE_NAMES: [&str; 16] = [
    "Continuation", "Text", "Binary", "0x3", "0x4", "0x5", "0x6", "0x7", "Close", "Ping", "Pong", "0xb", "0xc", "0xd",
    "0xe", "0xf",
];

struct F {
    opcode: FieldId,
    close_code: FieldId,
    close_reason: FieldId,
    payload_bytes: FieldId,
    frame_cnt: FieldId,
    text_sample: FieldId,
    masked: FieldId,
    sample_cnt: u32,
}
static ST: OnceLock<F> = OnceLock::new();

#[derive(Clone)]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct WebSocket {
    buf: ParserBuf,
    payload_bytes: u64,
    frame_cnt: u32,
    masked_frames: u32,
    text_sample_cnt: u16,
    cur_opcode: [u8; 2],
}

/// Frame header: (header len, payload len, masked, opcode); None = need more bytes.
fn header_len(p: &[u8]) -> Option<(usize, u64, bool, u8)> {
    if p.len() < 2 {
        return None;
    }
    let opcode = p[0] & 0x0f;
    let masked = p[1] & 0x80 != 0;
    let len7 = p[1] & 0x7f;
    let mut hdr = 2;
    let pay: u64 = if len7 < 126 {
        len7 as u64
    } else if len7 == 126 {
        if p.len() < hdr + 2 {
            return None;
        }
        hdr += 2;
        ((p[2] as u64) << 8) | p[3] as u64
    } else {
        if p.len() < hdr + 8 {
            return None;
        }
        hdr += 8;
        p[2..10].iter().fold(0u64, |a, &b| (a << 8) | b as u64)
    };
    if masked {
        if p.len() < hdr + 4 {
            return None;
        }
        hdr += 4;
    }
    Some((hdr, pay, masked, opcode))
}

fn valid_prefix(b: &[u8], s: &mut Session, f: FieldId) -> bool {
    let (ok, n) = glib::utf8_validate(b);
    if ok {
        s.add_string(f, b);
        true
    } else if n > 0 {
        s.add_string(f, &b[..n]);
        true
    } else {
        false
    }
}

impl WebSocket {
    pub fn new() -> WebSocket {
        WebSocket {
            buf: ParserBuf::default(),
            payload_bytes: 0,
            frame_cnt: 0,
            masked_frames: 0,
            text_sample_cnt: 0,
            cur_opcode: [0; 2],
        }
    }

    fn save_fields(&self, s: &mut Session) {
        let f = ST.get().unwrap();
        if self.frame_cnt != 0 {
            s.add_int(f.frame_cnt, self.frame_cnt as i32);
        }
        if self.payload_bytes != 0 {
            s.add_int(f.payload_bytes, self.payload_bytes.min(0x7fff_ffff) as i32);
        }
        if self.masked_frames != 0 {
            s.add_int(f.masked, self.masked_frames as i32);
        }
    }
}

impl Default for WebSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl super::Parser for WebSocket {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let f = ST.get().unwrap();
        let w = which & 1;
        let buf = &mut self.buf;
        if !buf.add(w, data) {
            s.add_tag("websocket:frame-too-long");
            return ParserRc::Unregister;
        }
        while buf.len(w) >= 2 {
            let Some((hdr_len, pay_len, masked, opcode)) = header_len(buf.data(w)) else { return ParserRc::Continue };
            if pay_len > 0x7fff_ffff - 14 {
                s.add_tag("websocket:bad-length");
                return ParserRc::Unregister;
            }
            let hdr = buf.data(w);
            let mut key = [0u8; 4];
            if masked {
                key.copy_from_slice(&hdr[hdr_len - 4..hdr_len]);
            }
            let total = hdr_len as u64 + pay_len;
            let complete = total <= buf.len(w) as u64;
            if !complete && total <= buf.buf_max as u64 {
                return ParserRc::Continue;
            }
            if opcode != 0 {
                if opcode == 1 || opcode == 2 {
                    self.cur_opcode[w] = opcode;
                }
                s.add_str(f.opcode, OPCODE_NAMES[opcode as usize]);
            }
            self.frame_cnt = self.frame_cnt.wrapping_add(1);
            self.payload_bytes += pay_len;
            if masked {
                self.masked_frames = self.masked_frames.wrapping_add(1);
            }
            let eff = if opcode == 0 { self.cur_opcode[w] } else { opcode };
            if (eff == 1 || opcode == 8) && complete {
                let pay = &buf.data(w)[hdr_len..total as usize];
                if eff == 1 && (self.text_sample_cnt as u32) < f.sample_cnt && pay_len > 0 {
                    let n = (pay_len as usize).min(TEXT_SAMPLE_MAX);
                    let sample: Vec<u8> = (0..n)
                        .map(|i| {
                            let mut c = pay[i];
                            if masked {
                                c ^= key[i & 3];
                            }
                            if c < 0x20 && c != b'\t' && c != b'\n' && c != b'\r' { b'.' } else { c }
                        })
                        .collect();
                    if valid_prefix(&sample, s, f.text_sample) {
                        self.text_sample_cnt += 1;
                    }
                } else if opcode == 8 && pay_len >= 2 {
                    let (mut b0, mut b1) = (pay[0], pay[1]);
                    if masked {
                        b0 ^= key[0];
                        b1 ^= key[1];
                    }
                    s.add_int(f.close_code, ((b0 as i32) << 8) | b1 as i32);
                    if pay_len > 2 {
                        let rlen = (pay_len as usize - 2).min(123);
                        let reason: Vec<u8> = (0..rlen)
                            .map(|i| {
                                let mut c = pay[2 + i];
                                if masked {
                                    c ^= key[(2 + i) & 3];
                                }
                                if c < 0x20 && c != b'\t' { b'.' } else { c }
                            })
                            .collect();
                        valid_prefix(&reason, s, f.close_reason);
                    }
                }
            }
            if complete {
                buf.del(w, total as usize);
            } else {
                buf.skip(w, total as usize);
                return ParserRc::Continue;
            }
        }
        ParserRc::Continue
    }

    fn save(&mut self, s: &mut Session, _final: bool) {
        self.save_fields(s);
    }

    fn free(&mut self, s: &mut Session) {
        self.save_fields(s);
    }
}

/// "http" sub-parser: called by http on a 101, takes over the http parser's slot.
fn register_sub(s: &mut Session, _uw: &'static str, data: &[u8], which: usize) {
    let mut ws = WebSocket::new();
    if !data.is_empty() && super::Parser::parse(&mut ws, s, data, which) == ParserRc::Unregister {
        super::Parser::free(&mut ws, s);
        s.replace_current_parser(None);
        return;
    }
    s.replace_current_parser(Some(("websocket", Box::new(ws))));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<WebSocket>();
    let fl = &mut *c.fields;
    let opcode = fl.define("websocket", "termfield", "websocket.opcode", "Opcode", "websocket.opcode", "WebSocket frame opcode (Text, Binary, Ping, Pong, Close, ...)", StrGHash, CNT);
    let close_code = fl.define("websocket", "integer", "websocket.closeCode", "Close Code", "websocket.closeCode", "WebSocket close status code", IntGHash, CNT);
    let close_reason = fl.define("websocket", "termfield", "websocket.closeReason", "Close Reason", "websocket.closeReason", "WebSocket close reason text", StrGHash, CNT);
    let payload_bytes = fl.define("websocket", "integer", "websocket.payloadBytes", "Payload Bytes", "websocket.payloadBytes", "Total WebSocket payload bytes observed", Int, 0);
    let frame_cnt = fl.define("websocket", "integer", "websocket.frameCnt", "Frame Count", "websocket.frameCnt", "Total WebSocket frames observed", Int, 0);
    let text_sample = fl.define("websocket", "termfield", "websocket.textSample", "Text Sample", "websocket.textSample", "Sample of WebSocket text frame payload (truncated to 256 bytes)", StrGHash, CNT);
    let masked = fl.define("websocket", "integer", "websocket.maskedFromClient", "Masked Frames", "websocket.maskedFromClient", "Number of WebSocket frames with the MASK bit set (must be set on client->server frames per RFC 6455)", Int, 0);
    c.register_sub("http", b"websocket", register_sub, "");
    let sample_cnt = c.cfg.raw.int("websocketTextSampleCnt", 4, 0, 1024);
    let _ = ST.set(F { opcode, close_code, close_reason, payload_bytes, frame_cnt, text_sample, masked, sample_cnt });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil::{assert_pcap, fuzz, session};
    use crate::parsers::Parser;

    #[test]
    fn frames() {
        let mut s = session();
        let mut ws = WebSocket::new();
        // masked text "Hi", unmasked close 1000 "bye"
        let d = [0x81, 0x82, 1, 2, 3, 4, b'H' ^ 1, b'i' ^ 2, 0x88, 0x05, 0x03, 0xe8, b'b', b'y', b'e'];
        assert_eq!(ws.parse(&mut s, &d, 0), ParserRc::Continue);
        ws.save(&mut s, true);
        let f = ST.get().unwrap();
        assert!(s.has_string(f.text_sample, b"Hi"));
        assert!(s.has_string(f.close_reason, b"bye"));
        assert!(s.has_string(f.opcode, b"Close"));
    }

    #[test]
    fn corpus() {
        assert_pcap("websocket", &["\"hello websocket\"", "\"frameCnt\":5"]);
    }

    #[test]
    fn robustness() {
        fuzz(|s, d| {
            let mut ws = WebSocket::new();
            let _ = ws.parse(s, d, 0);
            let _ = ws.parse(s, d, 1);
            ws.free(s);
        });
    }
}
