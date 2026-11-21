//! HTTP/2 parser (capture/parsers/http2.c): frames, HPACK headers (util::hpack), body md5/sha256/magic.
//! Reached by the connection preface classifier or by an h2c upgrade from the http parser.

use std::sync::OnceLock;

use md5::{Digest, Md5};
use sha2::Sha256;

use super::util::hpack::Inflater;
use super::util::{glib, magic};
use super::{http, ParserInit, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

const MAX_URL_LENGTH: usize = 4096;
const MAX_HTTP2_SIZE: usize = 20000;
const MAX_STREAMS: usize = 16;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;
const T_DATA: u8 = 0;
const T_HEADERS: u8 = 1;
const T_RST_STREAM: u8 = 3;
const T_PUSH_PROMISE: u8 = 5;
const T_CONTINUATION: u8 = 9;

const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

struct F {
    statuscode: FieldId,
    method: FieldId,
    host: FieldId,
    magic: FieldId,
    md5: FieldId,
    sha256: FieldId,
    urls: FieldId,
    sha: bool,
}
static ST: OnceLock<F> = OnceLock::new();

#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Stream {
    id: u32,
    ended: u8,
    md5_started: u8,
    #[serde(with = "crate::spill::with::opt_static_str2")]
    magic: [Option<&'static str>; 2],
    #[serde(with = "crate::spill::with::hash2")]
    md5: [Md5; 2],
    #[serde(with = "crate::spill::with::opt_hash2")]
    sha256: [Option<Sha256>; 2],
    authority: Vec<u8>,
}

#[derive(Clone)]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Http2 {
    inflater: [Option<Inflater>; 2],
    data: [Vec<u8>; 2],
    last_type: [u8; 2],
    data_padding: [u8; 2],
    is_end: [bool; 2],
    data_needed: [usize; 2],
    data_stream_id: [u32; 2],
    which: i32,
    num_streams: usize,
    streams: Vec<Stream>,
}

impl Http2 {
    fn new(which: i32) -> Http2 {
        Http2 {
            inflater: [None, None],
            data: [Vec::new(), Vec::new()],
            last_type: [0; 2],
            data_padding: [0; 2],
            is_end: [false; 2],
            data_needed: [0; 2],
            data_stream_id: [0; 2],
            which,
            num_streams: 0,
            streams: vec![Stream::default(); MAX_STREAMS],
        }
    }

    fn spos_get(&mut self, stream_id: u32, create: bool) -> Option<usize> {
        let sid = (stream_id & 0x7fff_ffff) + 1;
        if let Some(i) = (0..self.num_streams).find(|&i| self.streams[i].id == sid) {
            return Some(i);
        }
        if !create {
            return None;
        }
        if let Some(i) = (0..self.num_streams).find(|&i| self.streams[i].id == 0) {
            self.streams[i].id = sid;
            return Some(i);
        }
        if self.num_streams == MAX_STREAMS {
            return None;
        }
        self.streams[self.num_streams].id = sid;
        self.num_streams += 1;
        Some(self.num_streams - 1)
    }

    fn spos_free(&mut self, stream_id: u32) {
        let sid = (stream_id & 0x7fff_ffff) + 1;
        if let Some(i) = (0..self.num_streams).find(|&i| self.streams[i].id == sid) {
            self.streams[i] = Stream::default();
        }
    }

    fn stream_end(&mut self, stream_id: u32, which: usize) {
        let Some(sp) = self.spos_get(stream_id, false) else { return };
        self.streams[sp].ended |= 1 << which;
        if self.streams[sp].ended == 0x3 {
            self.spos_free(stream_id);
        }
    }

    fn parse_header_block(&mut self, s: &mut Session, which: usize, flags: u8, stream_id: u32, input: &[u8]) {
        let f = ST.get().unwrap();
        let spos = self.spos_get(stream_id, true);
        if spos.is_none() {
            s.add_tag("http2:too-many-streams");
        }
        let fin = flags & FLAG_END_HEADERS != 0;
        let (headers, err) = self.inflater[which].get_or_insert_with(Inflater::default).inflate(input, fin);
        let mut count = 0;
        let mut bytes = 0usize;
        let mut over = false;
        let mut path: Vec<u8> = Vec::new();
        let mut truncated = false;
        for (name, value) in headers {
            if over {
                continue;
            }
            count += 1;
            bytes += name.len() + value.len();
            if count > 256 || bytes > 65536 {
                s.add_tag("http2:hpack-budget-exceeded");
                over = true;
            } else if name.first() == Some(&b':') {
                match &name[..] {
                    b":method" => {
                        s.add_string(f.method, &value);
                    }
                    b":authority" => {
                        match memchr::memchr(b':', &value) {
                            Some(c) => s.add_string(f.host, &value[..c]),
                            None => s.add_string(f.host, &value),
                        };
                        if let Some(sp) = spos {
                            let n = value.len().min(255);
                            self.streams[sp].authority = value[..n].to_ascii_lowercase();
                        }
                    }
                    b":path" => {
                        http::parse_url(s, &value);
                        let n = value.len().min(MAX_URL_LENGTH);
                        if n != value.len() {
                            truncated = true;
                        }
                        path = value[..n].to_vec();
                    }
                    b":status" => {
                        s.add_int(f.statuscode, glib::atoin(&value));
                    }
                    _ => {}
                }
            } else {
                http::add_header(s, FieldId::NONE, which as i32 == self.which, &name, &value);
                if name == b"cookie" {
                    http::parse_cookie(s, &value);
                }
            }
        }
        if err || path.is_empty() {
            return;
        }
        let Some(sp) = spos else { return };
        let mut uri = self.streams[sp].authority.clone();
        let copy = path.len().min(MAX_URL_LENGTH - uri.len());
        if copy != path.len() {
            truncated = true;
        }
        uri.extend_from_slice(&path[..copy]);
        s.add_string(f.urls, &uri);
        if truncated {
            s.add_tag("http:url-truncated");
        }
    }

    fn parse_frame_headers(&mut self, s: &mut Session, which: usize, flags: u8, sid: u32, mut input: &[u8]) {
        if flags & FLAG_PADDED != 0 {
            if input.is_empty() {
                return;
            }
            let pad = input[0] as usize;
            if pad >= input.len() {
                return;
            }
            input = &input[1..input.len() - pad];
        }
        if flags & FLAG_PRIORITY != 0 {
            if input.len() < 5 {
                return;
            }
            input = &input[5..];
        }
        self.parse_header_block(s, which, flags, sid, input);
    }

    fn parse_frame_push_promise(&mut self, s: &mut Session, which: usize, flags: u8, sid: u32, mut input: &[u8]) {
        if flags & FLAG_PADDED != 0 {
            if input.is_empty() {
                return;
            }
            let pad = input[0] as usize;
            if pad >= input.len() {
                return;
            }
            input = &input[1..input.len() - pad];
        }
        if input.len() < 4 {
            return;
        }
        self.parse_header_block(s, which, flags, sid, &input[4..]);
    }

    fn parse_frame_data(&mut self, s: &mut Session, which: usize, flags: u8, sid: u32, mut input: &[u8], initial: bool) {
        let f = ST.get().unwrap();
        if initial {
            if flags & FLAG_PADDED != 0 {
                if input.is_empty() {
                    return;
                }
                self.data_padding[which] = input[0];
                input = &input[1..];
            } else {
                self.data_padding[which] = 0;
            }
            self.is_end[which] = flags & FLAG_END_STREAM != 0;
        }
        if self.data_needed[which] == 0 {
            let pad = self.data_padding[which] as usize;
            if pad > input.len() {
                return;
            }
            input = &input[..input.len() - pad];
        }
        let Some(sp) = self.spos_get(sid, false) else {
            s.add_tag("http2:data-frame-after-close");
            return;
        };
        if initial {
            self.streams[sp].magic[which] = magic::magic(s, f.magic, input);
        }
        let st = &mut self.streams[sp];
        if st.md5_started & (1 << which) == 0 {
            st.md5[which] = Md5::new();
            st.md5_started |= 1 << which;
            if f.sha && st.sha256[which].is_none() {
                st.sha256[which] = Some(Sha256::new());
            }
        }
        st.md5[which].update(input);
        if let Some(h) = st.sha256[which].as_mut() {
            h.update(input);
        }
        if self.is_end[which] && self.data_needed[which] == 0 {
            let d = std::mem::take(&mut st.md5[which]).finalize();
            s.add_string_uw(f.md5, hex(&d).as_bytes(), st.magic[which]);
            st.md5_started &= !(1 << which);
            if let Some(h) = st.sha256[which].as_mut() {
                let d = std::mem::take(h).finalize();
                s.add_string_uw(f.sha256, hex(&d).as_bytes(), st.magic[which]);
            }
        }
    }

    /// returns true to stop the frame loop
    fn parse_frame(&mut self, s: &mut Session, which: usize) -> bool {
        let d = &self.data[which];
        let len = ((d[0] as usize) << 16) | ((d[1] as usize) << 8) | d[2] as usize;
        let mut typ = d[3];
        let flags = d[4];
        let sid = u32::from_be_bytes([d[5], d[6], d[7], d[8]]);
        let remaining = d.len() - 9;

        if typ == T_DATA {
            if len > (1 << 20) {
                s.add_tag("http2:data-frame-too-large");
                return true;
            }
            let data_len = len.min(remaining);
            self.data_stream_id[which] = sid;
            let payload = self.data[which][9..9 + data_len].to_vec();
            if len > remaining {
                self.data[which].clear();
                self.data_needed[which] = len - remaining;
            } else {
                self.data_needed[which] = 0;
            }
            self.parse_frame_data(s, which, flags, sid, &payload, true);
            if self.data_needed[which] != 0 {
                return false;
            }
        }
        if len > remaining && typ != T_DATA {
            return true;
        }
        if typ == T_CONTINUATION {
            typ = self.last_type[which];
        }
        let payload = self.data[which][9..9 + len].to_vec();
        match typ {
            T_HEADERS => self.parse_frame_headers(s, which, flags, sid, &payload),
            T_PUSH_PROMISE => self.parse_frame_push_promise(s, which, flags, sid, &payload),
            T_RST_STREAM => self.spos_free(sid),
            _ => {}
        }
        self.last_type[which] = typ;
        if flags & FLAG_END_STREAM != 0 {
            self.stream_end(sid, which);
        }
        self.data[which].drain(..9 + len);
        false
    }
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

impl super::Parser for Http2 {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        let mut data = data;
        if self.data_needed[which] > 0 {
            let used = self.data_needed[which].min(data.len());
            self.data_needed[which] -= used;
            let sid = self.data_stream_id[which];
            self.parse_frame_data(s, which, 0, sid, &data[..used], false);
            if self.data_needed[which] == 0 && self.is_end[which] {
                self.stream_end(sid, which);
            }
            if used == data.len() {
                return ParserRc::Continue;
            }
            data = &data[used..];
        }
        if data.len() > MAX_HTTP2_SIZE - self.data[which].len() {
            return ParserRc::Unregister;
        }
        self.data[which].extend_from_slice(data);
        if self.data[which].len() > 24 && self.data[which][..24] == PREFACE[..] {
            self.which = which as i32;
            self.data[which].drain(..24);
        }
        while self.data[which].len() >= 9 {
            if self.parse_frame(s, which) {
                break;
            }
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, _d: &[u8], which: usize, _uw: &'static str) {
    if s.has_protocol("http2") {
        return;
    }
    s.add_protocol("http2");
    s.register_parser("http2", Box::new(Http2::new(which as i32)));
}

/// "http" sub-parser for a 101 h2c upgrade: takes over the http parser's slot.
fn upgrade_sub(s: &mut Session, _uw: &'static str, data: &[u8], which: usize) {
    let mut h2 = Http2::new(-1);
    s.add_protocol("http2");
    if !data.is_empty() && super::Parser::parse(&mut h2, s, data, which) == ParserRc::Unregister {
        s.replace_current_parser(None);
        return;
    }
    s.replace_current_parser(Some(("http2", Box::new(h2))));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Http2>();
    magic::init(c.cfg);
    c.tcp("http2", "", 0, PREFACE, classify);
    c.register_sub("http", b"http2", upgrade_sub, "");
    let sha = c.cfg.raw.boolean("supportSha256", false);
    let fl = &mut *c.fields;
    let method = fl.define("http", "termfield", "http.method", "HTTP Request Method", "http.method", "HTTP Request Method", StrHash, CNT);
    let statuscode = fl.define("http", "integer", "http.statuscode", "HTTP Status Code", "http.statuscode", "Response HTTP numeric status code", IntGHash, CNT);
    let host = fl.define("http", "lotermfield", "host.http", "HTTP Host", "http.host", "HTTP host header field", StrHash, CNT);
    let magicf = fl.define("http", "termfield", "http.bodymagic", "HTTP Body Magic", "http.bodyMagic", "The content type of body determined by libfile/magic", StrHash, CNT);
    let md5 = fl.define("http", "lotermfield", "http.md5", "HTTP Body MD5", "http.md5", "MD5 of http body response", StrHash, CNT);
    let urls = fl.define("http", "termfield", "http.uri", "HTTP URI", "http.uri", "URIs for request", StrHash, CNT);
    let sha256 = if sha {
        fl.define("http", "lotermfield", "http.sha256", "HTTP Body SHA256", "http.sha256", "SHA256 of http body response", StrHash, CNT)
    } else {
        FieldId::NONE
    };
    let _ = ST.set(F { statuscode, method, host, magic: magicf, md5, sha256, urls, sha });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil::{assert_pcap, fuzz, session};

    fn frame(typ: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![(payload.len() >> 16) as u8, (payload.len() >> 8) as u8, payload.len() as u8, typ, flags];
        v.extend_from_slice(&sid.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn preface_headers_data() {
        let mut s = session();
        let mut d = PREFACE.to_vec();
        // :method GET, :scheme http, :path /, :authority www.example.com (RFC 7541 C.3.1)
        let blk = [0x82, 0x86, 0x84, 0x41, 0x0f, b'w', b'w', b'w', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'];
        d.extend(frame(T_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &blk));
        classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        let mut r = frame(T_HEADERS, FLAG_END_HEADERS, 1, &[0x88]);
        r.extend(frame(T_DATA, FLAG_END_STREAM, 1, b"<html>hi"));
        s.process_data(&r, 1);
        let f = ST.get().unwrap();
        assert!(s.has_string(f.urls, b"www.example.com/"));
        assert!(s.has_string(f.method, b"GET"));
        assert!(s.has_string(f.magic, b"text/html"));
        assert_eq!(s.field_count(f.md5), 1);
        assert_eq!(s.field_count(f.statuscode), 1);
    }

    #[test]
    fn corpus() {
        assert_pcap("http2-nghttp2", &["\"http2\""]);
    }

    #[test]
    fn robustness() {
        fuzz(|s, d| {
            let mut h = Http2::new(0);
            let _ = super::super::Parser::parse(&mut h, s, d, 0);
            let mut p = PREFACE.to_vec();
            p.extend_from_slice(d);
            let _ = super::super::Parser::parse(&mut h, s, &p, 1);
            let _ = super::super::Parser::parse(&mut h, s, d, 1);
        });
    }
}
