//! HTTP/1.x parser (capture/parsers/http.c) on top of the ported joyent http_parser.
//!
//! Also exports the helpers http.c shares with http2.c (`parse_cookie`, `add_header`, `parse_url`).
//! On a 101 the "http" sub-parsers "http2"/"websocket" take over this parser's slot
//! (`Session::replace_current_parser`), like `arkime_parsers_replace` in C.

use std::collections::HashMap;
use std::sync::OnceLock;

use md5::{Digest, Md5};
use sha2::Sha256;

use super::util::glib::{self, cstr, is_space};
use super::util::http_parser::{self as hp, HttpCallbacks, HttpParser, HTTP_BOTH, HTTP_CONNECT};
use super::util::{magic, ntlm};
use super::{ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

const MAX_URL_LENGTH: usize = 4096;
const HTTP_FIELD_MAX: usize = 8192;
const HTTP_MAX_METHOD: usize = 6;

pub struct HttpFields {
    pub host: FieldId,
    pub urls: FieldId,
    pub xff: FieldId,
    pub ua: FieldId,
    pub tags_req: FieldId,
    pub tags_res: FieldId,
    pub header_req_field: FieldId,
    pub header_req_value: FieldId,
    pub header_res_field: FieldId,
    pub header_res_value: FieldId,
    pub md5: FieldId,
    pub sha256: FieldId,
    pub ver_req: FieldId,
    pub ver_res: FieldId,
    pub path: FieldId,
    pub key: FieldId,
    pub value: FieldId,
    pub cookie_key: FieldId,
    pub cookie_value: FieldId,
    pub method: FieldId,
    pub magic: FieldId,
    pub user: FieldId,
    pub at: FieldId,
    pub statuscode: FieldId,
    pub req_body: FieldId,
    /// Arkime 7: http.requestBodyLen / http.responseBodyLen (NONE in the Arkime 6 profile).
    pub body_len: [FieldId; 2],
    pub method_counts: [FieldId; HTTP_MAX_METHOD + 1],
}

pub struct HttpCfg {
    pub parse_qs_value: bool,
    pub parse_cookie_value: bool,
    pub req_all: bool,
    pub res_all: bool,
    pub sha256: bool,
    pub max_req_body: usize,
    pub req_body_only_utf8: bool,
    pub value_max_len: usize,
    pub req_headers: HashMap<Vec<u8>, FieldId>,
    pub res_headers: HashMap<Vec<u8>, FieldId>,
}

static ST: OnceLock<(HttpFields, HttpCfg)> = OnceLock::new();

/// Fields and settings of the http parser (None if http is disabled).
pub fn state() -> Option<&'static (HttpFields, HttpCfg)> {
    ST.get()
}

#[inline]
fn some(id: FieldId) -> bool {
    id.0 > 0
}

fn hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 2);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Shared helpers (http.c "common" functions also used by http2.c)

/// `http_common_parse_cookie`
pub fn parse_cookie(s: &mut Session, c: &[u8]) {
    let Some((f, cfg)) = state() else { return };
    let end = c.len();
    let mut start = 0;
    while start < end {
        while start < end && is_space(c[start]) {
            start += 1;
        }
        let Some(e) = memchr::memchr(b'=', &c[start..end]) else { break };
        let equal = start + e;
        s.add_string(f.cookie_key, &c[start..equal]);
        let semi = memchr::memchr(b';', &c[equal + 1..end]).map(|x| x + equal + 1);
        if cfg.parse_cookie_value {
            let mut eq = equal + 1;
            while eq < end && is_space(c[eq]) {
                eq += 1;
            }
            if eq < end && Some(eq) != semi {
                let stop = semi.unwrap_or(end);
                if stop >= eq {
                    s.add_string(f.cookie_value, &c[eq..stop]);
                }
            }
        }
        let Some(semi) = semi else { break };
        start = semi + 1;
    }
}

/// `http_common_add_header_value`
fn add_header_value(s: &mut Session, pos: FieldId, v: &[u8]) {
    let Some((f, cfg)) = state() else { return };
    let mut v = v;
    while let Some((&c, rest)) = v.split_first() {
        if is_space(c) {
            v = rest;
        } else {
            break;
        }
    }
    let Some(info) = crate::field::registry().info(pos) else { return };
    match info.ftype {
        FieldType::Int | FieldType::IntArray | FieldType::IntArrayUnique | FieldType::IntHash | FieldType::IntGHash => {
            s.add_int(pos, glib::atoin(v));
        }
        FieldType::Float | FieldType::FloatArray | FieldType::FloatGHash => {
            let n = v.len().min(31);
            s.add_float(pos, glib::atof(&v[..n]) as f32);
        }
        FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash => {
            if pos == f.header_req_value || pos == f.header_res_value {
                s.add_string_lower(pos, &v[..v.len().min(cfg.value_max_len)]);
            } else {
                s.add_string(pos, v);
            }
        }
        FieldType::Ip | FieldType::IpGHash => {
            let ipstr = cstr(v);
            for part in ipstr.split(|&c| c == b',') {
                add_ip_str(s, pos, part);
            }
        }
        FieldType::Object => {}
    }
}

/// `arkime_field_ip_add_str` with glibc `inet_aton`/`inet_pton` semantics.
pub fn add_ip_str(s: &mut Session, pos: FieldId, part: &[u8]) {
    if memchr::memchr(b'.', part).is_some() {
        if let Some(a) = glib::inet_aton(part) {
            s.add_ip4(pos, a);
        }
    } else if let Ok(st) = std::str::from_utf8(part)
        && let Ok(a) = st.parse::<std::net::Ipv6Addr>()
    {
        s.add_ip6(pos, a.octets());
    }
}

/// `http_common_add_header`; `pos` NONE means look the header up.
pub fn add_header(s: &mut Session, pos: FieldId, is_req: bool, name: &[u8], value: &[u8]) {
    let Some((f, cfg)) = state() else { return };
    let lower = cstr(name).to_ascii_lowercase();
    s.add_string(if is_req { f.tags_req } else { f.tags_res }, &lower);
    let mut pos = pos;
    if !some(pos) {
        let map = if is_req { &cfg.req_headers } else { &cfg.res_headers };
        if let Some(&p) = map.get(&lower) {
            pos = p;
        } else if is_req && cfg.req_all {
            s.add_string(f.header_req_field, &lower);
            pos = f.header_req_value;
        } else if !is_req && cfg.res_all {
            s.add_string(f.header_res_field, &lower);
            pos = f.header_res_value;
        }
    }
    if !some(pos) {
        return;
    }
    add_header_value(s, pos, value);
}

fn percent_decode(s: &mut [u8], len: usize) -> usize {
    let mut out = 0;
    let mut i = 0;
    while i < len {
        if s[i] == b'%' && i + 2 < len && s[i + 1].is_ascii_hexdigit() && s[i + 2].is_ascii_hexdigit() {
            s[out] = (glib::hexval(s[i + 1]) << 4) | glib::hexval(s[i + 2]);
            out += 1;
            i += 3;
        } else {
            s[out] = s[i];
            out += 1;
            i += 1;
        }
    }
    out
}

/// `http_subparser_key`: normalized lookup key for a request path (None = no key).
pub fn subparser_key(path: &[u8]) -> Option<Vec<u8>> {
    const KEY_SIZE: usize = 256;
    let mut path = path;
    if !path.is_empty()
        && path[0] != b'/'
        && let Some(sep) = super::g_strstr_len(path, b"://")
    {
        let slash = memchr::memchr(b'/', &path[sep + 3..])? + sep + 3;
        path = &path[slash..];
    }
    let len = path.len();
    if len >= 256 {
        return None;
    }
    let mut dec = path.to_vec();
    let mut dlen = percent_decode(&mut dec, len);
    if memchr::memchr(b'%', &dec[..dlen]).is_some() {
        dlen = percent_decode(&mut dec, dlen);
    }
    for c in dec[..dlen].iter_mut() {
        *c = if *c == b'\\' { b'/' } else { c.to_ascii_lowercase() };
    }
    let mut key: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < dlen {
        while i < dlen && dec[i] == b'/' {
            i += 1;
        }
        let start = i;
        while i < dlen && dec[i] != b'/' {
            i += 1;
        }
        let slen = i - start;
        if slen == 0 || (slen == 1 && dec[start] == b'.') {
            continue;
        }
        if slen == 2 && dec[start] == b'.' && dec[start + 1] == b'.' {
            while key.last().is_some_and(|&c| c != b'/') {
                key.pop();
            }
            key.pop();
            continue;
        }
        if key.len() + 1 + slen >= KEY_SIZE {
            return None;
        }
        key.push(b'/');
        key.extend_from_slice(&dec[start..start + slen]);
    }
    if dlen > 0 && dec[dlen - 1] == b'/' {
        if key.len() + 1 >= KEY_SIZE {
            return None;
        }
        key.push(b'/');
    }
    // key is used as a C string
    let n = memchr::memchr(0, &key).unwrap_or(key.len());
    key.truncate(n);
    Some(key)
}

fn qs_add(s: &mut Session, field: FieldId, seg: &[u8]) {
    match glib::uri_unescape_segment(seg) {
        None => {
            s.add_string(field, seg);
        }
        Some(v) => {
            s.add_string(field, &v);
        }
    }
}

/// `http_common_parse_url`
pub fn parse_url(s: &mut Session, url: &[u8]) {
    let Some((f, cfg)) = state() else { return };
    let len = url.len();
    let question = memchr::memchr(b'?', url);
    let path_len = question.unwrap_or(len);
    if let Some(q) = question {
        s.add_string(f.path, &url[..q]);
        let mut start = q + 1;
        let mut field = f.key;
        let mut ch = start;
        while ch < len {
            if url[ch] == b'&' {
                if ch != start && (cfg.parse_qs_value || field == f.key) {
                    qs_add(s, field, &url[start..ch]);
                }
                start = ch + 1;
                field = f.key;
            } else if url[ch] == b'=' {
                if ch != start && (cfg.parse_qs_value || field == f.key) {
                    qs_add(s, field, &url[start..ch]);
                }
                start = ch + 1;
                field = f.value;
            }
            ch += 1;
        }
        if cfg.parse_qs_value && field == f.value && ch > start {
            qs_add(s, field, &url[start..ch]);
        }
    } else {
        s.add_string(f.path, url);
    }

    if path_len > 0
        && let Some(subs) = super::subs("http")
        && !subs.is_empty()
        && let Some(key) = subparser_key(&url[..path_len])
        && !key.is_empty()
        && let Some(&(func, uw)) = subs.get(&key)
    {
        func(s, uw, url, 0);
    }
}

// ---------------------------------------------------------------------------------------------

/// `GString` helpers: the first chunk is copied whole, appends are capped at HTTP_FIELD_MAX.
fn gstr_append(g: &mut Option<Vec<u8>>, at: &[u8]) {
    match g {
        None => *g = Some(at.to_vec()),
        Some(v) => {
            if v.len() < HTTP_FIELD_MAX {
                let n = at.len().min(HTTP_FIELD_MAX - v.len());
                v.extend_from_slice(&at[..n]);
            }
        }
    }
}

/// Per-session HTTP state (`HTTPInfo_t`).
#[derive(Clone)]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Http {
    url: Option<Vec<u8>>,
    host: Option<Vec<u8>>,
    cookie: Option<Vec<u8>>,
    auth: Option<Vec<u8>>,
    proxy_auth: Option<Vec<u8>>,
    value: [Option<Vec<u8>>; 2],
    header: [Vec<u8>; 2],
    pos: [FieldId; 2],
    parsers: [HttpParser; 2],
    method_counts: [u16; HTTP_MAX_METHOD + 1],
    #[serde(with = "crate::spill::with::hash2")]
    md5: [Md5; 2],
    #[serde(with = "crate::spill::with::opt_hash2")]
    sha256: [Option<Sha256>; 2],
    #[serde(with = "crate::spill::with::opt_static_str2")]
    magic: [Option<&'static str>; 2],
    w_parsers: u8,
    in_header: u8,
    in_value: u8,
    in_body: u8,
    body_len: [u32; 2],
    url_which: usize,
    which: usize,
    is_connect: u8,
    reclassify: u8,
    classified: u8,
    tunnel_http: bool,
    http2_upgrade: u8,
    websocket_upgrade: u8,
}

/// Callback context for the http_parser: the http state plus the session.
struct Cb<'a> {
    h: &'a mut Http,
    s: &'a mut Session,
}

impl Http {
    fn new(sha: bool) -> Http {
        Http {
            url: None,
            host: None,
            cookie: None,
            auth: None,
            proxy_auth: None,
            value: [None, None],
            header: [Vec::new(), Vec::new()],
            pos: [FieldId::NONE; 2],
            parsers: [HttpParser::new(HTTP_BOTH); 2],
            method_counts: [0; HTTP_MAX_METHOD + 1],
            md5: [Md5::new(), Md5::new()],
            sha256: if sha { [Some(Sha256::new()), Some(Sha256::new())] } else { [None, None] },
            magic: [None, None],
            w_parsers: 3,
            in_header: 0,
            in_value: 0,
            in_body: 0,
            body_len: [0; 2],
            url_which: 0,
            which: 0,
            is_connect: 0,
            reclassify: 0,
            classified: 0,
            tunnel_http: false,
            http2_upgrade: 0,
            websocket_upgrade: 0,
        }
    }

    fn add_value(&mut self, s: &mut Session) {
        let w = self.which;
        let pos = self.pos[w];
        let v = self.value[w].take().unwrap_or_default();
        add_header_value(s, pos, &v);
        let mut v = v;
        v.clear();
        self.value[w] = Some(v);
        self.pos[w] = FieldId::NONE;
    }

    /// method counts (`http_save` part that runs on every save)
    fn save_counts(&mut self, s: &mut Session) {
        let Some((f, _)) = state() else { return };
        for i in 0..=HTTP_MAX_METHOD {
            if self.method_counts[i] == 0 {
                continue;
            }
            s.add_int(f.method_counts[i], self.method_counts[i] as i32);
            self.method_counts[i] = 0;
        }
    }

    /// `http_handoff`: after a 101 the upgraded protocol takes this parser's slot.
    fn handoff(&mut self, s: &mut Session, data: &[u8], which: usize) -> bool {
        let name: &[u8] = if self.http2_upgrade == 2 {
            b"http2"
        } else if self.websocket_upgrade == 2 {
            b"websocket"
        } else {
            return false;
        };
        self.save_counts(s);
        match super::subs("http").and_then(|m| m.get(name)) {
            Some(&(func, uw)) => func(s, uw, data, which),
            None => {
                super::classify_tcp(s, data, which);
                s.replace_current_parser(None);
            }
        }
        true
    }
}

/// `arkime_http_parse_authorization`
fn parse_authorization(s: &mut Session, f: &HttpFields, buf: &[u8], is_response: bool) {
    let mut str = cstr(buf);
    while let Some((&c, rest)) = str.split_first() {
        if is_space(c) {
            str = rest;
        } else {
            break;
        }
    }
    let Some(space) = memchr::memchr(b' ', str) else { return };
    s.add_string_lower(f.at, &str[..space]);

    let starts = |p: &[u8]| str.len() >= p.len() && str[..p.len()].eq_ignore_ascii_case(p);
    if starts(b"ntlm") || starts(b"negotiate") {
        let mut b64 = &str[space..];
        while let Some((&c, rest)) = b64.split_first() {
            if is_space(c) {
                b64 = rest;
            } else {
                break;
            }
        }
        if !b64.is_empty() {
            ntlm::decode_base64(s, b64);
        }
        return;
    }
    if is_response {
        return;
    }
    if starts(b"basic") {
        let mut rest = &str[5..];
        while let Some((&c, r)) = rest.split_first() {
            if is_space(c) {
                rest = r;
            } else {
                break;
            }
        }
        if rest.len() < 2 {
            return;
        }
        if rest.len() < 6 || &rest[..6] != b"token=" {
            let (buf, olen) = glib::base64_decode_inplace(rest);
            if olen == 0 {
                return;
            }
            let user = cstr(&buf);
            let user = match memchr::memchr(b':', user) {
                Some(c) => &user[..c],
                None => user,
            };
            s.add_string(f.user, user);
        }
    } else if starts(b"digest") {
        let mut rest = &str[5..];
        while let Some((&c, r)) = rest.split_first() {
            if is_space(c) {
                rest = r;
            } else {
                break;
            }
        }
        let Some(u) = super::memstr(rest, b"username") else { return };
        let mut p = &rest[u + 8..];
        while let Some((&c, r)) = p.split_first() {
            if is_space(c) {
                p = r;
            } else {
                break;
            }
        }
        if p.first() != Some(&b'=') {
            return;
        }
        p = &p[1..];
        while let Some((&c, r)) = p.split_first() {
            if is_space(c) {
                p = r;
            } else {
                break;
            }
        }
        let mut quote = false;
        if p.first() == Some(&b'"') {
            quote = true;
            p = &p[1..];
        }
        let mut end = 0;
        while end < p.len() && (p[end] != b'"' || !quote) && (p[end] != b',' || quote) {
            end += 1;
        }
        s.add_string(f.user, &p[..end]);
    }
}

impl HttpCallbacks for Cb<'_> {
    fn on_message_begin(&mut self, _p: &HttpParser) {
        let h = &mut *self.h;
        let w = h.which;
        h.magic[w] = None;
        h.in_header &= !(1 << w);
        h.in_value &= !(1 << w);
        h.in_body &= !(1 << w);
        h.md5[w] = Md5::new();
        if let Some(sh) = h.sha256[w].as_mut() {
            *sh = Sha256::new();
        }
    }

    fn on_url(&mut self, _p: &HttpParser, at: &[u8]) {
        let h = &mut *self.h;
        if h.url.is_none() {
            h.url = Some(at.to_vec());
            h.url_which = h.which;
        } else {
            gstr_append(&mut h.url, at);
        }
    }

    fn on_body(&mut self, _p: &HttpParser, at: &[u8]) {
        let Some((f, cfg)) = state() else { return };
        let h = &mut *self.h;
        let s = &mut *self.s;
        let w = h.which;
        if h.in_body & (1 << w) == 0 {
            if glib::memcasestr(at, b"password=") || glib::memcasestr(at, b"passwd=") || glib::memcasestr(at, b"pass=") {
                s.add_tag("http:password");
            }
            h.magic[w] = magic::magic(s, f.magic, at);
            h.in_body |= 1 << w;
            if w == h.url_which
                && at.len() <= cfg.max_req_body
                && !at.is_empty()
                && (!cfg.req_body_only_utf8 || glib::utf8_validate(at).0)
            {
                s.add_string(f.req_body, at);
            }
        }
        h.body_len[w] = h.body_len[w].wrapping_add(at.len() as u32);
        h.md5[w].update(at);
        if let Some(sh) = h.sha256[w].as_mut() {
            sh.update(at);
        }
    }

    fn on_message_complete(&mut self, _p: &HttpParser) {
        let Some((f, _)) = state() else { return };
        let h = &mut *self.h;
        let w = h.which;
        if h.in_body & (1 << w) != 0 {
            let d = std::mem::take(&mut h.md5[w]).finalize();
            self.s.add_string_uw(f.md5, hex(&d).as_bytes(), h.magic[w]);
            if let Some(sh) = h.sha256[w].as_mut() {
                // g_checksum_get_string closes the checksum; it is reset at the next message begin
                let d = sh.clone().finalize();
                self.s.add_string_uw(f.sha256, hex(&d).as_bytes(), h.magic[w]);
            }
        }
        // dev7 http.c: the body length of every message
        let blf = f.body_len[if w == h.url_which { 0 } else { 1 }];
        if some(blf) {
            self.s.add_int(blf, h.body_len[w] as i32);
        }
        h.body_len[w] = 0;
    }

    fn on_header_field(&mut self, p: &HttpParser, at: &[u8]) {
        let _ = p;
        let h = &mut *self.h;
        let w = h.which;
        if h.in_value & (1 << w) != 0 {
            h.in_value &= !(1 << w);
            h.header[w].clear();
            if some(h.pos[w]) {
                h.add_value(self.s);
            }
        }
        if h.in_header & (1 << w) == 0 {
            h.in_header |= 1 << w;
        }
        // char header[40]: at most 39 bytes, used as a C string
        let hdr = &mut h.header[w];
        let len = memchr::memchr(0, hdr).unwrap_or(hdr.len());
        hdr.truncate(len);
        let remaining = 40 - len;
        if remaining > 1 {
            let copy = at.len().min(remaining - 1);
            hdr.extend_from_slice(&at[..copy]);
        }
    }

    fn on_header_value(&mut self, _p: &HttpParser, at: &[u8]) {
        let Some((f, cfg)) = state() else { return };
        let h = &mut *self.h;
        let s = &mut *self.s;
        let w = h.which;
        let header = cstr(&h.header[w]).to_vec();
        if h.in_value & (1 << w) == 0 {
            h.in_value |= 1 << w;
            let lower = header.to_ascii_lowercase();
            let map = if w == h.url_which { &cfg.req_headers } else { &cfg.res_headers };
            h.pos[w] = map.get(&lower).copied().unwrap_or(FieldId::NONE);
            if !some(h.pos[w]) {
                if w == h.url_which && cfg.req_all {
                    s.add_string(f.header_req_field, &lower);
                    h.pos[w] = f.header_req_value;
                } else if w != h.url_which && cfg.res_all {
                    s.add_string(f.header_res_field, &lower);
                    h.pos[w] = f.header_res_value;
                }
            }
            if w == h.url_which {
                s.add_string(f.tags_req, &lower);
            } else {
                s.add_string(f.tags_res, &lower);
                if lower == b"upgrade" && at.len() >= 3 && &at[..3] == b"h2c" && h.http2_upgrade == 0 {
                    h.http2_upgrade = 1;
                }
            }
            if lower == b"upgrade" && at.len() >= 9 && at[..9].eq_ignore_ascii_case(b"websocket") {
                h.websocket_upgrade = 1;
            }
        }

        if w == h.url_which {
            if header.eq_ignore_ascii_case(b"host") {
                gstr_append(&mut h.host, at);
            } else if header.eq_ignore_ascii_case(b"cookie") {
                gstr_append(&mut h.cookie, at);
            } else if header.eq_ignore_ascii_case(b"authorization") {
                gstr_append(&mut h.auth, at);
            } else if header.eq_ignore_ascii_case(b"proxy-authorization") {
                gstr_append(&mut h.proxy_auth, at);
            }
        } else if header.eq_ignore_ascii_case(b"www-authenticate") {
            gstr_append(&mut h.auth, at);
        } else if header.eq_ignore_ascii_case(b"proxy-authenticate") {
            gstr_append(&mut h.proxy_auth, at);
        }

        if some(h.pos[w]) {
            gstr_append(&mut h.value[w], at);
        }
    }

    fn on_headers_complete(&mut self, p: &mut HttpParser) -> i32 {
        let Some((f, _)) = state() else { return 0 };
        let h = &mut *self.h;
        let s = &mut *self.s;
        let w = h.which;
        let mut skip_body = 0;

        if p.upgrade && p.method != HTTP_CONNECT && p.status_code != 101 {
            p.upgrade = false;
        }
        if h.http2_upgrade == 1 && p.status_code != 0 {
            h.http2_upgrade = if p.status_code == 101 { 2 } else { 0 };
        }
        if p.method == HTTP_CONNECT && p.status_code == 0 {
            h.is_connect |= 1 << w;
        } else if h.is_connect != 0 && p.status_code >= 200 {
            if p.status_code < 300 {
                h.reclassify = 0x3 & !h.classified;
                h.is_connect = 0x3;
                skip_body = 1;
            } else {
                h.is_connect = 0;
            }
        }

        let version = format!("{}.{}", p.http_major, p.http_minor);
        if p.status_code == 0 {
            if (p.method as usize) <= HTTP_MAX_METHOD {
                h.method_counts[p.method as usize] = h.method_counts[p.method as usize].wrapping_add(1);
            }
            s.add_str(f.method, hp::method_str(p.method));
            s.add_str(f.ver_req, &version);
        } else {
            s.add_int(f.statuscode, p.status_code as i32);
            s.add_str(f.ver_res, &version);
        }

        if h.in_value & (1 << w) != 0 && some(h.pos[w]) {
            h.add_value(s);
        }
        h.header[0].clear();
        h.header[1].clear();

        if let Some(u) = &h.url
            && cstr(u).iter().any(|&c| (c as i8) < 32)
        {
            s.add_tag("http:control-char");
        }

        if let Some(c) = h.cookie.as_mut()
            && c.first().is_some_and(|&b| b != 0)
        {
            let v = std::mem::take(c);
            parse_cookie(s, &v);
        }
        let is_resp = p.status_code != 0;
        if let Some(a) = h.auth.as_mut()
            && a.first().is_some_and(|&b| b != 0)
        {
            let v = std::mem::take(a);
            parse_authorization(s, f, &v, is_resp);
        }
        if let Some(a) = h.proxy_auth.as_mut()
            && a.first().is_some_and(|&b| b != 0)
        {
            let v = std::mem::take(a);
            parse_authorization(s, f, &v, is_resp);
        }

        if let Some(hs) = h.host.as_mut() {
            hs.make_ascii_lowercase();
        }

        let add_host = |s: &mut Session, hs: &[u8]| {
            let c = cstr(hs);
            match memchr::memchr(b':', c) {
                Some(colon) => s.add_string(f.host, &hs[..colon]),
                None => s.add_string(f.host, hs),
            };
        };

        let mut truncated = false;
        match (h.url.take(), h.host.take()) {
            (Some(mut url), Some(mut host)) => {
                add_host(s, &host);
                parse_url(s, &url);
                if url.first() != Some(&b'/') {
                    let hc = cstr(&host);
                    let uc = cstr(&url);
                    let result = super::memstr(uc, hc);
                    if let Some(r) = result
                        && r <= 8
                    {
                        if url.len() > MAX_URL_LENGTH {
                            truncated = true;
                            url.truncate(MAX_URL_LENGTH);
                        }
                        s.add_string(f.urls, &url);
                    } else {
                        host.push(b';');
                        host.extend_from_slice(cstr(&url));
                        if host.len() > MAX_URL_LENGTH {
                            truncated = true;
                            host.truncate(MAX_URL_LENGTH);
                        }
                        s.add_string(f.urls, &host);
                    }
                } else {
                    host.extend_from_slice(cstr(&url));
                    if host.len() > MAX_URL_LENGTH {
                        truncated = true;
                        host.truncate(MAX_URL_LENGTH);
                    }
                    s.add_string(f.urls, &host);
                }
            }
            (Some(mut url), None) => {
                parse_url(s, &url);
                if url.len() > MAX_URL_LENGTH {
                    truncated = true;
                    url.truncate(MAX_URL_LENGTH);
                }
                s.add_string(f.urls, &url);
            }
            (None, Some(host)) => {
                add_host(s, &host);
            }
            (None, None) => {}
        }

        if truncated {
            s.add_tag("http:url-truncated");
        }
        s.add_protocol("http");
        if h.websocket_upgrade != 0 && p.status_code == 101 {
            s.add_protocol("websocket");
            h.websocket_upgrade = 2;
        }
        skip_body
    }
}

/// `http_is_message_start`
fn is_message_start(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let n = data.len().min(7);
    if data[..n] == b"HTTP/1."[..n] {
        return true;
    }
    if !data[0].is_ascii_uppercase() {
        return false;
    }
    if let Some(eol) = memchr::memchr(b'\n', data) {
        return super::memstr(&data[..eol], b" HTTP/1.").is_some();
    }
    let mut i = 1;
    while i < data.len() && data[i].is_ascii_uppercase() {
        i += 1;
    }
    i == data.len() || data[i] == b' '
}

impl Http {
    fn execute(&mut self, s: &mut Session, dir: usize, data: &[u8]) -> usize {
        let mut p = self.parsers[dir];
        let n = p.execute(&mut Cb { h: self, s }, data);
        self.parsers[dir] = p;
        n
    }
}

impl super::Parser for Http {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if self.handoff(s, data, which) {
            return ParserRc::Continue;
        }
        let dir = which & 1;
        self.which = dir;

        if self.is_connect != 0 && self.reclassify & (1 << dir) != 0 {
            self.reclassify &= !(1 << dir);
            if is_message_start(data) {
                self.is_connect = 0;
                self.reclassify = 0;
                self.tunnel_http = true;
            } else {
                super::classify_tcp(s, data, which);
                if self.reclassify == 0 && self.is_connect == 0x3 {
                    self.save_counts(s);
                    return ParserRc::Unregister;
                }
                return ParserRc::Continue;
            }
        }

        if self.w_parsers & (1 << dir) == 0 {
            return ParserRc::Continue;
        }

        let mut data = data;
        while !data.is_empty() {
            let len = self.execute(s, dir, data);
            if len == 0 {
                if (self.is_connect & (1 << dir) != 0 && self.is_connect != 0x3) || self.tunnel_http {
                    super::classify_tcp(s, data, which);
                    self.classified |= 1 << dir;
                }
                self.w_parsers &= !(1 << dir);
                if self.w_parsers == 0 {
                    return ParserRc::Unregister;
                }
                break;
            }
            data = &data[len.min(data.len())..];
            if !data.is_empty() && self.handoff(s, data, which) {
                return ParserRc::Continue;
            }
        }
        ParserRc::Continue
    }

    fn save(&mut self, s: &mut Session, final_: bool) {
        self.save_counts(s);
        if !final_ {
            return;
        }
        if self.w_parsers & 1 != 0 {
            self.execute(s, 0, &[]);
        }
        if self.w_parsers & 2 != 0 {
            self.execute(s, 1, &[]);
        }
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("http") {
        return;
    }
    // dev7: SIP shares the method names, its request line ends in SIP/2.0
    if crate::config::arkime7()
        && let Some(p) = memchr::memmem::find(&d[..d.len().min(200)], b"\r\n")
        && p >= 8
        && &d[p - 8..p] == b" SIP/2.0"
    {
        return;
    }
    s.add_protocol("http");
    let sha = state().is_some_and(|(_, c)| c.sha256);
    s.register_parser("http", Box::new(Http::new(sha)));
}

/// `arkime_config_load_header`
fn load_header(
    c: &mut ParserInit,
    section: &str,
    group: &str,
    exp_base: &str,
    db_base: &str,
    hash: &mut HashMap<Vec<u8>, FieldId>,
) {
    for k in c.cfg.raw.section_keys(section) {
        let v = c.cfg.raw.section_str(section, &k).unwrap_or_default();
        let (mut typ, mut unique, mut count) = (0, true, false);
        let mut kind = "termfield".to_string();
        for val in v.split(';').map(|x| x.trim()) {
            match val {
                "type:integer" | "type:seconds" | "type:date" => {
                    typ = 1;
                    kind = val[5..].to_string();
                }
                "type:ip" => typ = 2,
                "unique:false" => unique = false,
                "count:true" => count = true,
                _ => {}
            }
        }
        let f = if count { flags::CNT } else { 0 };
        let t = match typ {
            0 => {
                kind = "termfield".into();
                if unique { FieldType::StrHash } else { FieldType::StrArray }
            }
            1 => {
                if unique {
                    FieldType::IntGHash
                } else {
                    FieldType::IntArray
                }
            }
            _ => {
                kind = "ip".into();
                FieldType::IpGHash
            }
        };
        if hash.contains_key(k.as_bytes()) {
            continue;
        }
        let exp = format!("{exp_base}{k}");
        let db = format!("{db_base}{k}");
        let pos = c.fields.define(group, &kind, &exp, &exp, &db, &exp, t, f);
        hash.insert(k.into_bytes(), pos);
    }
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Http>();
    magic::init(c.cfg);
    let raw = &c.cfg.raw;
    let sha = raw.boolean("supportSha256", false);
    let cfgv = HttpCfg {
        parse_qs_value: raw.boolean("parseQSValue", false),
        parse_cookie_value: raw.boolean("parseCookieValue", false),
        req_all: raw.boolean("parseHTTPHeaderRequestAll", false),
        res_all: raw.boolean("parseHTTPHeaderResponseAll", false),
        sha256: sha,
        max_req_body: raw.int("maxReqBody", 256, 0, 0x7fff) as usize,
        req_body_only_utf8: raw.boolean("reqBodyOnlyUtf8", true),
        value_max_len: raw.int("parseHTTPHeaderValueMaxLen", 1024, 1, 2048) as usize,
        req_headers: HashMap::new(),
        res_headers: HashMap::new(),
    };
    use FieldType::*;
    use flags::*;
    let fl = &mut *c.fields;
    let host = fl.define("http", "lotermfield", "host.http", "HTTP Host", "http.host", "HTTP host header field", StrHash, CNT);
    fl.define("http", "lotextfield", "host.http.tokens", "HTTP Host Tokens", "http.hostTokens", "HTTP host Tokens header field", StrHash, FAKE);
    let urls = fl.define("http", "termfield", "http.uri", "HTTP URI", "http.uri", "URIs for request", StrHash, CNT);
    fl.define("http", "lotextfield", "http.uri.tokens", "HTTP URI Tokens", "http.uriTokens", "URI tokens for request", StrHash, FAKE);
    let xff = fl.define("http", "ip", "ip.xff", "HTTP XFF IP", "http.xffIp", "X-Forwarded-For Header", IpGHash, CNT | IPPRE);
    let ua = fl.define("http", "termfield", "http.user-agent", "HTTP Useragent", "http.useragent", "User-Agent Header", StrHash, CNT);
    fl.define("http", "lotextfield", "http.user-agent.tokens", "HTTP Useragent Tokens", "http.useragentTokens", "User-Agent Header Tokens", StrHash, FAKE);
    let tags_req = fl.define("http", "lotermfield", "http.hasheader.src", "HTTP Src Header", "http.requestHeader", "Request has header present", StrHash, CNT);
    let tags_res = fl.define("http", "lotermfield", "http.hasheader.dst", "HTTP Dst Header", "http.responseHeader", "Response has header present", StrHash, CNT);
    let header_req_field = fl.define("http", "lotermfield", "http.header.request.field", "Request Header Fields", "http.requestHeaderField", "Contains Request header fields", StrArray, NODB);
    let header_req_value = fl.define("http", "lotermfield", "http.hasheader.src.value", "Request Header Values", "http.requestHeaderValue", "Contains request header values", StrArray, CNT);
    let header_res_field = fl.define("http", "lotermfield", "http.header.response.field", "Response Header fields", "http.responseHeaderField", "Contains response header fields", StrArray, NODB);
    let header_res_value = fl.define("http", "lotermfield", "http.hasheader.dst.value", "Response Header Values", "http.responseHeaderValue", "Contains response header values", StrArray, CNT);
    fl.define("http", "lotermfield", "http.hasheader", "Has Src or Dst Header", "hhall", "Shorthand for http.hasheader.src or http.hasheader.dst", Int, FAKE);
    fl.define("http", "lotermfield", "http.hasheader.value", "Has Value in Src or Dst Header", "hhvalueall", "Shorthand for http.hasheader.src.value or http.hasheader.dst.value", Int, FAKE);
    let md5 = fl.define("http", "lotermfield", "http.md5", "HTTP Body MD5", "http.md5", "MD5 of http body response", StrHash, CNT);
    let sha256 = if sha {
        fl.define("http", "lotermfield", "http.sha256", "HTTP Body SHA256", "http.sha256", "SHA256 of http body response", StrHash, CNT)
    } else {
        FieldId::NONE
    };
    fl.define("http", "termfield", "http.version", "HTTP Version", "httpversion", "HTTP version number", Int, FAKE);
    let ver_req = fl.define("http", "termfield", "http.version.src", "HTTP Src Version", "http.clientVersion", "Request HTTP version number", StrHash, CNT);
    let ver_res = fl.define("http", "termfield", "http.version.dst", "HTTP Dst Version", "http.serverVersion", "Response HTTP version number", StrHash, CNT);
    let path = fl.define("http", "termfield", "http.uri.path", "HTTP URI Path", "http.path", "Path portion of URI", StrHash, CNT);
    let key = fl.define("http", "termfield", "http.uri.key", "HTTP QS Keys", "http.key", "Keys from query string of URI", StrHash, CNT);
    let value = fl.define("http", "termfield", "http.uri.value", "HTTP QS Values", "http.value", "Values from query string of URI", StrHash, CNT);
    let cookie_key = fl.define("http", "termfield", "http.cookie.key", "HTTP Cookie Keys", "http.cookieKey", "The keys to cookies sent up in requests", StrHash, CNT);
    let cookie_value = fl.define("http", "termfield", "http.cookie.value", "HTTP Cookie Values", "http.cookieValue", "The values of cookies sent in requests", StrHash, CNT);
    let method = fl.define("http", "termfield", "http.method", "HTTP Request Method", "http.method", "HTTP Request Method", StrHash, CNT);
    let magicf = fl.define("http", "termfield", "http.bodymagic", "HTTP Body Magic", "http.bodyMagic", "The content type of body determined by libfile/magic", StrHash, CNT);
    let user = fl.define("http", "termfield", "http.user", "HTTP User", "http.user", "HTTP Auth User", StrHash, CNT);
    let at = fl.define("http", "lotermfield", "http.authtype", "HTTP Auth Type", "http.authType", "HTTP Auth Type", StrHash, CNT);
    let statuscode = fl.define("http", "integer", "http.statuscode", "HTTP Status Code", "http.statuscode", "Response HTTP numeric status code", IntGHash, CNT);
    let req_body = fl.define("http", "termfield", "http.reqbody", "HTTP Request Body", "http.requestBody", "HTTP Request Body", StrHash, 0);
    let body_len = if c.cfg.arkime7 {
        [
            fl.define("http", "integer", "http.bodylen.src", "Request Body Length", "http.requestBodyLen", "Length of the request body in bytes", IntGHash, CNT),
            fl.define("http", "integer", "http.bodylen.dst", "Response Body Length", "http.responseBodyLen", "Length of the response body in bytes", IntGHash, CNT),
        ]
    } else {
        [FieldId::NONE; 2]
    };
    let mut method_counts = [FieldId::NONE; HTTP_MAX_METHOD + 1];
    for (i, mc) in method_counts.iter_mut().enumerate() {
        let m = hp::method_str(i as u8);
        *mc = fl.define(
            "http",
            "integer",
            &format!("http.method.{m}"),
            &format!("Method {m} Count"),
            &format!("http.method-{m}"),
            &format!("Number of {m} method calls in session"),
            Int,
            0,
        );
    }

    let mut cfgv = cfgv;
    cfgv.req_headers.insert(b"x-forwarded-for".to_vec(), xff);
    cfgv.req_headers.insert(b"user-agent".to_vec(), ua);
    cfgv.req_headers.insert(b"host".to_vec(), host);
    let mut req = std::mem::take(&mut cfgv.req_headers);
    let mut res = std::mem::take(&mut cfgv.res_headers);
    load_header(c, "headers-http-request", "http", "http.request.", "http.request-", &mut req);
    load_header(c, "headers-http-response", "http", "http.response.", "http.response-", &mut res);
    cfgv.req_headers = req;
    cfgv.res_headers = res;

    for m in hp::METHOD_STRINGS {
        c.tcp("http", "", 0, m.as_bytes(), classify);
        c.sctp("http", "", 0, m.as_bytes(), classify);
    }
    c.tcp("http", "", 0, b"HTTP", classify);

    let fields = HttpFields {
        host,
        urls,
        xff,
        ua,
        tags_req,
        tags_res,
        header_req_field,
        header_req_value,
        header_res_field,
        header_res_value,
        md5,
        sha256,
        ver_req,
        ver_res,
        path,
        key,
        value,
        cookie_key,
        cookie_value,
        method,
        magic: magicf,
        user,
        at,
        statuscode,
        req_body,
        body_len,
        method_counts,
    };
    let _ = ST.set((fields, cfgv));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil::{assert_pcap, fuzz, fuzz_seed, session};

    const REQ: &[u8] = b"POST /p/a?x=1&y=%41 HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: t\r\nX-Forwarded-For: 10.1.2.3, 10.4.5.6\r\nCookie: a=b; c=d\r\nAuthorization: Basic dXNlcjpwYXNz\r\nContent-Length: 11\r\n\r\npassword=ab";
    const RES: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nWWW-Authenticate: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAKAGFKAAAADw==\r\n\r\nGIF89a";

    fn run(reqs: &[(&[u8], usize)]) -> Session {
        let mut s = session();
        s.port2 = 80;
        classify(&mut s, reqs[0].0, reqs[0].1, "");
        for (d, w) in reqs {
            s.process_data(d, *w);
        }
        s.parsers_save(true);
        s
    }

    #[test]
    fn request_response_fields() {
        let s = run(&[(REQ, 0), (RES, 1)]);
        let (f, _) = state().unwrap();
        assert!(s.has_string(f.host, b"example.com"));
        assert!(s.has_string(f.urls, b"example.com:8080/p/a?x=1&y=%41"));
        assert!(s.has_string(f.path, b"/p/a"));
        assert!(s.has_string(f.key, b"y"));
        assert!(s.has_string(f.value, b"A"));
        assert!(s.has_string(f.cookie_key, b"c"));
        assert!(s.has_string(f.cookie_value, b"d"));
        assert!(s.has_string(f.user, b"user"));
        assert!(s.has_string(f.at, b"basic"));
        assert!(s.has_string(f.at, b"ntlm"));
        assert!(s.has_string(f.method, b"POST"));
        assert!(s.has_string(f.req_body, b"password=ab"));
        assert!(s.has_string(f.magic, b"image/gif"));
        assert_eq!(s.field_count(f.xff), 1); // " 10.4.5.6" has a leading space: inet_aton rejects it
        assert_eq!(s.field_count(f.md5), 2);
        assert!(s.has_protocol("http"));
        assert!(s.has_protocol("ntlm"));
        assert!(s.has_string(crate::field::registry().tags, b"http:password"));
    }

    #[test]
    fn split_bytes_same_result() {
        let mut s = session();
        classify(&mut s, REQ, 0, "");
        for c in REQ.chunks(3) {
            s.process_data(c, 0);
        }
        let (f, _) = state().unwrap();
        assert!(s.has_string(f.urls, b"example.com:8080/p/a?x=1&y=%41"));
        assert!(s.has_string(f.user, b"user"));
    }

    #[test]
    fn subparser_keys() {
        assert_eq!(subparser_key(b"/CertSrv//./x/../certfnsh.asp").unwrap(), b"/certsrv/certfnsh.asp");
        assert_eq!(subparser_key(b"http://h/wsman").unwrap(), b"/wsman");
        assert_eq!(subparser_key(b"/a%252Fb/").unwrap(), b"/a/b/");
    }

    #[test]
    fn corpus() {
        assert_pcap("http-content-zip", &["\"bodyMagic\":[\"application/zip\"]", "\"md5\":[\"40be8f5100e9beabab293c9d7bacaff0\"]"]);
    }

    #[test]
    fn robustness() {
        fuzz_seed(REQ, |s, d| {
            classify(s, d, 0, "");
            s.process_data(d, 0);
            s.process_data(d, 1);
            s.parsers_save(true);
        });
        fuzz(|s, d| {
            parse_url(s, d);
            parse_cookie(s, d);
            add_header(s, FieldId::NONE, true, d, d);
            let _ = subparser_key(d);
            if let Some((f, _)) = state() {
                parse_authorization(s, f, d, false);
            }
        });
    }
}
