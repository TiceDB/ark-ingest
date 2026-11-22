//! Port of the (Arkime-patched) joyent `http_parser` 2.0 (capture/thirdparty/http_parser.c), strict mode.
//!
//! Byte-for-byte state machine compatibility matters: the http parser's field output depends on exactly
//! when callbacks fire and where parsing errors stop. Callback return values are only honoured for
//! `on_headers_complete` (1 = skip body), the only one Arkime makes non-zero.

pub const HTTP_REQUEST: u8 = 0;
pub const HTTP_RESPONSE: u8 = 1;
pub const HTTP_BOTH: u8 = 2;

pub const F_CHUNKED: u8 = 1;
pub const F_CONNECTION_KEEP_ALIVE: u8 = 2;
pub const F_CONNECTION_CLOSE: u8 = 4;
pub const F_TRAILING: u8 = 8;
pub const F_UPGRADE: u8 = 16;
pub const F_SKIPBODY: u8 = 32;

pub const HTTP_HEAD: u8 = 2;
pub const HTTP_CONNECT: u8 = 5;

pub const METHOD_STRINGS: [&str; 36] = [
    "DELETE",
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "CONNECT",
    "OPTIONS",
    "TRACE",
    "COPY",
    "LOCK",
    "MKCOL",
    "MOVE",
    "PROPFIND",
    "PROPPATCH",
    "SEARCH",
    "UNLOCK",
    "ACL",
    "BIND",
    "REBIND",
    "UNBIND",
    "MKCALENDAR",
    "REPORT",
    "MKACTIVITY",
    "CHECKOUT",
    "MERGE",
    "M-SEARCH",
    "NOTIFY",
    "SUBSCRIBE",
    "UNSUBSCRIBE",
    "PATCH",
    "PURGE",
    "LINK",
    "UNLINK",
    "SOURCE",
    "PRI",
    "QUERY",
];

const M_ACL: u8 = 16;
const M_BIND: u8 = 17;
const M_CHECKOUT: u8 = 23;
const M_COPY: u8 = 8;
const M_DELETE: u8 = 0;
const M_GET: u8 = 1;
const M_LINK: u8 = 31;
const M_LOCK: u8 = 9;
const M_MERGE: u8 = 24;
const M_MKACTIVITY: u8 = 22;
const M_MKCALENDAR: u8 = 20;
const M_MKCOL: u8 = 10;
const M_MOVE: u8 = 11;
const M_MSEARCH: u8 = 25;
const M_NOTIFY: u8 = 26;
const M_OPTIONS: u8 = 6;
const M_PATCH: u8 = 29;
const M_POST: u8 = 3;
const M_PRI: u8 = 34;
const M_PROPFIND: u8 = 12;
const M_PROPPATCH: u8 = 13;
const M_PURGE: u8 = 30;
const M_PUT: u8 = 4;
const M_QUERY: u8 = 35;
const M_REBIND: u8 = 18;
const M_REPORT: u8 = 21;
const M_SEARCH: u8 = 14;
const M_SOURCE: u8 = 33;
const M_SUBSCRIBE: u8 = 27;
const M_TRACE: u8 = 7;
const M_UNBIND: u8 = 19;
const M_UNLINK: u8 = 32;
const M_UNLOCK: u8 = 15;
const M_UNSUBSCRIBE: u8 = 28;

/// `http_method_str`
pub fn method_str(m: u8) -> &'static str {
    METHOD_STRINGS.get(m as usize).copied().unwrap_or("<unknown>")
}

// errno values that matter (anything != OK stops the parser)
pub const HPE_OK: u8 = 0;
const HPE_CB_HEADERS_COMPLETE: u8 = 6;
const HPE_INVALID_EOF_STATE: u8 = 9;
const HPE_HEADER_OVERFLOW: u8 = 10;
const HPE_CLOSED_CONNECTION: u8 = 11;
const HPE_INVALID_VERSION: u8 = 12;
const HPE_INVALID_STATUS: u8 = 13;
const HPE_INVALID_METHOD: u8 = 14;
const HPE_INVALID_URL: u8 = 15;
const HPE_LF_EXPECTED: u8 = 21;
const HPE_INVALID_HEADER_TOKEN: u8 = 22;
const HPE_INVALID_CONTENT_LENGTH: u8 = 23;
const HPE_INVALID_CHUNK_SIZE: u8 = 24;
const HPE_INVALID_CONSTANT: u8 = 25;
const HPE_INVALID_INTERNAL_STATE: u8 = 26;
const HPE_STRICT: u8 = 27;
const HPE_UNKNOWN: u8 = 29;

const HTTP_MAX_HEADER_SIZE: u32 = 80 * 1024;
const ULLONG_MAX: u64 = u64::MAX;

// states (values match the C enum; order matters for PARSING_HEADER)
const S_DEAD: u8 = 1;
const S_START_REQ_OR_RES: u8 = 2;
const S_RES_OR_RESP_H: u8 = 3;
const S_START_RES: u8 = 4;
const S_RES_H: u8 = 5;
const S_RES_HT: u8 = 6;
const S_RES_HTT: u8 = 7;
const S_RES_HTTP: u8 = 8;
const S_RES_FIRST_HTTP_MAJOR: u8 = 9;
const S_RES_HTTP_MAJOR: u8 = 10;
const S_RES_FIRST_HTTP_MINOR: u8 = 11;
const S_RES_HTTP_MINOR: u8 = 12;
const S_RES_FIRST_STATUS_CODE: u8 = 13;
const S_RES_STATUS_CODE: u8 = 14;
const S_RES_STATUS: u8 = 15;
const S_RES_LINE_ALMOST_DONE: u8 = 16;
const S_START_REQ: u8 = 17;
const S_REQ_METHOD: u8 = 18;
const S_REQ_SPACES_BEFORE_URL: u8 = 19;
const S_REQ_SCHEMA: u8 = 20;
const S_REQ_SCHEMA_SLASH: u8 = 21;
const S_REQ_SCHEMA_SLASH_SLASH: u8 = 22;
const S_REQ_SERVER_START: u8 = 23;
const S_REQ_SERVER: u8 = 24;
const S_REQ_SERVER_WITH_AT: u8 = 25;
const S_REQ_PATH: u8 = 26;
const S_REQ_QUERY_STRING_START: u8 = 27;
const S_REQ_QUERY_STRING: u8 = 28;
const S_REQ_FRAGMENT_START: u8 = 29;
const S_REQ_FRAGMENT: u8 = 30;
const S_REQ_HTTP_START: u8 = 31;
const S_REQ_HTTP_H: u8 = 32;
const S_REQ_HTTP_HT: u8 = 33;
const S_REQ_HTTP_HTT: u8 = 34;
const S_REQ_HTTP_HTTP: u8 = 35;
const S_REQ_FIRST_HTTP_MAJOR: u8 = 36;
const S_REQ_HTTP_MAJOR: u8 = 37;
const S_REQ_FIRST_HTTP_MINOR: u8 = 38;
const S_REQ_HTTP_MINOR: u8 = 39;
const S_REQ_LINE_ALMOST_DONE: u8 = 40;
const S_HEADER_FIELD_START: u8 = 41;
const S_HEADER_FIELD: u8 = 42;
const S_HEADER_VALUE_START: u8 = 43;
const S_HEADER_VALUE: u8 = 44;
const S_HEADER_VALUE_LWS: u8 = 45;
const S_HEADER_ALMOST_DONE: u8 = 46;
const S_CHUNK_SIZE_START: u8 = 47;
const S_CHUNK_SIZE: u8 = 48;
const S_CHUNK_PARAMETERS: u8 = 49;
const S_CHUNK_SIZE_ALMOST_DONE: u8 = 50;
const S_HEADERS_ALMOST_DONE: u8 = 51;
const S_HEADERS_DONE: u8 = 52;
const S_CHUNK_DATA: u8 = 53;
const S_CHUNK_DATA_ALMOST_DONE: u8 = 54;
const S_CHUNK_DATA_DONE: u8 = 55;
const S_BODY_IDENTITY: u8 = 56;
const S_BODY_IDENTITY_EOF: u8 = 57;
const S_MESSAGE_DONE: u8 = 58;

// header states
const H_GENERAL: u8 = 0;
const H_C: u8 = 1;
const H_CO: u8 = 2;
const H_CON: u8 = 3;
const H_MATCHING_CONNECTION: u8 = 4;
const H_MATCHING_PROXY_CONNECTION: u8 = 5;
const H_MATCHING_CONTENT_LENGTH: u8 = 6;
const H_MATCHING_TRANSFER_ENCODING: u8 = 7;
const H_MATCHING_UPGRADE: u8 = 8;
const H_CONNECTION: u8 = 9;
const H_CONTENT_LENGTH: u8 = 10;
const H_TRANSFER_ENCODING: u8 = 11;
const H_UPGRADE: u8 = 12;
const H_MATCHING_TRANSFER_ENCODING_CHUNKED: u8 = 13;
const H_MATCHING_CONNECTION_KEEP_ALIVE: u8 = 14;
const H_MATCHING_CONNECTION_CLOSE: u8 = 15;
const H_TRANSFER_ENCODING_CHUNKED: u8 = 16;
const H_CONNECTION_KEEP_ALIVE: u8 = 17;
const H_CONNECTION_CLOSE: u8 = 18;

const CR: u8 = b'\r';
const LF: u8 = b'\n';

/// rfc2616 token chars, lowercased (0 = not a token char).
fn token(c: u8) -> u8 {
    match c {
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' => c,
        b'0'..=b'9' | b'a'..=b'z' => c,
        b'A'..=b'Z' => c | 0x20,
        _ => 0,
    }
}

fn unhex(c: u8) -> i8 {
    match c {
        b'0'..=b'9' => (c - b'0') as i8,
        b'a'..=b'f' => (c - b'a' + 10) as i8,
        b'A'..=b'F' => (c - b'A' + 10) as i8,
        _ => -1,
    }
}

/// strict `IS_URL_CHAR`: 0x21..=0x7e except '#' and '?'.
#[inline]
fn is_url_char(c: u8) -> bool {
    (0x21..=0x7e).contains(&c) && c != b'#' && c != b'?'
}
#[inline]
fn lower(c: u8) -> u8 {
    c | 0x20
}
#[inline]
fn is_alpha(c: u8) -> bool {
    lower(c).is_ascii_lowercase()
}
#[inline]
fn is_num(c: u8) -> bool {
    c.is_ascii_digit()
}
#[inline]
fn is_alphanum(c: u8) -> bool {
    is_alpha(c) || is_num(c)
}
#[inline]
fn is_mark(c: u8) -> bool {
    matches!(c, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
}
#[inline]
fn is_userinfo_char(c: u8) -> bool {
    is_alphanum(c) || is_mark(c) || matches!(c, b'%' | b';' | b':' | b'&' | b'=' | b'+' | b'$' | b',')
}

fn parse_url_char(s: u8, ch: u8) -> u8 {
    if ch == b' ' || ch == CR || ch == LF || ch == b'\t' || ch == 0x0c {
        return S_DEAD;
    }
    match s {
        S_REQ_SPACES_BEFORE_URL => {
            if ch == b'/' || ch == b'*' {
                return S_REQ_PATH;
            }
            if is_alpha(ch) {
                return S_REQ_SCHEMA;
            }
        }
        S_REQ_SCHEMA => {
            if is_alpha(ch) {
                return s;
            }
            if ch == b':' {
                return S_REQ_SCHEMA_SLASH;
            }
            // ARKIME: assume we just have a path
            return S_REQ_PATH;
        }
        S_REQ_SCHEMA_SLASH => {
            if ch == b'/' {
                return S_REQ_SCHEMA_SLASH_SLASH;
            }
        }
        S_REQ_SCHEMA_SLASH_SLASH => {
            if ch == b'/' {
                return S_REQ_SERVER_START;
            }
        }
        S_REQ_SERVER_WITH_AT | S_REQ_SERVER_START | S_REQ_SERVER => {
            if s == S_REQ_SERVER_WITH_AT && ch == b'@' {
                return S_DEAD;
            }
            if ch == b'/' {
                return S_REQ_PATH;
            }
            if ch == b'?' {
                return S_REQ_QUERY_STRING_START;
            }
            if ch == b'@' {
                return S_REQ_SERVER_WITH_AT;
            }
            if is_userinfo_char(ch) || ch == b'[' || ch == b']' {
                return S_REQ_SERVER;
            }
        }
        S_REQ_PATH => {
            if is_url_char(ch) {
                return s;
            }
            match ch {
                b'?' => return S_REQ_QUERY_STRING_START,
                b'#' => return S_REQ_FRAGMENT_START,
                _ => {}
            }
        }
        S_REQ_QUERY_STRING_START | S_REQ_QUERY_STRING => {
            if is_url_char(ch) {
                return S_REQ_QUERY_STRING;
            }
            match ch {
                b'?' => return S_REQ_QUERY_STRING,
                b'#' => return S_REQ_FRAGMENT_START,
                _ => {}
            }
        }
        S_REQ_FRAGMENT_START => {
            if is_url_char(ch) {
                return S_REQ_FRAGMENT;
            }
            match ch {
                b'?' => return S_REQ_FRAGMENT,
                b'#' => return s,
                _ => {}
            }
        }
        S_REQ_FRAGMENT => {
            if is_url_char(ch) {
                return s;
            }
            if ch == b'?' || ch == b'#' {
                return s;
            }
        }
        _ => {}
    }
    S_DEAD
}

/// Callbacks (`http_parser_settings`). Data callbacks get the slice of the current input.
pub trait HttpCallbacks {
    fn on_message_begin(&mut self, p: &HttpParser);
    fn on_url(&mut self, p: &HttpParser, at: &[u8]);
    fn on_header_field(&mut self, p: &HttpParser, at: &[u8]);
    fn on_header_value(&mut self, p: &HttpParser, at: &[u8]);
    /// Return 1 to skip the body, 0 otherwise (anything else is an error). May clear `p.upgrade`.
    fn on_headers_complete(&mut self, p: &mut HttpParser) -> i32;
    fn on_body(&mut self, p: &HttpParser, at: &[u8]);
    fn on_message_complete(&mut self, p: &HttpParser);
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct HttpParser {
    pub ptype: u8,
    pub flags: u8,
    pub state: u8,
    pub header_state: u8,
    pub index: u8,
    pub nread: u32,
    pub content_length: u64,
    pub http_major: u16,
    pub http_minor: u16,
    pub status_code: u16,
    pub method: u8,
    pub http_errno: u8,
    pub upgrade: bool,
}

impl HttpParser {
    /// `http_parser_init`
    pub fn new(t: u8) -> HttpParser {
        HttpParser {
            ptype: t,
            flags: 0,
            state: match t {
                HTTP_REQUEST => S_START_REQ,
                HTTP_RESPONSE => S_START_RES,
                _ => S_START_REQ_OR_RES,
            },
            header_state: 0,
            index: 0,
            nread: 0,
            content_length: 0,
            http_major: 0,
            http_minor: 0,
            status_code: 0,
            method: 0,
            http_errno: HPE_OK,
            upgrade: false,
        }
    }

    fn start_state(&self) -> u8 {
        if self.ptype == HTTP_REQUEST { S_START_REQ } else { S_START_RES }
    }

    /// `http_message_needs_eof`
    pub fn message_needs_eof(&self) -> bool {
        if self.ptype == HTTP_REQUEST {
            return false;
        }
        if self.status_code / 100 == 1 || self.status_code == 204 || self.status_code == 304 || self.flags & F_SKIPBODY != 0 {
            return false;
        }
        if self.flags & F_CHUNKED != 0 || self.content_length != ULLONG_MAX {
            return false;
        }
        true
    }

    /// `http_should_keep_alive`
    pub fn should_keep_alive(&self) -> bool {
        if self.http_major > 0 && self.http_minor > 0 {
            if self.flags & F_CONNECTION_CLOSE != 0 {
                return false;
            }
        } else if self.flags & F_CONNECTION_KEEP_ALIVE == 0 {
            return false;
        }
        !self.message_needs_eof()
    }

    fn new_message(&self) -> u8 {
        if self.should_keep_alive() { self.start_state() } else { S_DEAD }
    }

    #[inline]
    fn parsing_header(&self) -> bool {
        self.state <= S_HEADERS_DONE
    }

    /// `http_parser_execute`; returns the number of bytes parsed. `data.is_empty()` signals EOF.
    #[allow(unused_assignments)]
    pub fn execute<C: HttpCallbacks>(&mut self, cb: &mut C, data: &[u8]) -> usize {
        if self.http_errno != HPE_OK {
            return 0;
        }
        let len = data.len();
        if len == 0 {
            return match self.state {
                S_BODY_IDENTITY_EOF => {
                    cb.on_message_complete(self);
                    0
                }
                S_DEAD | S_START_REQ_OR_RES | S_START_RES | S_START_REQ => 0,
                _ => {
                    self.http_errno = HPE_INVALID_EOF_STATE;
                    1
                }
            };
        }

        let mut header_field_mark: Option<usize> = None;
        let mut header_value_mark: Option<usize> = None;
        let mut url_mark: Option<usize> = None;
        let mut body_mark: Option<usize> = None;

        if self.state == S_HEADER_FIELD {
            header_field_mark = Some(0);
        }
        if self.state == S_HEADER_VALUE {
            header_value_mark = Some(0);
        }
        if matches!(
            self.state,
            S_REQ_PATH
                | S_REQ_SCHEMA
                | S_REQ_SCHEMA_SLASH
                | S_REQ_SCHEMA_SLASH_SLASH
                | S_REQ_SERVER_START
                | S_REQ_SERVER
                | S_REQ_SERVER_WITH_AT
                | S_REQ_QUERY_STRING_START
                | S_REQ_QUERY_STRING
                | S_REQ_FRAGMENT_START
                | S_REQ_FRAGMENT
        ) {
            url_mark = Some(0);
        }

        macro_rules! err {
            ($e:expr, $p:expr) => {{
                if $e != HPE_OK {
                    self.http_errno = $e;
                }
                if self.http_errno == HPE_OK {
                    self.http_errno = HPE_UNKNOWN;
                }
                return $p;
            }};
        }
        macro_rules! strict {
            ($cond:expr, $p:expr) => {
                if $cond {
                    err!(HPE_STRICT, $p);
                }
            };
        }
        macro_rules! cb_data {
            ($mark:ident, $f:ident, $end:expr) => {
                if let Some(m) = $mark {
                    cb.$f(self, &data[m..$end]);
                    $mark = None;
                }
            };
        }
        macro_rules! mark {
            ($mark:ident, $p:expr) => {
                if $mark.is_none() {
                    $mark = Some($p);
                }
            };
        }

        let mut p = 0usize;
        while p < len {
            let ch = data[p];
            if self.parsing_header() {
                self.nread += 1;
                if self.nread > HTTP_MAX_HEADER_SIZE {
                    err!(HPE_HEADER_OVERFLOW, p);
                }
            }

            // reexecute_byte loop
            loop {
                match self.state {
                    S_DEAD => {
                        if ch == CR || ch == LF {
                            break;
                        }
                        err!(HPE_CLOSED_CONNECTION, p);
                    }
                    S_START_REQ_OR_RES => {
                        if ch == CR || ch == LF {
                            break;
                        }
                        self.flags = 0;
                        self.content_length = ULLONG_MAX;
                        if ch == b'H' {
                            self.state = S_RES_OR_RESP_H;
                            cb.on_message_begin(self);
                        } else {
                            self.ptype = HTTP_REQUEST;
                            self.state = S_START_REQ;
                            continue;
                        }
                    }
                    S_RES_OR_RESP_H => {
                        if ch == b'T' {
                            self.ptype = HTTP_RESPONSE;
                            self.state = S_RES_HT;
                        } else {
                            if ch != b'E' {
                                err!(HPE_INVALID_CONSTANT, p);
                            }
                            self.ptype = HTTP_REQUEST;
                            self.method = HTTP_HEAD;
                            self.index = 2;
                            self.state = S_REQ_METHOD;
                        }
                    }
                    S_START_RES => {
                        self.flags = 0;
                        self.content_length = ULLONG_MAX;
                        match ch {
                            b'H' => self.state = S_RES_H,
                            CR | LF => {}
                            _ => err!(HPE_INVALID_CONSTANT, p),
                        }
                        cb.on_message_begin(self);
                    }
                    S_RES_H => {
                        strict!(ch != b'T', p);
                        self.state = S_RES_HT;
                    }
                    S_RES_HT => {
                        strict!(ch != b'T', p);
                        self.state = S_RES_HTT;
                    }
                    S_RES_HTT => {
                        strict!(ch != b'P', p);
                        self.state = S_RES_HTTP;
                    }
                    S_RES_HTTP => {
                        strict!(ch != b'/', p);
                        self.state = S_RES_FIRST_HTTP_MAJOR;
                    }
                    S_RES_FIRST_HTTP_MAJOR => {
                        if !is_num(ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_major = (ch - b'0') as u16;
                        self.state = S_RES_HTTP_MAJOR;
                    }
                    S_RES_HTTP_MAJOR => {
                        if ch == b'.' {
                            self.state = S_RES_FIRST_HTTP_MINOR;
                            break;
                        }
                        if !is_num(ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_major = self.http_major * 10 + (ch - b'0') as u16;
                        if self.http_major > 999 {
                            err!(HPE_INVALID_VERSION, p);
                        }
                    }
                    S_RES_FIRST_HTTP_MINOR => {
                        if !is_num(ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_minor = (ch - b'0') as u16;
                        self.state = S_RES_HTTP_MINOR;
                    }
                    S_RES_HTTP_MINOR => {
                        if ch == b' ' {
                            self.state = S_RES_FIRST_STATUS_CODE;
                            break;
                        }
                        if !is_num(ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_minor = self.http_minor * 10 + (ch - b'0') as u16;
                        if self.http_minor > 999 {
                            err!(HPE_INVALID_VERSION, p);
                        }
                    }
                    S_RES_FIRST_STATUS_CODE => {
                        if !is_num(ch) {
                            if ch == b' ' {
                                break;
                            }
                            err!(HPE_INVALID_STATUS, p);
                        }
                        self.status_code = (ch - b'0') as u16;
                        self.state = S_RES_STATUS_CODE;
                    }
                    S_RES_STATUS_CODE => {
                        if !is_num(ch) {
                            match ch {
                                b' ' => self.state = S_RES_STATUS,
                                CR => self.state = S_RES_LINE_ALMOST_DONE,
                                LF => self.state = S_HEADER_FIELD_START,
                                _ => err!(HPE_INVALID_STATUS, p),
                            }
                            break;
                        }
                        self.status_code = self.status_code * 10 + (ch - b'0') as u16;
                        if self.status_code > 999 {
                            err!(HPE_INVALID_STATUS, p);
                        }
                    }
                    S_RES_STATUS => {
                        if ch == CR {
                            self.state = S_RES_LINE_ALMOST_DONE;
                        } else if ch == LF {
                            self.state = S_HEADER_FIELD_START;
                        }
                    }
                    S_RES_LINE_ALMOST_DONE => {
                        strict!(ch != LF, p);
                        self.state = S_HEADER_FIELD_START;
                        // on_status_complete is not set by Arkime
                    }
                    S_START_REQ => {
                        if ch == CR || ch == LF {
                            break;
                        }
                        self.flags = 0;
                        self.content_length = ULLONG_MAX;
                        if !is_alpha(ch) {
                            err!(HPE_INVALID_METHOD, p);
                        }
                        self.index = 1;
                        self.method = match ch {
                            b'A' => M_ACL,
                            b'B' => M_BIND,
                            b'C' => HTTP_CONNECT,
                            b'D' => M_DELETE,
                            b'G' => M_GET,
                            b'H' => HTTP_HEAD,
                            b'L' => M_LOCK,
                            b'M' => M_MKCOL,
                            b'N' => M_NOTIFY,
                            b'O' => M_OPTIONS,
                            b'P' => M_POST,
                            b'Q' => M_QUERY,
                            b'R' => M_REPORT,
                            b'S' => M_SUBSCRIBE,
                            b'T' => M_TRACE,
                            b'U' => M_UNLOCK,
                            _ => {
                                self.method = 0;
                                err!(HPE_INVALID_METHOD, p)
                            }
                        };
                        self.state = S_REQ_METHOD;
                        cb.on_message_begin(self);
                    }
                    S_REQ_METHOD => {
                        if ch == 0 {
                            err!(HPE_INVALID_METHOD, p);
                        }
                        let matcher = METHOD_STRINGS[self.method as usize].as_bytes();
                        let mc = matcher.get(self.index as usize).copied().unwrap_or(0);
                        let idx = self.index;
                        let m = self.method;
                        if ch == b' ' && mc == 0 {
                            self.state = S_REQ_SPACES_BEFORE_URL;
                        } else if ch == mc {
                            // nada
                        } else if m == HTTP_CONNECT {
                            if idx == 1 && ch == b'H' {
                                self.method = M_CHECKOUT;
                            } else if idx == 2 && ch == b'P' {
                                self.method = M_COPY;
                            } else {
                                err!(HPE_OK, p);
                            }
                        } else if m == M_MKCOL {
                            if idx == 1 && ch == b'O' {
                                self.method = M_MOVE;
                            } else if idx == 1 && ch == b'E' {
                                self.method = M_MERGE;
                            } else if idx == 1 && ch == b'-' {
                                self.method = M_MSEARCH;
                            } else if idx == 2 && ch == b'A' {
                                self.method = M_MKACTIVITY;
                            } else if idx == 3 && ch == b'A' {
                                self.method = M_MKCALENDAR;
                            } else {
                                err!(HPE_OK, p);
                            }
                        } else if m == M_SUBSCRIBE {
                            if idx == 1 && ch == b'E' {
                                self.method = M_SEARCH;
                            } else if idx == 1 && ch == b'O' {
                                self.method = M_SOURCE;
                            } else {
                                err!(HPE_OK, p);
                            }
                        } else if m == M_LOCK {
                            if idx == 1 && ch == b'I' {
                                self.method = M_LINK;
                            } else {
                                err!(HPE_OK, p);
                            }
                        } else if idx == 1 && m == M_POST {
                            if ch == b'R' {
                                self.method = M_PROPFIND;
                            } else if ch == b'U' {
                                self.method = M_PUT;
                            } else if ch == b'A' {
                                self.method = M_PATCH;
                            } else {
                                err!(HPE_OK, p);
                            }
                        } else if idx == 2 {
                            if m == M_PUT {
                                if ch == b'R' {
                                    self.method = M_PURGE;
                                }
                            } else if m == M_UNLOCK {
                                if ch == b'S' {
                                    self.method = M_UNSUBSCRIBE;
                                } else if ch == b'B' {
                                    self.method = M_UNBIND;
                                }
                            } else if m == M_PROPFIND {
                                if ch == b'I' {
                                    self.method = M_PRI;
                                }
                            } else if m == M_REPORT && ch == b'B' {
                                self.method = M_REBIND;
                            }
                        } else if idx == 3 && m == M_UNLOCK && ch == b'I' {
                            self.method = M_UNLINK;
                        } else if idx == 4 && m == M_PROPFIND && ch == b'P' {
                            self.method = M_PROPPATCH;
                        } else {
                            err!(HPE_INVALID_METHOD, p);
                        }
                        self.index = self.index.wrapping_add(1);
                    }
                    S_REQ_SPACES_BEFORE_URL => {
                        if ch == b' ' {
                            break;
                        }
                        mark!(url_mark, p);
                        if self.method == HTTP_CONNECT {
                            self.state = S_REQ_SERVER_START;
                        }
                        self.state = parse_url_char(self.state, ch);
                        if self.state == S_DEAD {
                            err!(HPE_INVALID_URL, p);
                        }
                    }
                    S_REQ_SCHEMA | S_REQ_SCHEMA_SLASH | S_REQ_SCHEMA_SLASH_SLASH | S_REQ_SERVER_START => match ch {
                        b' ' | CR | LF => err!(HPE_INVALID_URL, p),
                        _ => {
                            self.state = parse_url_char(self.state, ch);
                            if self.state == S_DEAD {
                                err!(HPE_INVALID_URL, p);
                            }
                        }
                    },
                    S_REQ_SERVER
                    | S_REQ_SERVER_WITH_AT
                    | S_REQ_PATH
                    | S_REQ_QUERY_STRING_START
                    | S_REQ_QUERY_STRING
                    | S_REQ_FRAGMENT_START
                    | S_REQ_FRAGMENT => match ch {
                        b' ' => {
                            self.state = S_REQ_HTTP_START;
                            cb_data!(url_mark, on_url, p);
                        }
                        CR | LF => {
                            self.http_major = 0;
                            self.http_minor = 9;
                            self.state = if ch == CR { S_REQ_LINE_ALMOST_DONE } else { S_HEADER_FIELD_START };
                            cb_data!(url_mark, on_url, p);
                        }
                        _ => {
                            self.state = parse_url_char(self.state, ch);
                            if self.state == S_DEAD {
                                err!(HPE_INVALID_URL, p);
                            }
                        }
                    },
                    S_REQ_HTTP_START => match ch {
                        b'H' => self.state = S_REQ_HTTP_H,
                        b' ' => {}
                        _ => err!(HPE_INVALID_CONSTANT, p),
                    },
                    S_REQ_HTTP_H => {
                        strict!(ch != b'T', p);
                        self.state = S_REQ_HTTP_HT;
                    }
                    S_REQ_HTTP_HT => {
                        strict!(ch != b'T', p);
                        self.state = S_REQ_HTTP_HTT;
                    }
                    S_REQ_HTTP_HTT => {
                        strict!(ch != b'P', p);
                        self.state = S_REQ_HTTP_HTTP;
                    }
                    S_REQ_HTTP_HTTP => {
                        strict!(ch != b'/', p);
                        self.state = S_REQ_FIRST_HTTP_MAJOR;
                    }
                    S_REQ_FIRST_HTTP_MAJOR => {
                        if !(b'1'..=b'9').contains(&ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_major = (ch - b'0') as u16;
                        self.state = S_REQ_HTTP_MAJOR;
                    }
                    S_REQ_HTTP_MAJOR => {
                        if ch == b'.' {
                            self.state = S_REQ_FIRST_HTTP_MINOR;
                            break;
                        }
                        if !is_num(ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_major = self.http_major * 10 + (ch - b'0') as u16;
                        if self.http_major > 999 {
                            err!(HPE_INVALID_VERSION, p);
                        }
                    }
                    S_REQ_FIRST_HTTP_MINOR => {
                        if !is_num(ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_minor = (ch - b'0') as u16;
                        self.state = S_REQ_HTTP_MINOR;
                    }
                    S_REQ_HTTP_MINOR => {
                        if ch == CR {
                            self.state = S_REQ_LINE_ALMOST_DONE;
                            break;
                        }
                        if ch == LF {
                            self.state = S_HEADER_FIELD_START;
                            break;
                        }
                        if !is_num(ch) {
                            err!(HPE_INVALID_VERSION, p);
                        }
                        self.http_minor = self.http_minor * 10 + (ch - b'0') as u16;
                        if self.http_minor > 999 {
                            err!(HPE_INVALID_VERSION, p);
                        }
                    }
                    S_REQ_LINE_ALMOST_DONE => {
                        if ch != LF {
                            err!(HPE_LF_EXPECTED, p);
                        }
                        self.state = S_HEADER_FIELD_START;
                    }
                    S_HEADER_FIELD_START => {
                        if ch == CR {
                            self.state = S_HEADERS_ALMOST_DONE;
                            break;
                        }
                        if ch == LF {
                            self.state = S_HEADERS_ALMOST_DONE;
                            continue;
                        }
                        let c = token(ch);
                        if c == 0 {
                            err!(HPE_INVALID_HEADER_TOKEN, p);
                        }
                        mark!(header_field_mark, p);
                        self.index = 0;
                        self.state = S_HEADER_FIELD;
                        self.header_state = match c {
                            b'c' => H_C,
                            b'p' => H_MATCHING_PROXY_CONNECTION,
                            b't' => H_MATCHING_TRANSFER_ENCODING,
                            b'u' => H_MATCHING_UPGRADE,
                            _ => H_GENERAL,
                        };
                    }
                    S_HEADER_FIELD => {
                        let c = token(ch);
                        if c != 0 {
                            let hm = |s: &mut Self, word: &[u8], done: u8| {
                                s.index = s.index.wrapping_add(1);
                                let i = s.index as usize;
                                if i > word.len() || c != word.get(i).copied().unwrap_or(0) {
                                    s.header_state = H_GENERAL;
                                } else if i == word.len() - 1 {
                                    s.header_state = done;
                                }
                            };
                            match self.header_state {
                                H_GENERAL => {}
                                H_C => {
                                    self.index = self.index.wrapping_add(1);
                                    self.header_state = if c == b'o' { H_CO } else { H_GENERAL };
                                }
                                H_CO => {
                                    self.index = self.index.wrapping_add(1);
                                    self.header_state = if c == b'n' { H_CON } else { H_GENERAL };
                                }
                                H_CON => {
                                    self.index = self.index.wrapping_add(1);
                                    self.header_state = match c {
                                        b'n' => H_MATCHING_CONNECTION,
                                        b't' => H_MATCHING_CONTENT_LENGTH,
                                        _ => H_GENERAL,
                                    };
                                }
                                H_MATCHING_CONNECTION => hm(self, b"connection", H_CONNECTION),
                                H_MATCHING_PROXY_CONNECTION => hm(self, b"proxy-connection", H_CONNECTION),
                                H_MATCHING_CONTENT_LENGTH => hm(self, b"content-length", H_CONTENT_LENGTH),
                                H_MATCHING_TRANSFER_ENCODING => hm(self, b"transfer-encoding", H_TRANSFER_ENCODING),
                                H_MATCHING_UPGRADE => hm(self, b"upgrade", H_UPGRADE),
                                H_CONNECTION | H_CONTENT_LENGTH | H_TRANSFER_ENCODING | H_UPGRADE => {
                                    if ch != b' ' {
                                        self.header_state = H_GENERAL;
                                    }
                                }
                                _ => {}
                            }
                            break;
                        }
                        if ch == b':' {
                            self.state = S_HEADER_VALUE_START;
                        } else if ch == CR {
                            self.state = S_HEADER_ALMOST_DONE;
                        } else if ch == LF {
                            self.state = S_HEADER_FIELD_START;
                        } else {
                            // ARKIME: assume a missing colon
                            self.state = S_HEADER_VALUE_START;
                        }
                        cb_data!(header_field_mark, on_header_field, p);
                    }
                    S_HEADER_VALUE_START => {
                        if ch == b' ' || ch == b'\t' {
                            break;
                        }
                        mark!(header_value_mark, p);
                        self.state = S_HEADER_VALUE;
                        self.index = 0;
                        if ch == CR {
                            self.header_state = H_GENERAL;
                            self.state = S_HEADER_ALMOST_DONE;
                            cb_data!(header_value_mark, on_header_value, p);
                            break;
                        }
                        if ch == LF {
                            self.state = S_HEADER_FIELD_START;
                            cb_data!(header_value_mark, on_header_value, p);
                            break;
                        }
                        let c = lower(ch);
                        match self.header_state {
                            H_UPGRADE => {
                                self.flags |= F_UPGRADE;
                                self.header_state = H_GENERAL;
                            }
                            H_TRANSFER_ENCODING => {
                                self.header_state = if c == b'c' { H_MATCHING_TRANSFER_ENCODING_CHUNKED } else { H_GENERAL };
                            }
                            H_CONTENT_LENGTH => {
                                if !is_num(ch) {
                                    err!(HPE_INVALID_CONTENT_LENGTH, p);
                                }
                                self.content_length = (ch - b'0') as u64;
                            }
                            H_CONNECTION => {
                                self.header_state = if c == b'k' {
                                    H_MATCHING_CONNECTION_KEEP_ALIVE
                                } else if c == b'c' {
                                    H_MATCHING_CONNECTION_CLOSE
                                } else {
                                    H_GENERAL
                                };
                            }
                            _ => self.header_state = H_GENERAL,
                        }
                    }
                    S_HEADER_VALUE => {
                        if ch == CR {
                            self.state = S_HEADER_ALMOST_DONE;
                            cb_data!(header_value_mark, on_header_value, p);
                            break;
                        }
                        if ch == LF {
                            self.state = S_HEADER_ALMOST_DONE;
                            cb_data!(header_value_mark, on_header_value, p);
                            continue;
                        }
                        let c = lower(ch);
                        let hm = |s: &mut Self, word: &[u8], done: u8| {
                            s.index = s.index.wrapping_add(1);
                            let i = s.index as usize;
                            if i > word.len() || c != word.get(i).copied().unwrap_or(0) {
                                s.header_state = H_GENERAL;
                            } else if i == word.len() - 1 {
                                s.header_state = done;
                            }
                        };
                        match self.header_state {
                            H_GENERAL => {}
                            H_CONNECTION | H_TRANSFER_ENCODING => {}
                            H_CONTENT_LENGTH => {
                                if ch == b' ' {
                                    break;
                                }
                                if !is_num(ch) {
                                    err!(HPE_INVALID_CONTENT_LENGTH, p);
                                }
                                let t = self.content_length.wrapping_mul(10).wrapping_add((ch - b'0') as u64);
                                if t < self.content_length || t == ULLONG_MAX {
                                    err!(HPE_INVALID_CONTENT_LENGTH, p);
                                }
                                self.content_length = t;
                            }
                            H_MATCHING_TRANSFER_ENCODING_CHUNKED => hm(self, b"chunked", H_TRANSFER_ENCODING_CHUNKED),
                            H_MATCHING_CONNECTION_KEEP_ALIVE => hm(self, b"keep-alive", H_CONNECTION_KEEP_ALIVE),
                            H_MATCHING_CONNECTION_CLOSE => hm(self, b"close", H_CONNECTION_CLOSE),
                            H_TRANSFER_ENCODING_CHUNKED | H_CONNECTION_KEEP_ALIVE | H_CONNECTION_CLOSE => {
                                if ch != b' ' {
                                    self.header_state = H_GENERAL;
                                }
                            }
                            _ => {
                                self.state = S_HEADER_VALUE;
                                self.header_state = H_GENERAL;
                            }
                        }
                    }
                    S_HEADER_ALMOST_DONE => {
                        strict!(ch != LF, p);
                        self.state = S_HEADER_VALUE_LWS;
                        match self.header_state {
                            H_CONNECTION_KEEP_ALIVE => self.flags |= F_CONNECTION_KEEP_ALIVE,
                            H_CONNECTION_CLOSE => self.flags |= F_CONNECTION_CLOSE,
                            H_TRANSFER_ENCODING_CHUNKED => self.flags |= F_CHUNKED,
                            _ => {}
                        }
                    }
                    S_HEADER_VALUE_LWS => {
                        if ch == b' ' || ch == b'\t' {
                            self.state = S_HEADER_VALUE_START;
                        } else {
                            self.state = S_HEADER_FIELD_START;
                            continue;
                        }
                    }
                    S_HEADERS_ALMOST_DONE => {
                        strict!(ch != LF, p);
                        if self.flags & F_TRAILING != 0 {
                            self.state = self.new_message();
                            cb.on_message_complete(self);
                            break;
                        }
                        self.state = S_HEADERS_DONE;
                        self.upgrade = self.flags & F_UPGRADE != 0 || self.method == HTTP_CONNECT;
                        match cb.on_headers_complete(self) {
                            0 => {}
                            1 => self.flags |= F_SKIPBODY,
                            _ => {
                                self.http_errno = HPE_CB_HEADERS_COMPLETE;
                                return p;
                            }
                        }
                        if self.http_errno != HPE_OK {
                            return p;
                        }
                        continue;
                    }
                    S_HEADERS_DONE => {
                        strict!(ch != LF, p);
                        self.nread = 0;
                        if self.upgrade {
                            self.state = self.new_message();
                            cb.on_message_complete(self);
                            return p + 1;
                        }
                        if self.flags & F_SKIPBODY != 0 {
                            self.state = self.new_message();
                            cb.on_message_complete(self);
                        } else if self.flags & F_CHUNKED != 0 {
                            self.state = S_CHUNK_SIZE_START;
                        } else if self.content_length == 0 {
                            self.state = self.new_message();
                            cb.on_message_complete(self);
                        } else if self.content_length != ULLONG_MAX {
                            self.state = S_BODY_IDENTITY;
                        } else if self.ptype == HTTP_REQUEST || !self.message_needs_eof() {
                            self.state = self.new_message();
                            cb.on_message_complete(self);
                        } else {
                            self.state = S_BODY_IDENTITY_EOF;
                        }
                    }
                    S_BODY_IDENTITY => {
                        let to_read = self.content_length.min((len - p) as u64);
                        mark!(body_mark, p);
                        self.content_length -= to_read;
                        p += to_read as usize - 1;
                        if self.content_length == 0 {
                            self.state = S_MESSAGE_DONE;
                            cb_data!(body_mark, on_body, p + 1);
                            continue;
                        }
                    }
                    S_BODY_IDENTITY_EOF => {
                        mark!(body_mark, p);
                        p = len - 1;
                    }
                    S_MESSAGE_DONE => {
                        self.state = self.new_message();
                        cb.on_message_complete(self);
                    }
                    S_CHUNK_SIZE_START => {
                        let v = unhex(ch);
                        if v == -1 {
                            err!(HPE_INVALID_CHUNK_SIZE, p);
                        }
                        self.content_length = v as u64;
                        self.state = S_CHUNK_SIZE;
                    }
                    S_CHUNK_SIZE => {
                        if ch == CR {
                            self.state = S_CHUNK_SIZE_ALMOST_DONE;
                            break;
                        }
                        let v = unhex(ch);
                        if v == -1 {
                            if ch == b';' || ch == b' ' {
                                self.state = S_CHUNK_PARAMETERS;
                                break;
                            }
                            err!(HPE_INVALID_CHUNK_SIZE, p);
                        }
                        let t = self.content_length.wrapping_mul(16).wrapping_add(v as u64);
                        if t < self.content_length || t == ULLONG_MAX {
                            err!(HPE_INVALID_CONTENT_LENGTH, p);
                        }
                        self.content_length = t;
                    }
                    S_CHUNK_PARAMETERS => {
                        if ch == CR {
                            self.state = S_CHUNK_SIZE_ALMOST_DONE;
                        }
                    }
                    S_CHUNK_SIZE_ALMOST_DONE => {
                        strict!(ch != LF, p);
                        self.nread = 0;
                        if self.content_length == 0 {
                            self.flags |= F_TRAILING;
                            self.state = S_HEADER_FIELD_START;
                        } else {
                            self.state = S_CHUNK_DATA;
                        }
                    }
                    S_CHUNK_DATA => {
                        let to_read = self.content_length.min((len - p) as u64);
                        mark!(body_mark, p);
                        self.content_length -= to_read;
                        p += to_read as usize - 1;
                        if self.content_length == 0 {
                            self.state = S_CHUNK_DATA_ALMOST_DONE;
                        }
                    }
                    S_CHUNK_DATA_ALMOST_DONE => {
                        strict!(ch != CR, p);
                        self.state = S_CHUNK_DATA_DONE;
                        cb_data!(body_mark, on_body, p);
                    }
                    S_CHUNK_DATA_DONE => {
                        strict!(ch != LF, p);
                        self.nread = 0;
                        self.state = S_CHUNK_SIZE_START;
                    }
                    _ => err!(HPE_INVALID_INTERNAL_STATE, p),
                }
                break;
            }
            p += 1;
        }

        cb_data!(header_field_mark, on_header_field, len);
        cb_data!(header_value_mark, on_header_value, len);
        cb_data!(url_mark, on_url, len);
        cb_data!(body_mark, on_body, len);
        len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Rec(Vec<String>);
    impl HttpCallbacks for Rec {
        fn on_message_begin(&mut self, _p: &HttpParser) {
            self.0.push("begin".into());
        }
        fn on_url(&mut self, _p: &HttpParser, at: &[u8]) {
            self.0.push(format!("url:{}", String::from_utf8_lossy(at)));
        }
        fn on_header_field(&mut self, _p: &HttpParser, at: &[u8]) {
            self.0.push(format!("f:{}", String::from_utf8_lossy(at)));
        }
        fn on_header_value(&mut self, _p: &HttpParser, at: &[u8]) {
            self.0.push(format!("v:{}", String::from_utf8_lossy(at)));
        }
        fn on_headers_complete(&mut self, p: &mut HttpParser) -> i32 {
            self.0.push(format!("hc:{}:{}", p.status_code, method_str(p.method)));
            0
        }
        fn on_body(&mut self, _p: &HttpParser, at: &[u8]) {
            self.0.push(format!("body:{}", String::from_utf8_lossy(at)));
        }
        fn on_message_complete(&mut self, _p: &HttpParser) {
            self.0.push("done".into());
        }
    }

    #[test]
    fn request_and_chunked_response() {
        let mut p = HttpParser::new(HTTP_BOTH);
        let mut r = Rec::default();
        let req = b"GET /a?b=c HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(p.execute(&mut r, req), req.len());
        assert_eq!(r.0, vec!["begin", "url:/a?b=c", "f:Host", "v:x", "f:Content-Length", "v:3", "hc:0:GET", "body:abc", "done"]);

        let mut p = HttpParser::new(HTTP_BOTH);
        let mut r = Rec::default();
        let res = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        // split into single bytes to exercise resumption
        for b in res.chunks(1) {
            assert_eq!(p.execute(&mut r, b), 1);
        }
        assert!(r.0.contains(&"hc:200:DELETE".to_string()));
        assert_eq!(r.0.last().unwrap(), "done");
    }

    #[test]
    fn garbage_errors() {
        let mut p = HttpParser::new(HTTP_BOTH);
        let mut r = Rec::default();
        assert_eq!(p.execute(&mut r, b"\x16\x03\x01"), 0);
        assert_ne!(p.http_errno, HPE_OK);
    }
}
