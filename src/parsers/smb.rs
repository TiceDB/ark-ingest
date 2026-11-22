//! Port of parsers/smb.c: SMB1/SMB2 over NetBIOS session service (shares, files, os/version,
//! domain/user/host from session setup, negotiated dialect, NTLMSSP via the shared decoder).

use std::sync::OnceLock;

use super::util::asn1::{get_tlv, Bsb};
use super::util::ntlm::{self, ucs2le_to_utf8};
use super::{ParserInit, Parser, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

struct F {
    domain: FieldId,
    user: FieldId,
    host: FieldId,
    os: FieldId,
    ver: FieldId,
    fname: FieldId,
    share: FieldId,
    dialect: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();
fn f() -> &'static F {
    FIELDS.get().expect("smb fields")
}

const MAX_SMB_BUFFER: usize = 8192;
const MAX_SMB1_DIALECTS: usize = 10;

// States
const SMB_NETBIOS: u8 = 0;
const SMB_SMBHEADER: u8 = 1;
const SMB_SKIP: u8 = 2;
const SMB1_TREE_CONNECT_ANDX: u8 = 10;
const SMB1_DELETE: u8 = 11;
const SMB1_OPEN_ANDX: u8 = 12;
const SMB1_CREATE_ANDX: u8 = 13;
const SMB1_SETUP_ANDX: u8 = 14;
const SMB1_NEGOTIATE_REQ: u8 = 15;
const SMB1_NEGOTIATE_RSP: u8 = 16;
const SMB1_ANDX_SKIP: u8 = 17;
const SMB2_TREE_CONNECT: u8 = 20;
const SMB2_CREATE: u8 = 21;
const SMB2_NEGOTIATE: u8 = 22;
/// Arkime 7 (dev7 smb.c): SMB2 session setup security blobs.
const SMB2_SESSION_SETUP: u8 = 23;

const SMB1_FLAGS_REPLY: u8 = 0x80;
const SMB1_FLAGS2_UNICODE: u16 = 0x8000;
const SMB2_FLAGS_SERVER_TO_REDIR: u16 = 0x0001;

/// `SMBInfo_t` (plain data).
#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Smb {
    buf: [Vec<u8>; 2],
    remlen: [u32; 2],
    flags2: [u16; 2],
    version: [u8; 2],
    state: [u8; 2],
    next_state: [u8; 2],
    next_remlen: [u32; 2],
    andx_offset: [u16; 2],
    dialects: Vec<Vec<u8>>,
}

/// `smb_add_string`
fn add_string(s: &mut Session, field: FieldId, buf: &[u8], unicode: bool) {
    if buf.is_empty() {
        return;
    }
    if unicode {
        if let Some(out) = ucs2le_to_utf8(buf) {
            s.add_string(field, &out);
        }
    } else {
        s.add_string(field, buf);
    }
}

/// `smb_security_blob`: SPNEGO NegTokenTarg (or raw NTLMSSP) with an AUTHENTICATE_MESSAGE.
fn security_blob(s: &mut Session, data: &[u8]) {
    if data.len() >= 8 && &data[..8] == b"NTLMSSP\0" {
        ntlm::decode(s, data);
        return;
    }
    let t = get_tlv(&mut Bsb::new(data));
    let Some(v) = t.value.filter(|_| t.tag == 1) else { return };
    let t = get_tlv(&mut Bsb::new(v));
    let Some(v) = t.value.filter(|_| t.tag == 16) else { return };
    let mut sb = Bsb::new(v);
    let mut t = get_tlv(&mut sb);
    if crate::config::arkime7() {
        // dev7: negTokenResp may start with [0] negState and [1] supportedMech before the [2] responseToken
        while t.value.is_some() && t.tag != 2 && sb.remaining() > 0 {
            t = get_tlv(&mut sb);
        }
    }
    let Some(v) = t.value.filter(|_| t.tag == 2) else { return };
    let t = get_tlv(&mut Bsb::new(v));
    let Some(value) = t.value else { return };
    if t.tag != 4 || value.len() < 7 || &value[..7] != b"NTLMSSP" {
        return;
    }
    ntlm::decode(s, value);

    let mut b = Bsb::new(value);
    b.skip(8);
    let typ = b.u32le().unwrap_or(0);
    if typ != 3 {
        return;
    }
    let mut lens = [0usize; 6];
    let mut offs = [0usize; 6];
    for i in 0..6 {
        lens[i] = b.u16le().unwrap_or(0) as usize;
        b.skip(2);
        offs[i] = b.u32le().unwrap_or(0) as usize;
        if b.is_error() || offs[i] > b.size() || lens[i] > b.size() - offs[i] {
            s.add_tag("smb:bad-security-blob");
            return;
        }
    }
    let ff = f();
    for (i, fid) in [(2, ff.domain), (3, ff.user), (4, ff.host)] {
        if lens[i] != 0 {
            add_string(s, fid, &value[offs[i]..offs[i] + lens[i]], true);
        }
    }
}

/// `smb1_str_null_split`: NUL-terminated pieces (an unterminated tail is ignored).
fn null_split(buf: &[u8], max: usize) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, &c) in buf.iter().enumerate() {
        if out.len() >= max {
            break;
        }
        if c == 0 {
            out.push(&buf[start..i]);
            start = i + 1;
        }
    }
    out
}

/// `smb1_parse_osverdomain` / `smb1_parse_userdomainosver`
fn parse_strings(s: &mut Session, buf: &[u8], unicode: bool, fields: &[FieldId]) {
    let conv;
    let out: &[u8] = if unicode {
        match ucs2le_to_utf8(buf) {
            Some(o) => {
                conv = o;
                &conv
            }
            None => return,
        }
    } else {
        buf
    };
    for (piece, &fid) in null_split(out, fields.len()).into_iter().zip(fields) {
        if !piece.is_empty() {
            s.add_string(fid, piece);
        }
    }
}

impl Smb {
    /// `smb1_parse_negotiate_request`
    fn negotiate_request(&mut self, buf: &[u8]) {
        if self.dialects.len() >= MAX_SMB1_DIALECTS {
            return;
        }
        let mut b = Bsb::new(buf);
        while b.remaining() > 0 {
            b.skip(1);
            let start = b.work();
            while b.remaining() > 0 && b.work()[0] != 0 {
                b.skip(1);
            }
            if b.remaining() == 0 {
                break;
            }
            let n = start.len() - b.remaining();
            self.dialects.push(start[..n].to_vec());
            if self.dialects.len() >= MAX_SMB1_DIALECTS {
                break;
            }
            b.skip(1);
        }
    }

    /// `smb1_andx_next`
    fn andx_next(&mut self, bsb: &Bsb, remlen: &mut u32, which: usize) {
        let p = bsb.work();
        if *remlen < 5 || p.len() < 5 || p[0] < 2 {
            return;
        }
        let cmd = p[1];
        let offset = p[3] as u16 | ((p[4] as u16) << 8);
        let cur = self.andx_offset[which];
        if cmd == 0xff || offset <= cur || (offset - cur) as u32 > *remlen {
            return;
        }
        self.next_remlen[which] = *remlen - (offset - cur) as u32;
        self.next_state[which] = smb1_request_state(cmd);
        *remlen = (offset - cur) as u32;
        self.andx_offset[which] = offset;
    }

    /// `smb1_parse`: returns true when more data is needed.
    fn smb1_parse(&mut self, s: &mut Session, bsb: &mut Bsb, which: usize) -> bool {
        let start = bsb.position();
        let mut remlen = self.remlen[which];
        let unicode = self.flags2[which] & SMB1_FLAGS2_UNICODE != 0;
        let ff = f();
        match self.state[which] {
            SMB_SMBHEADER => {
                if bsb.remaining() < 32 {
                    return true;
                }
                bsb.skip(4);
                let cmd = bsb.u8().unwrap_or(0);
                bsb.skip(4);
                let flags = bsb.u8().unwrap_or(0);
                if let Some(v) = bsb.u16le() {
                    self.flags2[which] = v;
                }
                bsb.skip(20);
                self.andx_offset[which] = 32;
                self.state[which] = if flags & SMB1_FLAGS_REPLY == 0 {
                    smb1_request_state(cmd)
                } else if cmd == 0x72 {
                    SMB1_NEGOTIATE_RSP
                } else if cmd == 0x73 && crate::config::arkime7() {
                    SMB1_SETUP_ANDX
                } else {
                    SMB_SKIP
                };
            }
            SMB1_CREATE_ANDX | SMB1_OPEN_ANDX | SMB1_DELETE => {
                if (bsb.remaining() as u64) < remlen as u64 {
                    return true;
                }
                if self.state[which] != SMB1_DELETE {
                    self.andx_next(bsb, &mut remlen, which);
                }
                let mut m = bsb.sub(remlen as usize);
                remlen = 0;
                self.state[which] = SMB_NETBIOS;
                let wordcount = m.u8().unwrap_or(0) as usize;
                m.skip(wordcount * 2 + 3);
                if !m.is_error() {
                    add_string(s, ff.fname, m.work(), unicode);
                }
            }
            SMB1_TREE_CONNECT_ANDX => {
                if (bsb.remaining() as u64) < remlen as u64 {
                    return true;
                }
                self.andx_next(bsb, &mut remlen, which);
                let mut m = bsb.sub(remlen as usize);
                remlen = 0;
                self.state[which] = SMB_NETBIOS;
                m.skip(6);
                let passlength = m.u16().unwrap_or(0) as usize; // big-endian, as in C
                m.skip(2 + passlength);
                let offset = if m.position().is_multiple_of(2) { 2 } else { 1 };
                if !m.is_error() && offset <= m.remaining() {
                    add_string(s, ff.share, &m.work()[offset..], unicode);
                }
            }
            SMB1_SETUP_ANDX => {
                if (bsb.remaining() as u64) < remlen as u64 {
                    return true;
                }
                self.andx_next(bsb, &mut remlen, which);
                let mut m = bsb.sub(remlen as usize);
                remlen = 0;
                self.state[which] = SMB_NETBIOS;
                let wordcount = m.u8().unwrap_or(0);
                if wordcount == 12 {
                    m.skip(14);
                    let securitylen = m.u16le().unwrap_or(0) as usize;
                    m.skip(10);
                    if !m.is_error() && securitylen <= m.remaining() {
                        security_blob(s, &m.work()[..securitylen]);
                        m.skip(securitylen);
                        let offset = m.position() % 2;
                        m.skip(offset);
                        if !m.is_error() {
                            parse_strings(s, m.work(), unicode, &[ff.os, ff.ver, ff.domain]);
                        }
                    }
                } else if wordcount == 4 && crate::config::arkime7() {
                    // dev7: Session Setup AndX response with extended security:
                    // AndX(4) Action(2) SecurityBlobLength(2) ByteCount(2) blob
                    m.skip(6);
                    let securitylen = m.u16le().unwrap_or(0) as usize;
                    m.skip(2);
                    if !m.is_error() && securitylen <= m.remaining() {
                        security_blob(s, &m.work()[..securitylen]);
                    }
                } else if wordcount == 13 {
                    m.skip(14);
                    let ansipw = m.u16le().unwrap_or(0) as usize;
                    let upw = m.u16le().unwrap_or(0) as usize;
                    m.skip(10 + ansipw + upw);
                    let offset = m.position() % 2;
                    m.skip(offset);
                    if !m.is_error() {
                        parse_strings(s, m.work(), unicode, &[ff.user, ff.domain, ff.os, ff.ver]);
                    }
                }
            }
            SMB1_ANDX_SKIP => {
                if remlen >= 5 && bsb.remaining() < 5 {
                    return true;
                }
                self.andx_next(bsb, &mut remlen, which);
                self.state[which] = SMB_SKIP;
            }
            SMB1_NEGOTIATE_REQ => {
                if (bsb.remaining() as u64) < remlen as u64 {
                    return true;
                }
                let mut m = bsb.sub(remlen as usize);
                remlen = 0;
                self.state[which] = SMB_NETBIOS;
                m.skip(1);
                let bytecount = m.u16le().unwrap_or(0);
                if bytecount > 0 && !m.is_error() {
                    self.negotiate_request(m.work());
                }
            }
            SMB1_NEGOTIATE_RSP => {
                if (bsb.remaining() as u64) < remlen as u64 {
                    return true;
                }
                let mut m = bsb.sub(remlen as usize);
                remlen = 0;
                self.state[which] = SMB_NETBIOS;
                let wordcount = m.u8().unwrap_or(0);
                if wordcount >= 13
                    && let Some(d) = m.u16le()
                    && (d as usize) < self.dialects.len()
                {
                    let v = self.dialects[d as usize].clone();
                    s.add_string(ff.dialect, &v);
                }
            }
            _ => {}
        }
        // smb_remlen_consume
        let consumed = (bsb.position() - start) as u32;
        remlen = remlen.saturating_sub(consumed);
        self.remlen[which] = remlen;
        false
    }

    /// `smb2_parse`: returns true when more data is needed.
    fn smb2_parse(&mut self, s: &mut Session, bsb: &mut Bsb, which: usize) -> bool {
        let start = bsb.position();
        let ff = f();
        let remlen = self.remlen[which];
        match self.state[which] {
            SMB_SMBHEADER => {
                if bsb.remaining() < 64 {
                    return true;
                }
                if remlen < 64 {
                    self.state[which] = SMB_SKIP;
                    return false;
                }
                bsb.skip(12);
                let cmd = bsb.u16le().unwrap_or(0);
                bsb.skip(2);
                let flags = bsb.u32le().unwrap_or(0) as u16;
                let next_command = bsb.u32le().unwrap_or(0);
                bsb.skip(40);
                self.state[which] = if flags & SMB2_FLAGS_SERVER_TO_REDIR == 0 {
                    match cmd {
                        0x01 if crate::config::arkime7() => SMB2_SESSION_SETUP,
                        0x03 => SMB2_TREE_CONNECT,
                        0x05 => SMB2_CREATE,
                        _ => SMB_SKIP,
                    }
                } else if cmd == 0 {
                    SMB2_NEGOTIATE
                } else if cmd == 1 && crate::config::arkime7() {
                    SMB2_SESSION_SETUP
                } else {
                    SMB_SKIP
                };
                let consumed = (bsb.position() - start) as u32;
                let mut remlen = remlen.saturating_sub(consumed);
                if next_command >= 64 && next_command - 64 <= remlen {
                    self.next_remlen[which] = remlen - (next_command - 64);
                    self.next_state[which] = SMB_SMBHEADER;
                    remlen = next_command - 64;
                }
                self.remlen[which] = remlen;
            }
            SMB2_SESSION_SETUP => {
                // Request: StructureSize(2)=25 Flags(1) SecurityMode(1) Capabilities(4) Channel(4) SecurityBufferOffset(2) SecurityBufferLength(2)
                // Response: StructureSize(2)=9 SessionFlags(2) SecurityBufferOffset(2) SecurityBufferLength(2)
                // the offset is from the start of the 64 byte SMB2 header
                if (bsb.remaining() as u64) < remlen as u64 {
                    return true;
                }
                let body = bsb.sub(remlen as usize);
                self.remlen[which] = 0;
                self.state[which] = SMB_NETBIOS;
                let mut m = body;
                let ss = m.u16le().unwrap_or(0);
                match ss {
                    25 => m.skip(10),
                    9 => m.skip(2),
                    _ => return false,
                }
                let off = m.u16le().unwrap_or(0) as usize;
                let slen = m.u16le().unwrap_or(0) as usize;
                if m.is_error() || off < 64 || slen == 0 {
                    return false;
                }
                let mut m = body;
                m.skip(off - 64);
                if !m.is_error() && m.remaining() >= slen {
                    security_blob(s, &m.work()[..slen]);
                }
            }
            SMB2_NEGOTIATE | SMB2_TREE_CONNECT | SMB2_CREATE => {
                if (bsb.remaining() as u64) < remlen as u64 {
                    return true;
                }
                let mut m = bsb.sub(remlen as usize);
                self.remlen[which] = 0;
                let st = self.state[which];
                self.state[which] = SMB_NETBIOS;
                match st {
                    SMB2_NEGOTIATE => {
                        m.skip(4);
                        if let Some(d) = m.u16le()
                            && d != 0
                            && d != 0x02FF
                        {
                            let v = format!("SMB {}.{}.{}", (d >> 8) & 0xf, (d >> 4) & 0xf, d & 0xf);
                            s.add_str(ff.dialect, &v);
                        }
                    }
                    SMB2_TREE_CONNECT => {
                        m.skip(4);
                        let off = m.u16le().unwrap_or(0) as usize;
                        let plen = m.u16le().unwrap_or(0) as usize;
                        if !m.is_error() && off >= 64 + 8 {
                            m.skip(off - (64 + 8));
                            if !m.is_error() && plen <= m.remaining() {
                                add_string(s, ff.share, &m.work()[..plen], true);
                            }
                        }
                    }
                    _ => {
                        m.skip(44);
                        let off = m.u16le().unwrap_or(0) as usize;
                        let nlen = m.u16le().unwrap_or(0) as usize;
                        if !m.is_error() && off >= 64 + 48 {
                            m.skip(off - (64 + 48));
                            if !m.is_error()
                                && nlen <= m.remaining()
                                && let Some(out) = ucs2le_to_utf8(&m.work()[..nlen])
                            {
                                s.add_string(ff.fname, &out);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        false
    }

    /// Run the state machine over `bsb` until it needs more data.
    fn run(&mut self, s: &mut Session, bsb: &mut Bsb, which: usize) {
        let mut done = false;
        while !done && bsb.remaining() > 0 {
            match self.state[which] {
                SMB_NETBIOS => {
                    if bsb.remaining() < 5 {
                        done = true;
                    } else {
                        let nb_type = bsb.u8().unwrap_or(0);
                        self.remlen[which] = bsb.u24().unwrap_or(0);
                        if nb_type != 0 || self.remlen[which] < 32 {
                            self.state[which] = SMB_SKIP;
                        } else {
                            self.version[which] = bsb.work().first().copied().unwrap_or(0);
                            self.state[which] = SMB_SMBHEADER;
                        }
                    }
                }
                SMB_SKIP => {
                    let r = bsb.remaining();
                    if (r as u64) < self.remlen[which] as u64 {
                        self.remlen[which] -= r as u32;
                        bsb.skip(r);
                    } else {
                        bsb.skip(self.remlen[which] as usize);
                        self.remlen[which] = 0;
                        self.state[which] = SMB_NETBIOS;
                    }
                }
                _ => {
                    done = if self.version[which] == 0xff {
                        self.smb1_parse(s, bsb, which)
                    } else {
                        self.smb2_parse(s, bsb, which)
                    };
                }
            }
            if self.state[which] == SMB_NETBIOS && self.next_remlen[which] != 0 {
                self.remlen[which] = self.next_remlen[which];
                self.state[which] = self.next_state[which];
                self.next_remlen[which] = 0;
            }
        }
    }
}

fn smb1_request_state(cmd: u8) -> u8 {
    match cmd {
        0x06 => SMB1_DELETE,
        0x2d => SMB1_OPEN_ANDX,
        0x72 => SMB1_NEGOTIATE_REQ,
        0x73 => SMB1_SETUP_ANDX,
        0x75 => SMB1_TREE_CONNECT_ANDX,
        0xa2 => SMB1_CREATE_ANDX,
        0x24 | 0x2e | 0x2f | 0x74 => SMB1_ANDX_SKIP,
        _ => SMB_SKIP,
    }
}

impl Parser for Smb {
    /// `smb_parser`
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        let mut data = data;
        while !data.is_empty() {
            let work: Vec<u8>;
            let buffered = !self.buf[which].is_empty();
            let slice: &[u8] = if !buffered {
                let d = data;
                data = &[];
                d
            } else {
                let n = data.len().min(MAX_SMB_BUFFER - self.buf[which].len());
                let mut w = std::mem::take(&mut self.buf[which]);
                w.extend_from_slice(&data[..n]);
                data = &data[n..];
                work = w;
                &work
            };
            let before = slice.len();
            let mut bsb = Bsb::new(slice);

            let st = self.state[which];
            if st != SMB_SKIP && st != SMB1_ANDX_SKIP && self.remlen[which] as usize > MAX_SMB_BUFFER {
                return ParserRc::Unregister;
            }

            self.run(s, &mut bsb, which);

            if bsb.is_error() {
                return ParserRc::Unregister;
            }
            let rest = bsb.work();
            if rest.len() > MAX_SMB_BUFFER {
                return ParserRc::Unregister;
            }
            // A full buffer that made no progress would loop forever in C; give up instead.
            if buffered && before == MAX_SMB_BUFFER && rest.len() == before && !data.is_empty() {
                return ParserRc::Unregister;
            }
            self.buf[which] = rest.to_vec();
        }
        ParserRc::Continue
    }
}

/// `smb_register`
fn register(s: &mut Session) {
    if s.has_protocol("smb") {
        return;
    }
    s.add_protocol("smb");
    s.register_parser("smb", Box::new(Smb::default()));
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 5 || (d[4] != 0xff && d[4] != 0xfe) {
        return;
    }
    register(s);
}

/// NetBIOS session request (SMB over TCP/139 starts with it)
fn nbss_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 72 || d[4] != 0x20 {
        return;
    }
    register(s);
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Smb>();
    let r = &mut *c.fields;
    let share = r.define("smb", "termfield", "smb.share", "Share", "smb.share", "SMB shares connected to", StrHash, CNT);
    let fname = r.define("smb", "termfield", "smb.fn", "Filename", "smb.filename", "SMB files opened, created, deleted", StrHash, CNT);
    let os = r.define("smb", "termfield", "smb.os", "OS", "smb.os", "SMB OS information", StrHash, CNT);
    let domain = r.define("smb", "termfield", "smb.domain", "Domain", "smb.domain", "SMB domain", StrHash, CNT);
    let ver = r.define("smb", "termfield", "smb.ver", "Version", "smb.version", "SMB Version information", StrHash, CNT);
    let dialect = r.define("smb", "termfield", "smb.dialect", "Dialect", "smb.dialect", "SMB Dialect information", Str, 0);
    let user = r.define("smb", "termfield", "smb.user", "User", "smb.user", "SMB User", StrHash, CNT);
    let host = r.define("smb", "termfield", "host.smb", "SMB Host", "smb.host", "SMB Host name", StrHash, CNT);
    r.define("smb", "lotextfield", "host.smb.tokens", "Hostname Tokens", "smb.hostTokens", "SMB Host Tokens", StrHash, FAKE);
    let _ = FIELDS.set(F { domain, user, host, os, ver, fname, share, dialect });

    c.tcp("smb", "", 5, b"SMB", classify);
    c.tcp("smb", "", 0, b"\x81\x00", nbss_classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("smb-smbclient", &["\"smb\":{", "\"dialect\":\"NT LANMAN 1.0\""]);
        testutil::assert_pcap("smb-smb1-ascii", &["\"ntlm\":{", "THEHOSTNAMEHEREX"]);
    }

    #[test]
    fn smb2_tree_connect_and_fuzz() {
        // NetBIOS + SMB2 header (TREE_CONNECT request) + body with share path
        let share: Vec<u8> = "\\\\srv\\c$".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let mut msg = vec![0xfe, b'S', b'M', b'B'];
        msg.extend_from_slice(&[64, 0, 0, 0, 0, 0, 0, 0]);
        msg.extend_from_slice(&3u16.to_le_bytes()); // cmd
        msg.extend_from_slice(&[0, 0]);
        msg.extend_from_slice(&0u32.to_le_bytes()); // flags
        msg.extend_from_slice(&0u32.to_le_bytes()); // next
        msg.resize(64, 0);
        msg.extend_from_slice(&[9, 0, 0, 0]);
        msg.extend_from_slice(&72u16.to_le_bytes());
        msg.extend_from_slice(&(share.len() as u16).to_le_bytes());
        msg.extend_from_slice(&share);
        let mut pkt = vec![0, 0, 0, msg.len() as u8];
        pkt.extend_from_slice(&msg);

        let mut s = testutil::session();
        classify(&mut s, &pkt, 0, "");
        assert!(s.has_protocol("smb"));
        // deliver in two pieces to exercise buffering
        s.process_data(&pkt[..30], 0);
        s.process_data(&pkt[30..], 0);
        assert!(s.has_string(f().share, b"\\\\srv\\c$"));

        testutil::fuzz_seed(&pkt, |s, d| {
            classify(s, d, 0, "");
            nbss_classify(s, d, 0, "");
            let mut p = Smb::default();
            p.parse(s, d, 0);
            p.parse(s, d, 1);
            security_blob(s, d);
        });
    }
}
