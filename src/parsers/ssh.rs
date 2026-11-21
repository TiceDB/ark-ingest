//! SSH (parsers/ssh.c): version banner, HASSH / HASSH server, host key, reverse-shell heuristic.
//! The "ssh_counting200" named function has no open source provider, so packet length counting is not kept.

use std::sync::OnceLock;

use base64::Engine as _;
use md5::{Digest, Md5};

use super::util::asn1::Bsb;
use super::util::bsb::{hex_lower, BsbOut};
use super::{Parser, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

const MAX_SSH_BUFFER: usize = 8192 + 4;

struct F {
    ver: FieldId,
    key: FieldId,
    hassh: FieldId,
    hassh_server: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

fn f() -> &'static F {
    FIELDS.get().expect("ssh fields")
}

/// BSB_EXPORT_ptr of an import result (`value` NULL with a non-zero length is an error).
fn export(h: &mut BsbOut, v: Option<&[u8]>, len: u32) {
    match v {
        Some(v) => h.ptr(v),
        None if len == 0 => {}
        None => h.set_error(),
    }
}

/// ssh_parse_keyinit: HASSH (client, `is_dst == 0`) or HASSH server over the KEXINIT name lists.
fn parse_keyinit(s: &mut Session, data: &[u8], is_dst: bool) {
    let mut b = Bsb::new(data);
    let mut h = BsbOut::new(30000);
    let mut len: u32 = 0;
    b.skip(16);

    len = b.u32().unwrap_or(len);
    let v = b.ptr(len as usize);
    export(&mut h, v, len);
    h.u8(b';');

    len = b.u32().unwrap_or(len);
    b.skip(len as usize);

    // enc c2s, enc s2c, mac c2s, mac s2c, comp c2s, comp s2c
    for i in 0..6 {
        len = b.u32().unwrap_or(len);
        let v = b.ptr(len as usize);
        if b.is_error() {
            return;
        }
        let mine = if i % 2 == 0 { !is_dst } else { is_dst };
        if mine {
            export(&mut h, v, len);
            if i < 4 {
                h.u8(b';');
            }
        }
    }
    if b.not_error() && h.not_error() {
        let md5 = hex_lower(&Md5::digest(h.data()));
        let f = f();
        s.add_str(if is_dst { f.hassh_server } else { f.hassh }, &md5);
    }
}

#[derive(Clone)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Ssh {
    buf: [Vec<u8>; 2],
    packets: [u16; 2],
    counts: [[u16; 2]; 2],
    done: bool,
    done_rs: bool,
}

impl Parser for Ssh {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let remaining = data.len();
        self.packets[which] = self.packets[which].wrapping_add(1);

        // packets 6-16: more 50-99 byte packets than <50 in both directions looks like a reverse shell
        if !self.done_rs && self.packets[which] > 5 {
            if remaining < 50 {
                self.counts[which][0] = self.counts[which][0].wrapping_add(1);
            } else if remaining < 100 {
                self.counts[which][1] = self.counts[which][1].wrapping_add(1);
            }
            if self.packets[which] > 15 {
                if self.counts[0][1] > self.counts[0][0] && self.counts[1][1] > self.counts[1][0] {
                    s.add_tag("ssh-reverse-shell");
                }
                self.done_rs = true;
                return ParserRc::Continue;
            }
        }

        if self.done {
            return ParserRc::Continue;
        }

        if remaining > 3 && &data[..3] == b"SSH" {
            if let Some(p) = memchr::memchr(0x0a, &data[3..]) {
                let mut n = p + 3;
                if data[n - 1] == 0x0d {
                    n -= 1;
                }
                s.add_string_lower(f().ver, &data[..n]);
            }
            return ParserRc::Continue;
        }

        let buf = &mut self.buf[which];
        let n = remaining.min(MAX_SSH_BUFFER - buf.len());
        buf.extend_from_slice(&data[..n]);

        while self.buf[which].len() > 6 {
            let buf = &self.buf[which];
            let mut b = Bsb::new(buf);
            let ssh_len = b.u32().unwrap_or(0) as usize;
            if !(2..=MAX_SSH_BUFFER - 4).contains(&ssh_len) {
                self.done = true;
                return ParserRc::Continue;
            }
            if ssh_len > b.remaining() {
                return ParserRc::Continue;
            }
            b.skip(1); // padding length
            let code = b.u8().unwrap_or(0);
            if code == 20 {
                parse_keyinit(s, &b.work()[..ssh_len - 2], which == 1);
            } else if code == 33 {
                self.done = true;
                let key_len = b.u32().unwrap_or(0) as usize;
                if b.not_error() && ssh_len >= 6 && key_len <= ssh_len - 6 {
                    let k = base64::engine::general_purpose::STANDARD.encode(&b.work()[..key_len]);
                    s.add_str(f().key, &k);
                }
                break;
            }
            self.buf[which].drain(..4 + ssh_len);
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, _d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("ssh") {
        return;
    }
    s.add_protocol("ssh");
    s.register_parser(
        "ssh",
        Box::new(Ssh { buf: [Vec::new(), Vec::new()], packets: [0; 2], counts: [[0; 2]; 2], done: false, done_rs: false }),
    );
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ssh>();
    let r = &mut *c.fields;
    let h = FieldType::StrHash;
    let cnt = flags::CNT;
    let ver = r.define("ssh", "lotermfield", "ssh.ver", "Version", "ssh.version", "SSH Software Version", h, cnt);
    let key = r.define("ssh", "termfield", "ssh.key", "Key", "ssh.key", "SSH Key", h, cnt);
    let hassh = r.define("ssh", "lotermfield", "ssh.hassh", "HASSH", "ssh.hassh", "SSH HASSH field", h, cnt);
    let hassh_server = r.define("ssh", "lotermfield", "ssh.hasshServer", "HASSH Server", "ssh.hasshServer", "SSH HASSH Server field", h, cnt);
    let _ = FIELDS.set(F { ver, key, hassh, hassh_server });
    c.tcp("ssh", "", 0, b"SSH", classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    fn namelist(v: &mut Vec<u8>, s: &str) {
        v.extend_from_slice(&(s.len() as u32).to_be_bytes());
        v.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn hassh_and_version() {
        let mut s = testutil::session_proto(6);
        let mut p = Ssh { buf: [Vec::new(), Vec::new()], packets: [0; 2], counts: [[0; 2]; 2], done: false, done_rs: false };
        p.parse(&mut s, b"SSH-2.0-OpenSSH_7.4\r\n", 0);
        assert_eq!(testutil::strs(&s, "ssh.ver"), vec!["ssh-2.0-openssh_7.4"]);
        let mut body = vec![20u8];
        body.extend_from_slice(&[0u8; 16]);
        for l in ["kex1,kex2", "hostkey", "aes1", "aes2", "mac1", "mac2", "none", "zlib", "", ""] {
            namelist(&mut body, l);
        }
        body.extend_from_slice(&[0, 0, 0, 0, 0]);
        let mut pkt = ((body.len() + 1) as u32).to_be_bytes().to_vec();
        pkt.push(0);
        pkt.extend_from_slice(&body);
        p.parse(&mut s, &pkt, 0);
        let want = hex_lower(&Md5::digest(b"kex1,kex2;aes1;mac1;none"));
        assert_eq!(testutil::strs(&s, "ssh.hassh"), vec![want]);
    }

    #[test]
    fn random_no_panic() {
        let mut seed = 77u64;
        for i in 0..500usize {
            let mut s = testutil::session_proto(6);
            let mut p = Ssh { buf: [Vec::new(), Vec::new()], packets: [0; 2], counts: [[0; 2]; 2], done: false, done_rs: false };
            for j in 0..20 {
                let mut d = testutil::rand_bytes(&mut seed, (i * 7 + j * 13) % 300);
                if d.len() > 6 && j % 3 == 0 {
                    d[0] = 0;
                    d[1] = 0;
                    d[5] = if j % 2 == 0 { 20 } else { 33 };
                }
                p.parse(&mut s, &d, j & 1);
                parse_keyinit(&mut s, &d, j & 1 == 1);
            }
        }
    }

    #[test]
    fn corpus_ssh() {
        crate::parsers::util::testutil::assert_pcap(
            "ssh2",
            &["\"hassh\":[\"21b457a327ce7a2d4fce5ef2c42400bd\"]", "\"hasshServer\":[\"f430cd6761697a6a658ee1d45ed22e49\"]"],
        );
    }
}
