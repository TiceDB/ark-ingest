//! SOCKS4/4a/5 parser (capture/parsers/socks.c).

use std::sync::OnceLock;

use super::{classify_tcp, ParserInit, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

struct F {
    ip: FieldId,
    port: FieldId,
    user: FieldId,
    host: FieldId,
    /// Arkime 7 (dev7 socks.c): version, reply status, bound address (None in the Arkime 6 profile).
    v7: Option<F7>,
}

struct F7 {
    version: FieldId,
    status: FieldId,
    bound_ip: FieldId,
    bound_port: FieldId,
}

const SOCKS5_STATUS: [&str; 9] = [
    "succeeded",
    "failure",
    "not-allowed",
    "network-unreachable",
    "host-unreachable",
    "refused",
    "ttl-expired",
    "command-not-supported",
    "address-type-not-supported",
];
static ST: OnceLock<F> = OnceLock::new();

const S4_REPLY: u8 = 0;
const S4_DATA: u8 = 1;

const S5_VER_REQUEST: u8 = 1;
const S5_VER_REPLY: u8 = 2;
const S5_USER_REQUEST: u8 = 3;
const S5_USER_REPLY: u8 = 4;
const S5_CONN_REQUEST: u8 = 5;
const S5_CONN_REPLY: u8 = 6;
const S5_CONN_DATA: u8 = 7;

#[derive(Clone, Default)]
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Socks {
    user: Option<Vec<u8>>,
    host: Option<Vec<u8>>,
    ip: [u8; 4],
    port: u16,
    which: usize,
    state4: u8,
    state5: [u8; 2],
    v5: bool,
}

impl Socks {
    fn parse4(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let f = ST.get().unwrap();
        match self.state4 {
            S4_REPLY => {
                if which == self.which {
                    return ParserRc::Continue;
                }
                if data.len() >= 8 && data[0] == 0 && (0x5a..=0x5d).contains(&data[1]) {
                    if self.ip != [0; 4] {
                        s.add_ip4(f.ip, self.ip);
                    }
                    s.add_int(f.port, self.port as i32);
                    s.add_protocol("socks");
                    if let Some(v) = &f.v7 {
                        s.add_int(v.version, 4);
                        s.add_str(v.status, ["granted", "rejected", "no-identd", "identd-mismatch"][(data[1] - 0x5a) as usize]);
                        // DSTIP/DSTPORT in the reply are the bound address when the server fills them in
                        if data[4..8] != [0; 4] {
                            s.add_ip4(v.bound_ip, [data[4], data[5], data[6], data[7]]);
                        }
                        if data[2] != 0 || data[3] != 0 {
                            s.add_int(v.bound_port, u16::from_be_bytes([data[2], data[3]]) as i32);
                        }
                    }
                    if let Some(u) = self.user.take() {
                        s.add_string(f.user, &u);
                    }
                    if let Some(h) = self.host.take() {
                        s.add_string(f.host, &h);
                    }
                    classify_tcp(s, &data[8..], which);
                    self.state4 = S4_DATA;
                    return ParserRc::Consumed(8);
                }
            }
            _ => {
                classify_tcp(s, data, which);
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }

    fn parse5(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let f = ST.get().unwrap();
        let rem = data.len();
        match self.state5[which] {
            S5_VER_REQUEST => {
                if rem < 3 {
                    return ParserRc::Unregister;
                }
                self.state5[which] = if data[2] == 0 { S5_CONN_REQUEST } else { S5_USER_REQUEST };
                self.state5[(which + 1) % 2] = S5_VER_REPLY;
            }
            S5_VER_REPLY => {
                if rem < 2 || data[0] != 5 || data[1] > 2 {
                    return ParserRc::Unregister;
                }
                s.add_protocol("socks");
                if self.state5[self.which] == S5_CONN_DATA {
                    self.state5[which] = S5_CONN_REPLY;
                } else if data[1] == 0 {
                    self.state5[self.which] = S5_CONN_REQUEST;
                    self.state5[which] = S5_CONN_REPLY;
                } else if data[1] == 2 {
                    self.state5[self.which] = S5_USER_REQUEST;
                    self.state5[which] = S5_USER_REPLY;
                } else {
                    // unregister but still report the 2 consumed bytes
                    s.replace_current_parser(None);
                }
                return ParserRc::Consumed(2);
            }
            S5_USER_REQUEST => {
                let ulen = data.get(1).copied().unwrap_or(0) as usize;
                if rem < 2 || data[0] != 1 || 3 + ulen > rem || 2 + ulen + 1 + data[ulen + 2] as usize > rem {
                    return ParserRc::Unregister;
                }
                s.add_string(f.user, &data[2..2 + ulen]);
                s.add_tag("socks:password");
                self.state5[which] = S5_CONN_REQUEST;
                return ParserRc::Consumed(2 + ulen + 1 + data[ulen + 2] as usize);
            }
            S5_USER_REPLY => {
                if rem < 2 || data[0] != 1 {
                    return ParserRc::Unregister;
                }
                if data[1] != 0 {
                    s.add_tag("socks:auth-failed");
                    return ParserRc::Unregister;
                }
                self.state5[which] = S5_CONN_REPLY;
                return ParserRc::Consumed(2);
            }
            S5_CONN_REQUEST => {
                if rem < 6 || data[0] != 5 || data[1] != 1 || data[2] != 0 {
                    return ParserRc::Unregister;
                }
                self.state5[which] = S5_CONN_DATA;
                let consumed = match data[3] {
                    1 => {
                        if rem < 10 {
                            return ParserRc::Unregister;
                        }
                        self.port = u16::from_be_bytes([data[8], data[9]]);
                        self.ip = [data[4], data[5], data[6], data[7]];
                        s.add_ip4(f.ip, self.ip);
                        s.add_int(f.port, self.port as i32);
                        10
                    }
                    3 => {
                        let hl = data[4] as usize;
                        if rem < hl + 7 {
                            return ParserRc::Unregister;
                        }
                        self.port = u16::from_be_bytes([data[5 + hl], data[6 + hl]]);
                        s.add_string_lower(f.host, &data[5..5 + hl]);
                        s.add_int(f.port, self.port as i32);
                        4 + 1 + hl + 2
                    }
                    4 => {
                        if rem < 22 {
                            return ParserRc::Unregister;
                        }
                        if f.v7.is_some() {
                            self.port = u16::from_be_bytes([data[20], data[21]]);
                            let mut a = [0u8; 16];
                            a.copy_from_slice(&data[4..20]);
                            s.add_ip6(f.ip, a);
                            s.add_int(f.port, self.port as i32);
                        }
                        22
                    }
                    _ => return ParserRc::Continue,
                };
                classify_tcp(s, &data[consumed..], which);
                return ParserRc::Consumed(consumed);
            }
            S5_CONN_REPLY => {
                if rem < 6 || data[0] != 5 || data[2] != 0 {
                    return ParserRc::Unregister;
                }
                if let Some(v) = &f.v7 {
                    s.add_int(v.version, 5);
                    if let Some(st) = SOCKS5_STATUS.get(data[1] as usize) {
                        s.add_str(v.status, st);
                    }
                }
                if data[1] != 0 {
                    s.add_tag("socks:connect-failed");
                    return ParserRc::Unregister;
                }
                self.state5[which] = S5_CONN_DATA;
                let consumed = match data[3] {
                    1 => 10,
                    3 => 4 + 1 + data[4] as usize + 2,
                    4 => 22,
                    _ => return ParserRc::Continue,
                };
                if rem < consumed {
                    return ParserRc::Unregister;
                }
                if let Some(v) = &f.v7 {
                    if data[3] == 1 {
                        s.add_ip4(v.bound_ip, [data[4], data[5], data[6], data[7]]);
                    } else if data[3] == 4 {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(&data[4..20]);
                        s.add_ip6(v.bound_ip, a);
                    }
                    s.add_int(v.bound_port, u16::from_be_bytes([data[consumed - 2], data[consumed - 1]]) as i32);
                }
                classify_tcp(s, &data[consumed..], which);
                return ParserRc::Consumed(consumed);
            }
            S5_CONN_DATA => {
                classify_tcp(s, data, which);
                return ParserRc::Unregister;
            }
            _ => return ParserRc::Unregister,
        }
        ParserRc::Continue
    }
}

impl super::Parser for Socks {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        if self.v5 { self.parse5(s, data, which) } else { self.parse4(s, data, which) }
    }
}

fn classify4(s: &mut Session, data: &[u8], which: usize, _uw: &'static str) {
    let len = data.len();
    if len < 8 || data[len - 1] != 0 {
        return;
    }
    let mut k = Socks { which, port: u16::from_be_bytes([data[2], data[3]]), ..Default::default() };
    if !(data[4] == 0 && data[5] == 0 && data[6] == 0 && data[7] != 0) {
        k.ip = [data[4], data[5], data[6], data[7]];
    }
    let mut i = 8;
    while i < len && data[i] != 0 {
        i += 1;
    }
    if i > 8 && i != len {
        k.user = Some(data[8..i].to_vec());
    }
    if k.ip == [0; 4] {
        i += 1;
        let start = i;
        while i < len && data[i] != 0 {
            i += 1;
        }
        if i > start && i != len {
            k.host = Some(data[start..i].to_ascii_lowercase());
        }
    }
    s.register_parser("socks4", Box::new(k));
}

fn classify5(s: &mut Session, data: &[u8], which: usize, _uw: &'static str) {
    let len = data.len();
    if len >= 3 && data[1] >= 1 && data[1] as usize == len - 2 && data[2] <= 3 {
        let mut k = Socks { which, v5: true, ..Default::default() };
        k.state5[which & 1] = S5_VER_REQUEST;
        s.register_parser("socks5", Box::new(k));
    }
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Socks>();
    let fl = &mut *c.fields;
    let ip = fl.define("socks", "ip", "ip.socks", "IP", "socks.ip", "SOCKS destination IP", Ip, IPPRE);
    let host = fl.define("socks", "lotermfield", "host.socks", "Socks Hostname", "socks.host", "SOCKS destination host", Str, 0);
    fl.define("socks", "lotextfield", "host.socks.tokens", "Hostname Tokens", "socks.hostTokens", "SOCKS Hostname Tokens", Str, FAKE);
    let port = fl.define("socks", "integer", "port.socks", "Port", "socks.port", "SOCKS destination port", Int, 0);
    let user = fl.define("socks", "termfield", "socks.user", "User", "socks.user", "SOCKS authenticated user", Str, 0);
    let v7 = c.cfg.arkime7.then(|| {
        let cat = |c: &str| vec![("category".to_string(), c.to_string())];
        F7 {
            version: c.fields.define("socks", "integer", "socks.version", "Version", "socks.version", "SOCKS protocol version", IntGHash, CNT),
            status: c.fields.define("socks", "termfield", "socks.status", "Status", "socks.status", "SOCKS server reply status", StrHash, CNT),
            bound_ip: c.fields.define_ex("socks", "ip", "socks.bound.ip", "Bound IP", "socks.boundIp", "SOCKS server bound address from the reply", IpGHash, CNT, cat("ip")),
            bound_port: c.fields.define_ex(
                "socks",
                "integer",
                "socks.bound.port",
                "Bound Port",
                "socks.boundPort",
                "SOCKS server bound port from the reply",
                IntGHash,
                CNT,
                cat("port"),
            ),
        }
    });
    c.tcp("socks5", "", 0, b"\x05", classify5);
    c.tcp("socks4", "", 0, b"\x04\x02", classify4);
    c.tcp("socks4", "", 0, b"\x04\x01", classify4);
    let _ = ST.set(F { ip, port, user, host, v7 });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil::{assert_pcap, fuzz, session};

    #[test]
    fn socks5_domain() {
        let mut s = session();
        let hello = [5u8, 1, 0];
        classify5(&mut s, &hello, 0, "");
        s.process_data(&hello, 0);
        s.process_data(&[5, 0], 1);
        let mut req = vec![5u8, 1, 0, 3, 7];
        req.extend_from_slice(b"Ex.Com1");
        req.extend_from_slice(&[0, 80]);
        s.process_data(&req, 0);
        let f = ST.get().unwrap();
        assert!(s.has_protocol("socks"));
        assert!(s.has_string(f.host, b"ex.com1"));
    }

    #[test]
    fn socks4a() {
        let mut s = session();
        let req = b"\x04\x01\x00\x50\x00\x00\x00\x01bob\x00host.EXAMPLE\x00";
        classify4(&mut s, req, 0, "");
        s.process_data(req, 0);
        s.process_data(b"\x00\x5a\x00\x00\x00\x00\x00\x00", 1);
        let f = ST.get().unwrap();
        assert!(s.has_string(f.user, b"bob"));
        assert!(s.has_string(f.host, b"host.example"));
    }

    #[test]
    fn corpus() {
        assert_pcap("socks5-http-302", &["\"socks\":{\"host\":\"www.google.com\",\"port\":80}"]);
    }

    #[test]
    fn robustness() {
        fuzz(|s, d| {
            classify4(s, d, 0, "");
            classify5(s, d, 0, "");
            s.process_data(d, 0);
            s.process_data(d, 1);
            s.process_data(d, 0);
        });
    }
}
