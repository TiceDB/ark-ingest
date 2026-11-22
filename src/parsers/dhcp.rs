//! DHCP / DHCPv6 (parsers/dhcp.c). The packet-level enqueue lives in decode.rs; the session
//! callbacks here are invoked by the core mprotocol dispatch.

use std::sync::OnceLock;

use super::ParserInit;
use crate::field::{flags, FieldId, FieldType};
use crate::packet::Packet;
use crate::session::Session;

struct F {
    typ: FieldId,
    host: FieldId,
    mac: FieldId,
    oui: FieldId,
    id: FieldId,
    class_id: FieldId,
    request_ip: FieldId,
    yiaddr: FieldId,
    prl: FieldId,
    /// Arkime 7 (dev7 dhcp.c): server identifier, lease time, domain (None in the Arkime 6 profile).
    v7: Option<[FieldId; 3]>,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const NAMES_V6: [&str; 22] = [
    "", "SOLICIT", "ADVERTISE", "REQUEST", "CONFIRM", "RENEW", "REBIND", "REPLY", "RELEASE", "DECLINE", "RECONFIGURE",
    "INFORMATION_REQUEST", "RELAY_FORW", "RELAY_REPL", "LEASEQUERY", "LEASEQUERY_REPLY", "LEASEQUERY_DONE",
    "LEASEQUERY_DATA", "RECONFIGURE_REQUEST", "RECONFIGURE_REPLY", "DHCPV4_QUERY", "DHCPV4_RESPONSE",
];

const NAMES_V4: [&str; 19] = [
    "", "DISCOVER", "OFFER", "REQUEST", "DECLINE", "ACK", "NAK", "RELEASE", "INFORM", "FORCERENEW", "LEASEQUERY",
    "LEASEUNASSIGNED", "LEASEUNKNOWN", "LEASEACTIVE", "BULKLEASEQUERY", "LEASEQUERYDONE", "ACTIVELEASEQUERY",
    "LEASEQUERYSTATUS", "TLS",
];

fn f() -> &'static F {
    FIELDS.get().expect("dhcp fields")
}

/// Shared pre-process for dhcp/dhcpv6: ports, protocols, direction and databytes.
pub fn pre_process(s: &mut Session, p: &mut Packet, is_new: bool, v6: bool) {
    let u = p.m.payload_offset as usize - 8;
    let sport = p.be16(u);
    let dport = p.be16(u + 2);
    if is_new {
        s.port1 = sport;
        s.port2 = dport;
        s.add_protocol("udp");
        s.add_protocol(if v6 { "dhcpv6" } else { "dhcp" });
    }
    p.m.direction = if s.port1 == sport && s.port2 == dport { 0 } else { 1 };
    s.databytes[p.m.direction as usize] += p.m.payload_len as u64;
}

pub fn process_v6(s: &mut Session, p: &Packet) {
    let d = p.payload().to_vec();
    let len = d.len();
    if len < 4 || d[0] == 0 || d[0] as usize >= NAMES_V6.len() {
        return;
    }
    let f = f();
    s.add_str(f.typ, NAMES_V6[d[0] as usize]);
    let opt_off = if d[0] == 12 || d[0] == 13 {
        if len < 34 {
            return;
        }
        34
    } else {
        let id = ((d[1] as u32) << 16) | ((d[2] as u32) << 8) | d[3] as u32;
        s.add_str(f.id, &format!("{id:x}"));
        4
    };
    let mut o = opt_off;
    while len - o >= 4 {
        let code = u16::from_be_bytes([d[o], d[o + 1]]);
        let ol = u16::from_be_bytes([d[o + 2], d[o + 3]]) as usize;
        o += 4;
        if ol > len - o {
            break;
        }
        if code == 16 && ol > 0 {
            s.add_string(f.class_id, &d[o..o + ol]);
        }
        o += ol;
    }
}

pub fn process_v4(s: &mut Session, p: &Packet) {
    let d = p.payload().to_vec();
    let len = d.len();
    let f = f();
    if len < (if f.v7.is_some() { 244 } else { 256 }) {
        return;
    }
    if d[1] == 1 {
        s.add_mac_oui(f.mac, f.oui, &d[28..34]);
    }
    if d[16] != 0 || d[17] != 0 || d[18] != 0 || d[19] != 0 {
        s.add_ip4(f.yiaddr, [d[16], d[17], d[18], d[19]]);
    }
    let id = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
    s.add_str(f.id, &format!("{id:x}"));
    let mut o = 240usize;
    while len.saturating_sub(o) >= 2 {
        let t = d[o];
        o += 1;
        if t == 255 {
            break;
        }
        if t == 0 {
            continue;
        }
        let l = d[o] as usize;
        o += 1;
        if l > len - o {
            break;
        }
        if l == 0 {
            continue;
        }
        let v = &d[o..o + l];
        match t {
            12 => {
                if f.v7.is_some() {
                    // dev7 drops trailing NULs
                    let mut n = v.len();
                    while n > 0 && v[n - 1] == 0 {
                        n -= 1;
                    }
                    if n > 0 {
                        s.add_string_lower(f.host, &v[..n]);
                    }
                } else {
                    s.add_string_lower(f.host, v);
                }
            }
            15 if f.v7.is_some() => {
                let mut n = v.len();
                while n > 0 && v[n - 1] == 0 {
                    n -= 1;
                }
                if n > 0
                    && let Some(x) = f.v7
                {
                    s.add_string_lower(x[2], &v[..n]);
                }
            }
            51 if f.v7.is_some() => {
                if l == 4
                    && let Some(x) = f.v7
                {
                    s.add_int(x[1], u32::from_be_bytes([v[0], v[1], v[2], v[3]]).min(i32::MAX as u32) as i32);
                }
            }
            54 if f.v7.is_some() => {
                if l == 4
                    && let Some(x) = f.v7
                {
                    s.add_ip4(x[0], [v[0], v[1], v[2], v[3]]);
                }
            }
            53 => {
                if l == 1 && v[0] > 0 && (v[0] as usize) < NAMES_V4.len() {
                    s.add_str(f.typ, NAMES_V4[v[0] as usize]);
                }
            }
            60 => {
                s.add_string(f.class_id, v);
            }
            50 => {
                if l == 4 {
                    s.add_ip4(f.request_ip, [v[0], v[1], v[2], v[3]]);
                }
            }
            61 => {
                if l == 7 && v[0] == 1 {
                    s.add_mac_oui(f.mac, f.oui, &v[1..7]);
                }
            }
            55 => {
                if l <= 64 {
                    let prl: Vec<String> = v.iter().map(|x| x.to_string()).collect();
                    let st = prl.join(",");
                    if st.len() < 256 {
                        s.add_str(f.prl, &st);
                    }
                }
            }
            81 => {
                if l >= 3 && v[0] == 0 {
                    s.add_string_lower(f.host, &v[3..]);
                }
            }
            _ => {}
        }
        o += l;
    }
}

pub fn init(c: &mut ParserInit) {
    let r = &mut *c.fields;
    let fl = flags::CNT;
    let typ = r.define("dhcp", "uptermfield", "dhcp.type", "DHCP Type", "dhcp.type", "DHCP Type", FieldType::StrHash, fl);
    let host = r.define("dhcp", "lotermfield", "dhcp.host", "DHCP Host", "dhcp.host", "DHCP Host", FieldType::StrHash, fl);
    r.define("dhcp", "lotextfield", "dhcp.host.tokens", "Hostname Tokens", "dhcp.hostTokens", "", FieldType::StrHash, flags::FAKE);
    let mac = r.define("dhcp", "lotermfield", "dhcp.mac", "DHCP Client MAC", "dhcp.mac", "", FieldType::StrHash, fl);
    let oui = r.define("dhcp", "termfield", "dhcp.oui", "DHCP Client OUI", "dhcp.oui", "", FieldType::StrHash, fl);
    let id = r.define("dhcp", "lotermfield", "dhcp.id", "DHCP Transaction id", "dhcp.id", "", FieldType::StrHash, fl);
    let class_id = r.define("dhcp", "termfield", "dhcp.classId", "DHCP Vendor Class", "dhcp.classId", "", FieldType::StrHash, fl);
    let request_ip = r.define("dhcp", "ip", "dhcp.requestIp", "DHCP Request IP", "dhcp.requestIp", "", FieldType::IpGHash, fl);
    let yiaddr = r.define("dhcp", "ip", "dhcp.yiaddr", "DHCP Assigned IP", "dhcp.yiaddrIp", "", FieldType::IpGHash, fl);
    let prl = r.define("dhcp", "termfield", "dhcp.paramReqList", "DHCP Param Req List", "dhcp.paramReqList", "", FieldType::StrHash, fl);
    let v7 = c.cfg.arkime7.then(|| {
        [
            r.define_ex(
                "dhcp",
                "ip",
                "dhcp.serverIp",
                "Server IP",
                "dhcp.serverIp",
                "DHCP server identifier (option 54)",
                FieldType::IpGHash,
                fl,
                vec![("category".into(), "ip".into())],
            ),
            r.define("dhcp", "integer", "dhcp.leaseTime", "Lease Time", "dhcp.leaseTime", "DHCP lease time in seconds (option 51)", FieldType::IntGHash, fl),
            r.define("dhcp", "lotermfield", "dhcp.domain", "Domain", "dhcp.domain", "DHCP domain name (option 15)", FieldType::StrHash, fl),
        ]
    });
    let _ = FIELDS.set(F { typ, host, mac, oui, id, class_id, request_ip, yiaddr, prl, v7 });
}
