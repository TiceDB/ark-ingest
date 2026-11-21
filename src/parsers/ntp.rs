//! NTP (parsers/ntp.c).

use std::sync::OnceLock;

use super::util::bsb::hex_lower;
use super::{Parser, ParserInit, ParserRc, PORT_UDP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    version: FieldId,
    mode: FieldId,
    stratum: FieldId,
    ref_id: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

const MODES: [&str; 8] = ["reserved", "symmetric-active", "symmetric-passive", "client", "server", "broadcast", "control", "private"];

#[derive(serde::Serialize, serde::Deserialize)]
struct Ntp;

impl Parser for Ntp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < 48 {
            return ParserRc::Continue;
        }
        let f = FIELDS.get().unwrap();
        let fl = d[0];
        s.add_int(f.version, ((fl >> 3) & 7) as i32);
        s.add_str(f.mode, MODES[(fl & 7) as usize]);
        let stratum = d[1];
        match stratum {
            0 => s.add_str(f.stratum, "unspecified"),
            1 => s.add_str(f.stratum, "primary"),
            2..=15 => s.add_str(f.stratum, "secondary"),
            16 => s.add_str(f.stratum, "unsynchronized"),
            _ => false,
        };
        let r = &d[12..16];
        if stratum <= 1 {
            let mut n = 4;
            while n > 0 && (r[n - 1] == 0 || r[n - 1] == b' ') {
                n -= 1;
            }
            if n > 0 {
                if r[..n].iter().all(|&c| (0x20..=0x7e).contains(&c)) {
                    s.add_string(f.ref_id, &r[..n]);
                } else {
                    s.add_str(f.ref_id, &hex_lower(r));
                }
            }
        } else if stratum <= 15 {
            s.add_str(f.ref_id, &hex_lower(r));
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("ntp") {
        return;
    }
    if s.port1 != 123 && s.port2 != 123 {
        return;
    }
    if d.len() < 48 || d[1] > 16 {
        return;
    }
    let version = (d[0] >> 3) & 7;
    let mode = d[0] & 7;
    if !(1..=4).contains(&version) || mode == 0 {
        return;
    }
    s.add_protocol("ntp");
    s.register_parser("ntp", Box::new(Ntp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ntp>();
    let version = c.fields.define("ntp", "integer", "ntp.version", "Version", "ntp.version", "NTP version", FieldType::IntGHash, flags::CNT);
    let mode = c.fields.define("ntp", "termfield", "ntp.mode", "Mode", "ntp.mode", "NTP mode", FieldType::StrGHash, flags::CNT);
    let stratum = c.fields.define("ntp", "termfield", "ntp.stratum", "Stratum", "ntp.stratum", "NTP stratum", FieldType::StrGHash, flags::CNT);
    let ref_id = c.fields.define("ntp", "termfield", "ntp.ref-id", "Reference ID", "ntp.refId", "NTP reference identifier", FieldType::StrGHash, flags::CNT);
    let _ = FIELDS.set(F { version, mode, stratum, ref_id });
    c.port("ntp", "", 123, PORT_UDP, classify);
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    #[test]
    fn client_and_server() {
        let mut s = session_with(17, 40000, 123);
        let mut req = vec![0u8; 48];
        req[0] = 0x23; // v4 client
        super::classify(&mut s, &req, 0, "");
        s.process_data(&req, 0);
        let mut resp = vec![0u8; 48];
        resp[0] = 0x24;
        resp[1] = 1;
        resp[12..16].copy_from_slice(b"GPS\0");
        s.process_data(&resp, 1);
        let mut resp2 = resp.clone();
        resp2[1] = 3;
        resp2[12..16].copy_from_slice(&[10, 0, 0, 1]);
        s.process_data(&resp2, 1);
        assert_eq!(ints(&s, "ntp.version"), [4]);
        assert_eq!(strs(&s, "ntp.mode"), ["client", "server"]);
        assert_eq!(strs(&s, "ntp.stratum"), ["unspecified", "primary", "secondary"]);
        assert_eq!(strs(&s, "ntp.ref-id"), ["GPS", "0a000001"]);
    }

    #[test]
    fn robustness() {
        let mut seed = vec![0u8; 48];
        seed[0] = 0x23;
        fuzz_classifier_seed(&seed, || session_with(17, 40000, 123), super::classify);
    }
}
