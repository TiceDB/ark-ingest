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
    /// Arkime 7 (dev7 ntp.c, None in the Arkime 6 profile).
    v7: Option<F7>,
}

struct F7 {
    stratum_num: FieldId,
    poll: FieldId,
    precision: FieldId,
    root_delay: FieldId,
    root_dispersion: FieldId,
    times: [FieldId; 4],
    extensions: FieldId,
}

const NTP_UNIX_OFFSET: u64 = 2208988800;

/// dev7 ntp_add_time: NTP 64 bit timestamp as "unixseconds.microseconds", nothing for zero.
fn add_time(s: &mut Session, field: FieldId, d: &[u8]) {
    let secs = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as u64;
    let frac = u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as u64;
    if secs == 0 && frac == 0 {
        return;
    }
    // era 0 wraps in 2036, small values are era 1
    let mut unix = if secs >= NTP_UNIX_OFFSET { secs - NTP_UNIX_OFFSET } else { secs + (0x1_0000_0000 - NTP_UNIX_OFFSET) };
    let mut usec = (frac * 1_000_000 + (1 << 31)) >> 32;
    if usec == 1_000_000 {
        usec = 0;
        unix += 1;
    }
    s.add_str(field, &format!("{unix}.{usec:06}"));
}
static FIELDS: OnceLock<F> = OnceLock::new();

const MODES: [&str; 8] = ["reserved", "symmetric-active", "symmetric-passive", "client", "server", "broadcast", "control", "private"];

#[derive(serde::Serialize, serde::Deserialize)]
struct Ntp {
    /// dev7: first packet seen per direction (bit per side)
    seen: u8,
}

impl Parser for Ntp {
    fn parse(&mut self, s: &mut Session, d: &[u8], which: usize) -> ParserRc {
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
        let mode = fl & 7;
        if let Some(v) = &f.v7 {
            // modes 6 and 7 (control, private) use a different layout after the first byte
            if mode >= 6 {
                return ParserRc::Continue;
            }
            s.add_int(v.stratum_num, stratum as i32);
        }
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
            if f.v7.is_some() {
                // dev7: dotted like ntpq and Zeek
                s.add_str(f.ref_id, &format!("{}.{}.{}.{}", r[0], r[1], r[2], r[3]));
            } else {
                s.add_str(f.ref_id, &hex_lower(r));
            }
        }
        let Some(v) = &f.v7 else { return ParserRc::Continue };
        // the remaining values change every packet, only the first packet each direction
        let which = which & 1;
        if self.seen & (1 << which) != 0 {
            return ParserRc::Continue;
        }
        self.seen |= 1 << which;
        let poll = d[2] as i8;
        let precision = d[3] as i8;
        let root_delay = u32::from_be_bytes([d[4], d[5], d[6], d[7]]) as u64;
        let root_disp = u32::from_be_bytes([d[8], d[9], d[10], d[11]]) as u64;
        let poll_secs: u64 = if poll >= 0 { 1u64 << (poll as u32).min(31) } else { 0 };
        let precision_ns: u64 = if precision >= 0 {
            1_000_000_000u64 << (precision as u32).min(20)
        } else {
            let sh = (-(precision as i32)) as u32;
            (1_000_000_000u64 + 1u64.wrapping_shl(sh - 1)).wrapping_shr(sh)
        };
        s.add_int(v.poll, poll_secs.min(i32::MAX as u64) as i32);
        s.add_int(v.precision, precision_ns.min(i32::MAX as u64) as i32);
        s.add_int(v.root_delay, ((root_delay * 1_000_000 + 32768) >> 16) as i32);
        s.add_int(v.root_dispersion, ((root_disp * 1_000_000 + 32768) >> 16) as i32);
        // reference, origin, receive and transmit timestamps
        let mut off = 16;
        for i in 0..4 {
            if d.len() - off < 8 {
                break;
            }
            add_time(s, v.times[i], &d[off..off + 8]);
            off += 8;
        }
        // extension fields (RFC 7822): u16 type, u16 length incl. header, padded to 4, minimum 16;
        // a key id plus MD5 or SHA1 digest left over is the MAC
        let mut ext = 0;
        while d.len() - off >= 16 {
            let rem = d.len() - off;
            if rem == 20 || rem == 24 {
                break;
            }
            let elen = u16::from_be_bytes([d[off + 2], d[off + 3]]) as usize;
            if elen < 16 || elen & 3 != 0 || elen > rem {
                break;
            }
            off += elen;
            ext += 1;
        }
        s.add_int(v.extensions, ext);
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
    s.register_parser("ntp", Box::new(Ntp { seen: 0 }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ntp>();
    let version = c.fields.define("ntp", "integer", "ntp.version", "Version", "ntp.version", "NTP version", FieldType::IntGHash, flags::CNT);
    let mode = c.fields.define("ntp", "termfield", "ntp.mode", "Mode", "ntp.mode", "NTP mode", FieldType::StrGHash, flags::CNT);
    let stratum = c.fields.define("ntp", "termfield", "ntp.stratum", "Stratum", "ntp.stratum", "NTP stratum", FieldType::StrGHash, flags::CNT);
    let ref_id = c.fields.define("ntp", "termfield", "ntp.ref-id", "Reference ID", "ntp.refId", "NTP reference identifier", FieldType::StrGHash, flags::CNT);
    let v7 = c.cfg.arkime7.then(|| {
        let r = &mut *c.fields;
        let (ig, sg, cnt) = (FieldType::IntGHash, FieldType::StrGHash, flags::CNT);
        F7 {
            stratum_num: r.define("ntp", "integer", "ntp.stratumNum", "Stratum Number", "ntp.stratumNum", "NTP stratum as a number", ig, cnt),
            poll: r.define("ntp", "integer", "ntp.poll", "Poll", "ntp.poll", "NTP poll interval in seconds", ig, cnt),
            precision: r.define("ntp", "integer", "ntp.precision", "Precision", "ntp.precision", "NTP clock precision in nanoseconds", ig, cnt),
            root_delay: r.define("ntp", "integer", "ntp.rootDelay", "Root Delay", "ntp.rootDelay", "NTP root delay in microseconds", ig, cnt),
            root_dispersion: r.define("ntp", "integer", "ntp.rootDispersion", "Root Dispersion", "ntp.rootDispersion", "NTP root dispersion in microseconds", ig, cnt),
            times: [
                r.define("ntp", "termfield", "ntp.refTime", "Reference Time", "ntp.refTime", "NTP reference timestamp as unix seconds.microseconds", sg, cnt),
                r.define("ntp", "termfield", "ntp.orgTime", "Origin Time", "ntp.orgTime", "NTP origin timestamp as unix seconds.microseconds", sg, cnt),
                r.define("ntp", "termfield", "ntp.recTime", "Receive Time", "ntp.recTime", "NTP receive timestamp as unix seconds.microseconds", sg, cnt),
                r.define("ntp", "termfield", "ntp.xmtTime", "Transmit Time", "ntp.xmtTime", "NTP transmit timestamp as unix seconds.microseconds", sg, cnt),
            ],
            extensions: r.define("ntp", "integer", "ntp.extensions", "Extension Fields", "ntp.extensions", "Number of NTP extension fields in a packet", ig, cnt),
        }
    });
    let _ = FIELDS.set(F { version, mode, stratum, ref_id, v7 });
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
