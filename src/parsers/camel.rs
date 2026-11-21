//! CAMEL / CAP over TCAP (parsers/camel.c), registered as "tcap" sub-parser for the CAP application contexts.

use std::sync::OnceLock;

use super::util::bsb::{Bsb, BsbOut};
use super::{ParserInit, ParserRc};
use crate::field::{self, flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    op: FieldId,
    calling: FieldId,
    called: FieldId,
    imsi: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

fn op_name(op: i32) -> Option<&'static str> {
    Some(match op {
        0 => "initialDP",
        16 => "assistRequestInstructions",
        17 => "establishTemporaryConnection",
        18 => "disconnectForwardConnection",
        19 => "connectToResource",
        20 => "connect",
        22 => "releaseCall",
        23 => "requestReportBCSMEvent",
        24 => "eventReportBCSM",
        27 => "collectInformation",
        31 => "continue",
        32 => "initiateCallAttempt",
        33 => "resetTimer",
        34 => "furnishChargingInformation",
        35 => "applyCharging",
        36 => "applyChargingReport",
        41 => "callGap",
        44 => "callInformationReport",
        45 => "callInformationRequest",
        46 => "sendChargingInformation",
        47 => "playAnnouncement",
        48 => "promptAndCollectUserInformation",
        49 => "specializedResourceReport",
        53 => "cancel",
        55 => "activityTest",
        60 => "initialDPSMS",
        61 => "furnishChargingInformationSMS",
        62 => "connectSMS",
        63 => "requestReportSMSEvent",
        64 => "eventReportSMS",
        65 => "continueSMS",
        66 => "releaseSMS",
        67 => "resetTimerSMS",
        70 => "activityTestGPRS",
        71 => "applyChargingGPRS",
        72 => "applyChargingReportGPRS",
        73 => "cancelGPRS",
        74 => "connectGPRS",
        75 => "continueGPRS",
        76 => "entityReleasedGPRS",
        77 => "furnishChargingInformationGPRS",
        78 => "initialDPGPRS",
        79 => "releaseGPRS",
        80 => "eventReportGPRS",
        81 => "requestReportGPRSEvent",
        82 => "resetTimerGPRS",
        83 => "sendChargingInformationGPRS",
        86 => "dFCWithArgument",
        88 => "continueWithArgument",
        90 => "disconnectLeg",
        93 => "moveLeg",
        95 => "splitLeg",
        96 => "entityReleased",
        97 => "playTone",
        _ => return None,
    })
}

/// `decode_tbcd` into a fixed-size export buffer (terminating NUL included).
fn decode_tbcd(d: &[u8], o: &mut BsbOut) {
    let digit = |n: u8| -> Option<u8> {
        match n {
            0..=9 => Some(b'0' + n),
            0x0a => Some(b'*'),
            0x0b => Some(b'#'),
            _ => None,
        }
    };
    for &c in d {
        if o.is_error() || o.len() >= 32 {
            break;
        }
        let (lo, hi) = (c & 0x0f, c >> 4);
        if let Some(x) = digit(lo) {
            o.u8(x);
        } else if lo == 0x0f {
            break;
        }
        if let Some(x) = digit(hi) {
            o.u8(x);
        } else if hi == 0x0f {
            break;
        }
    }
    o.u8(0);
}

/// The C string in `numBuf` after decode + digit-count truncation; None when empty or overflowed.
fn number(d: &[u8], digits: Option<usize>) -> Option<Vec<u8>> {
    let mut o = BsbOut::new(32);
    decode_tbcd(d, &mut o);
    if o.is_error() {
        return None;
    }
    let mut v = o.buf;
    if let Some(n) = digits
        && n < 32
        && n < v.len()
    {
        v.truncate(n);
    }
    let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
    v.truncate(end);
    if v.is_empty() { None } else { Some(v) }
}

/// Read a BER length byte (+ up to 3 long-form bytes); None for an invalid long form.
fn ber_len(b: &mut Bsb, max_bytes: u8) -> Option<u32> {
    let lb = b.u8().unwrap_or(0);
    let mut l = lb as u32;
    if lb & 0x80 != 0 {
        let n = lb & 0x7f;
        if n == 0 || n > max_bytes {
            return None;
        }
        l = 0;
        let mut i = 0;
        while i < n && b.remaining() > 0 {
            l = (l << 8) | b.u8().unwrap_or(0) as u32;
            i += 1;
        }
    }
    Some(l)
}

fn parse_cap_params(s: &mut Session, d: &[u8]) {
    let f = FIELDS.get().unwrap();
    let mut b = Bsb::new(d);
    while b.remaining() >= 2 {
        let mut tb = b.u8().unwrap_or(0);
        let tag: i32;
        if tb & 0x1f == 0x1f {
            let mut t = tb as i32;
            loop {
                if b.is_error() || b.remaining() == 0 {
                    return;
                }
                tb = b.u8().unwrap_or(0);
                t = (t << 8) | tb as i32;
                if tb & 0x80 == 0 {
                    break;
                }
            }
            tag = t;
        } else {
            tag = tb as i32;
        }
        let tl = b.u8().unwrap_or(0);
        let mut ulen = tl as u32;
        if tl & 0x80 != 0 {
            let n = tl & 0x7f;
            if n > 4 {
                break;
            }
            ulen = 0;
            let mut i = 0;
            while i < n && b.remaining() > 0 {
                ulen = (ulen << 8) | b.u8().unwrap_or(0) as u32;
                i += 1;
            }
        }
        if b.is_error() || ulen as usize > b.remaining() {
            break;
        }
        let v = &b.work()[..ulen as usize];
        let l = v.len();
        match tag {
            0x82 | 0xA2 | 0x83 | 0xA3 => {
                if l > 2 {
                    let digits = (l - 2) * 2 - if v[0] & 0x80 != 0 { 1 } else { 0 };
                    if let Some(n) = number(&v[2..], Some(digits)) {
                        let fid = if tag == 0x82 || tag == 0xA2 { f.called } else { f.calling };
                        s.add_string(fid, &n);
                    }
                }
            }
            0x8A | 0xAA | 0x9f32 => {
                if (3..=8).contains(&l)
                    && let Some(n) = number(v, None)
                {
                    s.add_string(f.imsi, &n);
                }
            }
            _ => {}
        }
        b.skip(l as i64);
    }
}

/// tcap sub-parser: walk the component portion and record operation codes.
fn camel_parser(s: &mut Session, uw: &'static str, d: &[u8], _which: usize) -> ParserRc {
    let opcode_field = if uw.is_empty() { FieldId::NONE } else { field::registry().by_exp(uw) };
    if d.len() < 2 {
        return ParserRc::Unregister;
    }
    let f = FIELDS.get().unwrap();
    let mut found = false;
    let mut b = Bsb::new(d);
    b.u8();
    let lb = b.u8().unwrap_or(0);
    if lb & 0x80 != 0 {
        b.skip((lb & 0x7f) as i64);
    }
    while b.remaining() >= 2 {
        let tag = b.u8().unwrap_or(0);
        let Some(el) = ber_len(&mut b, 3) else { return ParserRc::Unregister };
        if b.is_error() {
            return ParserRc::Unregister;
        }
        if tag == 0x6C {
            let n = (el as usize).min(b.remaining());
            let mut comp = b.sub(n);
            while comp.remaining() >= 4 {
                let ct = comp.u8().unwrap_or(0);
                let Some(cl) = ber_len(&mut comp, 3) else { break };
                if ct == 0xA1 || ct == 0xA2 {
                    let n = (cl as usize).min(comp.remaining());
                    let mut inv = comp.sub(n);
                    let mut current: i32 = -1;
                    let mut saw_invoke_id = false;
                    while inv.remaining() >= 3 {
                        let it = inv.u8().unwrap_or(0);
                        let Some(il) = ber_len(&mut inv, 3) else { break };
                        if it == 0x02 && (1..=2).contains(&il) && !saw_invoke_id {
                            saw_invoke_id = true;
                            inv.skip(il as i64);
                        } else if it == 0x02 && (1..=2).contains(&il) {
                            let mut op = 0i32;
                            let mut i = 0;
                            while i < il && inv.remaining() > 0 {
                                op = (op << 8) | inv.u8().unwrap_or(0) as i32;
                                i += 1;
                            }
                            s.add_int(opcode_field, op);
                            if let Some(n) = op_name(op) {
                                s.add_str(f.op, n);
                            }
                            current = op;
                            found = true;
                        } else if it == 0x30 && il > 0 {
                            if let Some(caps) = inv.ptr(il as usize)
                                && (current == 0 || current == 60 || current == 78)
                            {
                                parse_cap_params(s, caps);
                            }
                        } else {
                            inv.skip(il as i64);
                        }
                    }
                    continue;
                }
                comp.skip(cl as i64);
            }
            if found {
                s.add_protocol("camel");
            }
            return ParserRc::Continue;
        }
        b.skip(el as i64);
    }
    ParserRc::Continue
}

pub fn init(c: &mut ParserInit) {
    for k in [b"04000001003200", b"04000001003201", b"04000001150304", b"04000001170304"] {
        c.register_sub_rc("tcap", k, camel_parser, "");
    }
    let op = c.fields.define("camel", "lotermfield", "camel.op", "Operation", "camel.op", "CAP/CAMEL Operation Name", FieldType::StrGHash, flags::CNT);
    let calling = c.fields.define("camel", "termfield", "camel.calling", "Calling", "camel.calling", "CAP Calling Party Number", FieldType::StrGHash, flags::CNT);
    let called = c.fields.define("camel", "termfield", "camel.called", "Called", "camel.called", "CAP Called Party Number", FieldType::StrGHash, flags::CNT);
    let imsi = c.fields.define("camel", "termfield", "camel.imsi", "IMSI", "camel.imsi", "CAP IMSI", FieldType::StrGHash, flags::CNT);
    let _ = FIELDS.set(F { op, calling, called, imsi });
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    // TCAP Begin with component: invoke(invokeId 1, opcode 0 initialDP, params: calledParty 0x82, IMSI 0x9f32)
    const BEGIN: &str = "62 21 48 01 01 6c 1c a1 1a 02 01 01 02 01 00 30 12 82 05 8410 2143f5 9f32 08 2143658709214365 ";

    #[test]
    fn initial_dp() {
        let d = hex(BEGIN);
        let mut s = session_with(132, 2905, 2905);
        super::camel_parser(&mut s, "tcap.opcode", &d, 0);
        assert!(s.has_protocol("camel"));
        assert_eq!(strs(&s, "camel.op"), ["initialDP"]);
        assert_eq!(ints(&s, "tcap.opcode"), [0]);
        assert_eq!(strs(&s, "camel.called"), ["12345"]);
        assert_eq!(strs(&s, "camel.imsi"), ["1234567890123456"]);
    }

    #[test]
    fn tbcd() {
        assert_eq!(super::number(&[0x21, 0x43, 0xf5], None).unwrap(), b"12345");
        assert_eq!(super::number(&[0x21, 0x43], Some(3)).unwrap(), b"123");
        assert!(super::number(&[0x99; 16], None).is_none()); // 32 digits overflow the 32 byte buffer
        assert!(super::number(&[0xff], None).is_none());
    }

    #[test]
    fn robustness() {
        let seed = hex(BEGIN);
        let mut x: u64 = 99;
        for i in 0..4000usize {
            let mut d = seed.clone();
            if i < d.len() {
                d.truncate(i);
            } else {
                for _ in 0..1 + i % 6 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let j = (x as usize) % d.len();
                    d[j] = (x >> 32) as u8;
                }
            }
            let mut s = session_with(132, 2905, 2905);
            let _ = super::camel_parser(&mut s, "tcap.opcode", &d, 0);
        }
    }
}
