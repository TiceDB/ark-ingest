//! SCCP / TCAP for SS7 over SIGTRAN (parsers/tcap.c): registered as the m3ua sub-parser for SI 03,
//! extracts SCCP point codes and dispatches TCAP by application-context OID (hex) to "tcap" sub-parsers.

use std::sync::OnceLock;

use super::util::bsb::{hex_lower, Bsb};
use super::{sub_rc, ParserInit, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    src: FieldId,
    dst: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

/// Expression of the field that `tcap` sub-parsers get as `uw` when they registered none
/// (C passes `&opCodeField`).
pub const OPCODE_EXP: &str = "tcap.opcode";

/// `tcap_get_app_context`: hex of a CAMEL/MAP/INAP style OID in the dialogue portion.
fn app_context(d: &[u8], outlen: usize) -> Option<String> {
    let mut b = Bsb::new(d);
    let tag = b.u8().unwrap_or(0);
    if tag != 0x62 && tag != 0x64 && tag != 0x65 {
        return None;
    }
    let lb = b.u8().unwrap_or(0);
    if lb & 0x80 != 0 {
        b.skip((lb & 0x7f) as i64);
    }
    while b.remaining() >= 2 {
        let tag = b.u8().unwrap_or(0);
        let lb = b.u8().unwrap_or(0);
        let mut el = lb as u32;
        if lb & 0x80 != 0 {
            let n = lb & 0x7f;
            if n > 4 {
                return None;
            }
            el = 0;
            let mut i = 0;
            while i < n && b.remaining() > 0 {
                el = (el << 8) | b.u8().unwrap_or(0) as u32;
                i += 1;
            }
        }
        if b.is_error() || el == 0 || el as usize > b.remaining() {
            return None;
        }
        if tag == 0x6B {
            let dlg = &b.work()[..el as usize];
            let mut i = 0usize;
            while i + 2 <= dlg.len() {
                if dlg[i] == 0x06 {
                    let ol = dlg[i + 1] as usize;
                    if (4..20).contains(&ol) && i + 2 + ol <= dlg.len() && dlg[i + 2..i + 6] == [0x04, 0x00, 0x00, 0x01] {
                        if ol * 2 >= outlen {
                            return None;
                        }
                        return Some(hex_lower(&dlg[i + 2..i + 2 + ol]));
                    }
                }
                i += 1;
            }
        }
        if tag == 0x6C {
            break;
        }
        b.skip(el as i64);
    }
    None
}

/// `sccp_parse`: point codes + TCAP user data of a UDT message.
fn sccp_parse<'a>(s: &mut Session, d: &'a [u8]) -> Option<&'a [u8]> {
    let len = d.len();
    if len < 6 || d[0] != 0x09 {
        return None;
    }
    let f = FIELDS.get().unwrap();
    let (p1, p2, p3) = (d[2] as usize, d[3] as usize, d[4] as usize);
    for (off, field) in [(2 + p1, f.dst), (3 + p2, f.src)] {
        if off < len {
            let al = d[off] as usize;
            if off + 1 + al <= len && al >= 3 && d[off + 1] & 1 != 0 {
                let pc = d[off + 2] as i32 | ((d[off + 3] as i32) << 8);
                s.add_int(field, pc);
            }
        }
    }
    let doff = 4 + p3;
    if doff >= len {
        return None;
    }
    let dl = d[doff] as usize;
    if doff + 1 + dl > len {
        return None;
    }
    Some(&d[doff + 1..doff + 1 + dl])
}

/// m3ua sub-parser for SI=03 (SCCP).
fn sccp_parser(s: &mut Session, _uw: &'static str, d: &[u8], which: usize) -> ParserRc {
    if d.len() < 6 {
        return ParserRc::Unregister;
    }
    let Some(tcap) = sccp_parse(s, d) else { return ParserRc::Unregister };
    if tcap.len() < 2 {
        return ParserRc::Unregister;
    }
    s.add_protocol("sccp");
    // dev7: Unidirectional, Begin, End, Continue, Abort
    if crate::config::arkime7() && matches!(tcap[0], 0x61 | 0x62 | 0x64 | 0x65 | 0x67) {
        s.add_protocol("tcap");
    }
    if let Some(ctx) = app_context(tcap, 64)
        && let Some((f, uw)) = sub_rc("tcap", ctx.as_bytes())
    {
        let uw = if uw.is_empty() { OPCODE_EXP } else { uw };
        return f(s, uw, tcap, which);
    }
    ParserRc::Continue
}

pub fn init(c: &mut ParserInit) {
    c.register_sub_rc("m3ua", b"03", sccp_parser, "");
    let src = c.fields.define("sccp", "integer", "sccp.src", "Src Point Code", "sccp.src", "SCCP Source Point Code", FieldType::IntGHash, flags::CNT);
    let dst = c.fields.define("sccp", "integer", "sccp.dst", "Dst Point Code", "sccp.dst", "SCCP Destination Point Code", FieldType::IntGHash, flags::CNT);
    c.fields.define("tcap", "integer", OPCODE_EXP, "Op Code", "tcap.opcode", "TCAP Operation Code", FieldType::IntGHash, flags::CNT);
    let _ = FIELDS.set(F { src, dst });
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    #[test]
    fn udt_point_codes() {
        // UDT, class 0, called (PC 0x0102), calling (PC 0x0304), data = TCAP Begin w/o dialogue
        let d = hex("09 00 03 07 0b 04 01 0201 08 04 01 0403 08 04 62 02 4800");
        let mut s = session_with(132, 2905, 2905);
        assert_eq!(super::sccp_parser(&mut s, "", &d, 0), crate::parsers::ParserRc::Continue);
        assert!(s.has_protocol("sccp"));
        assert_eq!(ints(&s, "sccp.dst"), [0x0102]);
        assert_eq!(ints(&s, "sccp.src"), [0x0304]);
    }

    #[test]
    fn app_context_oid() {
        let t = hex("62 14 48 01 01 6b 0f 28 0d 06 07 00118605010101 a0 02 06 07 04000001003201");
        // the first OID does not start with 04000001; nothing found before 0x6b element end
        let _ = super::app_context(&t, 64);
        let t = hex("62 0f 6b 0d 28 0b a0 09 06 07 04000001003201");
        assert_eq!(super::app_context(&t, 64).as_deref(), Some("04000001003201"));
    }

    #[test]
    fn robustness() {
        let seed = hex("09 00 03 07 0b 04 01 0201 08 04 01 0403 10 62 0e 6b 0c 28 0a a0 08 06 07 04000001003201");
        let mut x: u64 = 77;
        for i in 0..3000usize {
            let mut d = seed.clone();
            if i < d.len() {
                d.truncate(i);
            } else {
                for _ in 0..4 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let j = (x as usize) % d.len();
                    d[j] = (x >> 32) as u8;
                }
            }
            let mut s = session_with(132, 2905, 2905);
            let _ = super::sccp_parser(&mut s, "", &d, 0);
            let _ = super::app_context(&d, 64);
        }
    }
}
