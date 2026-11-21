//! ASN.1 BER helpers (the `arkime_parsers_asn_*` functions in capture/parsers.c), with the C API shape:
//! `get_tlv` reads one TLV from a `Bsb`, `get_sequence` splits a buffer into TLVs, plus the
//! string/int/OID conversions. (`arkime_parsers_asn_parse_time` is cert-specific and lives with the
//! certificate parser.)

use super::bsb::Bsb;

/// One BER element (`ArkimeASNSeq_t`). On error `pc`, `tag`, `len` are 0 and `value` is `None`;
/// a zero-length element has `Some(&[])` (the C pointer is non-NULL then).
#[derive(Clone, Copy, Debug, Default)]
pub struct Tlv<'a> {
    pub pc: u32,
    pub tag: u32,
    pub len: u32,
    pub value: Option<&'a [u8]>,
}

impl<'a> Tlv<'a> {
    /// The value bytes (empty on error).
    pub fn bytes(&self) -> &'a [u8] {
        self.value.unwrap_or(&[])
    }
}

/// `arkime_parsers_asn_get_tlv`. Note that the early "< 2 bytes" exit does not put `b` in error.
pub fn get_tlv<'a>(b: &mut Bsb<'a>) -> Tlv<'a> {
    const ERR: Tlv<'static> = Tlv { pc: 0, tag: 0, len: 0, value: None };
    if b.remaining() < 2 {
        return ERR;
    }
    let mut ch = b.u8().unwrap_or(0);
    let pc = ((ch >> 5) & 1) as u32;
    let mut tag: u32;
    if ch & 0x1f == 0x1f {
        tag = 0;
        while b.remaining() > 0 {
            ch = b.u8().unwrap_or(0);
            tag = (tag << 7) | (ch & 0x7f) as u32;
            if ch & 0x80 == 0 {
                break;
            }
            if tag & 0xFE00_0000 != 0 {
                return ERR;
            }
        }
        ch = b.u8().unwrap_or(ch);
    } else {
        tag = (ch & 0x1f) as u32;
        ch = b.u8().unwrap_or(ch);
    }
    if b.is_error() || ch == 0x80 {
        return ERR;
    }
    let mut len: u32;
    if ch & 0x80 != 0 {
        let mut cnt = (ch & 0x7f) as i32;
        len = 0;
        if cnt > 4 {
            return ERR;
        }
        while cnt > 0 && b.remaining() > 0 {
            let c = b.u8().unwrap_or(0);
            len = (len << 8) | c as u32;
            cnt -= 1;
        }
        if cnt > 0 {
            return ERR;
        }
    } else {
        len = ch as u32;
    }
    if len as usize > b.remaining() {
        len = b.remaining() as u32;
    }
    match b.ptr(len as usize) {
        Some(v) => Tlv { pc, tag, len, value: Some(v) },
        None => ERR,
    }
}

/// `arkime_parsers_asn_get_sequence`: up to `max` TLVs; with `wrapper` the data must be one
/// constructed SEQUENCE whose contents are split.
pub fn get_sequence(data: &[u8], max: usize, wrapper: bool) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut b = Bsb::new(data);
    if wrapper {
        let t = get_tlv(&mut b);
        if t.pc == 0 || t.tag != 16 {
            return out;
        }
        b = Bsb::new(t.bytes());
    }
    while b.not_error() && out.len() < max {
        let t = get_tlv(&mut b);
        if t.value.is_none() {
            break;
        }
        out.push(t);
    }
    out
}

/// `arkime_parsers_asn_sequence_to_string`: the value, unwrapping one TLV for constructed elements.
pub fn sequence_to_string<'a>(seq: &Tlv<'a>) -> Option<&'a [u8]> {
    if seq.pc == 0 {
        return seq.value;
    }
    let mut b = Bsb::new(seq.bytes());
    get_tlv(&mut b).value
}

/// `arkime_parsers_asn_sequence_to_int`: big-endian 1..4 byte integer, -1 when invalid.
pub fn sequence_to_int(seq: &Tlv<'_>) -> i32 {
    let mut value = seq.bytes();
    if seq.pc != 0 {
        let mut b = Bsb::new(seq.bytes());
        match get_tlv(&mut b).value {
            Some(v) => value = v,
            None => return -1,
        }
    }
    if value.is_empty() || value.len() > 4 {
        return -1;
    }
    value.iter().fold(0i32, |r, &c| (r << 8) | c as i32)
}

/// `arkime_parsers_asn_decode_oid` into a C buffer of `bufsz` bytes (result is at most `bufsz - 1` chars).
pub fn decode_oid(oid: &[u8], bufsz: usize) -> String {
    let mut out = String::new();
    let mut first = true;
    let mut value: u64 = 0;
    for &c in oid {
        if value & 0xFE00_0000_0000_0000 != 0 {
            break;
        }
        value = (value << 7) | (c & 0x7f) as u64;
        if c & 0x80 != 0 {
            continue;
        }
        if first {
            first = false;
            out = if value < 40 {
                format!("0.{value}")
            } else if value < 80 {
                format!("1.{}", value - 40)
            } else {
                format!("2.{}", value - 80)
            };
        } else {
            out.push('.');
            out.push_str(&value.to_string());
        }
        value = 0;
    }
    out.truncate(bufsz.saturating_sub(1));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_basic_and_long_forms() {
        let d = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut b = Bsb::new(&d);
        let t = get_tlv(&mut b);
        assert_eq!((t.pc, t.tag, t.len), (1, 16, 3));
        let s = get_sequence(&d, 5, true);
        assert_eq!(s.len(), 1);
        assert_eq!(sequence_to_int(&s[0]), 5);
        // long length form, length clamped to remaining
        let d = [0x04, 0x82, 0x00, 0x10, b'a', b'b'];
        let t = get_tlv(&mut Bsb::new(&d));
        assert_eq!(t.len, 2);
        assert_eq!(t.value, Some(&b"ab"[..]));
        // indefinite length is an error
        let t = get_tlv(&mut Bsb::new(&[0x30, 0x80, 0x00]));
        assert!(t.value.is_none());
        // long tag form
        let t = get_tlv(&mut Bsb::new(&[0x9f, 0x32, 0x01, 0xaa]));
        assert_eq!((t.tag, t.len), (0x32, 1));
        // zero length value is Some(empty)
        let t = get_tlv(&mut Bsb::new(&[0x04, 0x00]));
        assert_eq!(t.value, Some(&b""[..]));
    }

    #[test]
    fn oid() {
        assert_eq!(decode_oid(&[0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00], 100), "1.3.6.1.2.1.1.5.0");
        assert_eq!(decode_oid(&[0x2b, 0x06, 0x01, 0x02, 0x01], 6), "1.3.6");
        assert_eq!(decode_oid(&[0x88, 0x37, 0x01], 100), "2.999.1");
    }

    #[test]
    fn garbage_no_panic() {
        let mut x: u32 = 0x1234_5678;
        for n in 0..2000usize {
            let len = n % 64;
            let d: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let s = get_sequence(&d, 10, n % 2 == 0);
            for t in &s {
                let _ = sequence_to_string(t);
                let _ = sequence_to_int(t);
                let _ = decode_oid(t.bytes(), 100);
            }
        }
    }
}
