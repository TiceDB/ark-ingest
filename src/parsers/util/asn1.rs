//! ASN.1 BER/DER helpers mirroring capture/parsers.c (`arkime_parsers_asn_*`).

use super::bsb::Bsb;
use crate::session::Session;

/// One decoded TLV: (constructed bit, tag number, value).
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub pc: u32,
    pub tag: u32,
    pub value: &'a [u8],
}

/// `arkime_parsers_asn_get_tlv`. `None` is the C NULL return (pc/tag/len all 0).
/// A value longer than the remaining data is clamped to what is left, like Arkime.
pub fn get_tlv<'a>(b: &mut Bsb<'a>) -> Option<Tlv<'a>> {
    if b.remaining() < 2 {
        return None;
    }
    let mut ch = b.u8()?;
    let pc = ((ch >> 5) & 1) as u32;
    let mut tag: u32 = 0;
    if ch & 0x1f == 0x1f {
        while b.remaining() > 0 {
            ch = b.u8()?;
            tag = (tag << 7) | (ch & 0x7f) as u32;
            if ch & 0x80 == 0 {
                break;
            }
            if tag & 0xFE00_0000 != 0 {
                return None;
            }
        }
        ch = b.u8()?;
    } else {
        tag = (ch & 0x1f) as u32;
        ch = b.u8()?;
    }
    if b.is_error() || ch == 0x80 {
        return None;
    }
    let mut len: u32;
    if ch & 0x80 != 0 {
        let mut cnt = ch & 0x7f;
        len = 0;
        if cnt > 4 {
            return None;
        }
        while cnt > 0 && b.remaining() > 0 {
            ch = b.u8()?;
            len = (len << 8) | ch as u32;
            cnt -= 1;
        }
        if cnt > 0 {
            return None;
        }
    } else {
        len = ch as u32;
    }
    if len as usize > b.remaining() {
        len = b.remaining() as u32;
    }
    let value = b.ptr(len as usize)?;
    Some(Tlv { pc, tag, value })
}

/// `arkime_parsers_asn_get_sequence`: up to `max` TLVs, optionally unwrapping an outer SEQUENCE.
pub fn get_sequence(data: &[u8], max: usize, wrapper: bool) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut b = Bsb::new(data);
    if wrapper {
        match get_tlv(&mut b) {
            Some(t) if t.pc != 0 && t.tag == 16 => b = Bsb::new(t.value),
            _ => return out,
        }
    }
    while b.not_error() && out.len() < max {
        match get_tlv(&mut b) {
            Some(t) => out.push(t),
            None => break,
        }
    }
    out
}

/// `arkime_parsers_asn_sequence_to_string`
pub fn sequence_to_string<'a>(seq: &Tlv<'a>) -> Option<&'a [u8]> {
    if seq.pc == 0 {
        return Some(seq.value);
    }
    let mut b = Bsb::new(seq.value);
    get_tlv(&mut b).map(|t| t.value)
}

/// `arkime_parsers_asn_sequence_to_int` (-1 on failure)
pub fn sequence_to_int(seq: &Tlv<'_>) -> i32 {
    let mut value = seq.value;
    if seq.pc != 0 {
        let mut b = Bsb::new(seq.value);
        match get_tlv(&mut b) {
            Some(t) => value = t.value,
            None => return -1,
        }
    }
    if value.is_empty() || value.len() > 4 {
        return -1;
    }
    let mut r: i32 = 0;
    for &v in value {
        r = (r << 8) | v as i32;
    }
    r
}

/// `arkime_parsers_asn_decode_oid` into a C buffer of `bufsz` bytes (result truncated to `bufsz - 1`).
pub fn decode_oid(oid: &[u8], bufsz: usize) -> String {
    let mut s = String::new();
    let mut first = true;
    let mut value: u64 = 0;
    for &o in oid {
        if value & 0xFE00_0000_0000_0000 != 0 {
            break;
        }
        value = (value << 7) | (o & 0x7f) as u64;
        if o & 0x80 != 0 {
            continue;
        }
        if first {
            first = false;
            if value < 40 {
                s = format!("0.{value}");
            } else if value < 80 {
                s = format!("1.{}", value - 40);
            } else {
                s = format!("2.{}", value - 80);
            }
        } else {
            s.push('.');
            s.push_str(&value.to_string());
        }
        value = 0;
        if s.len() >= bufsz {
            break;
        }
    }
    if bufsz == 0 {
        return String::new();
    }
    s.truncate(bufsz - 1);
    s
}

#[inline]
fn char2num(c: u8) -> i64 {
    if c.is_ascii_digit() { (c - b'0') as i64 } else { 0 }
}
#[inline]
fn str2num(v: &[u8], i: usize) -> i64 {
    char2num(v[i]) * 10 + char2num(v[i + 1])
}
#[inline]
fn str4num(v: &[u8], i: usize) -> i64 {
    char2num(v[i]) * 1000 + char2num(v[i + 1]) * 100 + char2num(v[i + 2]) * 10 + char2num(v[i + 3])
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// glibc `timegm` for a `struct tm` (fields may be out of range and are normalised).
pub fn timegm(tm_year: i64, tm_mon: i64, tm_mday: i64, tm_hour: i64, tm_min: i64, tm_sec: i64) -> i64 {
    let y = tm_year + 1900 + tm_mon.div_euclid(12);
    let m = tm_mon.rem_euclid(12) + 1;
    let days = days_from_civil(y, m, 1) + tm_mday - 1;
    days * 86400 + tm_hour * 3600 + tm_min * 60 + tm_sec
}

/// `arkime_parsers_asn_parse_time` (UTCTime tag 23 / GeneralizedTime tag 24), seconds since epoch.
pub fn parse_time(s: &mut Session, tag: u32, value: &[u8]) -> u64 {
    let len = value.len();
    let mut offset: i64 = 0;
    if tag == 23 && len > 12 {
        if len >= 17 && value[12] != b'Z' {
            offset = str2num(value, 13) * 3600 + str2num(value, 15) * 60;
        }
        if value[12] == b'+' {
            offset = -offset;
        }
        let mut year = str2num(value, 0);
        if year < 50 {
            year += 100;
        }
        let mut val = timegm(
            year,
            str2num(value, 2) - 1,
            str2num(value, 4),
            str2num(value, 6),
            str2num(value, 8),
            str2num(value, 10),
        ) + offset;
        if val < 0 {
            val = 0;
            s.add_tag("cert:pre-epoch-time");
        }
        return val as u64;
    } else if tag == 24 && len >= 10 {
        let year = str4num(value, 0) - 1900;
        let mon = str2num(value, 4) - 1;
        let mday = str2num(value, 6);
        let hour = str2num(value, 8);
        let (mut min, mut sec) = (0, 0);
        let pos: usize;
        let tz = |c: u8| c == b'Z' || c == b'+' || c == b'-';
        if len < 12 || tz(value[10]) {
            pos = 10;
        } else {
            min = str2num(value, 10);
            if len < 14 || tz(value[12]) {
                pos = 12;
            } else {
                sec = str2num(value, 12);
                if len < 15 || tz(value[14]) {
                    pos = 14;
                } else if value[14] == b'.' {
                    pos = 18;
                } else {
                    pos = 14;
                }
            }
        }
        let base = timegm(year, mon, mday, hour, min, sec);
        let mut val = if pos == len {
            base
        } else {
            if pos + 5 <= len && (value[pos] == b'+' || value[pos] == b'-') {
                offset = str2num(value, pos + 1) * 3600 + str2num(value, pos + 3) * 60;
                if value[pos] == b'+' {
                    offset = -offset;
                }
            }
            base + offset
        };
        if val < 0 {
            val = 0;
            s.add_tag("cert:pre-epoch-time");
        }
        return val as u64;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_and_oid() {
        // SEQUENCE { OID 1.2.840.113549.1.1.1 }
        let d = [0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let mut b = Bsb::new(&d);
        let t = get_tlv(&mut b).unwrap();
        assert_eq!((t.pc, t.tag, t.value.len()), (1, 16, 11));
        let mut b2 = Bsb::new(t.value);
        let o = get_tlv(&mut b2).unwrap();
        assert_eq!(o.tag, 6);
        assert_eq!(decode_oid(o.value, 100), "1.2.840.113549.1.1.1");
        assert_eq!(decode_oid(o.value, 5), "1.2.");
        // clamped length
        let d = [0x04, 0x10, 1, 2];
        let mut b = Bsb::new(&d);
        assert_eq!(get_tlv(&mut b).unwrap().value, &[1, 2]);
        // indefinite length rejected
        let d = [0x30, 0x80, 0, 0];
        assert!(get_tlv(&mut Bsb::new(&d)).is_none());
    }

    #[test]
    fn times() {
        assert_eq!(timegm(70, 0, 1, 0, 0, 0), 0);
        assert_eq!(timegm(114, 10, 11, 14, 47, 43), 1415717263);
        // month overflow normalises
        assert_eq!(timegm(100, 12, 1, 0, 0, 0), timegm(101, 0, 1, 0, 0, 0));
        assert_eq!(timegm(100, -1, 1, 0, 0, 0), timegm(99, 11, 1, 0, 0, 0));
    }
}
