//! ASN.1 BER helpers, a direct port of the `arkime_parsers_asn_*` functions in capture/parsers.c,
//! plus `Bsb`, a bounds-checked byte cursor with the C `BSB` macro semantics (sticky error flag,
//! `remaining() == 0` once in error, every import fails after an error).
//!
//! API mirrors C one-to-one so parsers port mechanically:
//! * `get_tlv(&mut bsb)`               = `arkime_parsers_asn_get_tlv`
//! * `get_sequence(data, max, wrapper)` = `arkime_parsers_asn_get_sequence`
//! * `sequence_to_string(&seq)`        = `arkime_parsers_asn_sequence_to_string`
//! * `sequence_to_int(&seq)`           = `arkime_parsers_asn_sequence_to_int`
//! * `decode_oid(oid, bufsz)`          = `arkime_parsers_asn_decode_oid`
//! * `parse_time(session, tag, value)` = `arkime_parsers_asn_parse_time`

use crate::session::Session;

/// C `BSB` (bsb.h) over a borrowed buffer.
#[derive(Clone, Copy, Debug)]
pub struct Bsb<'a> {
    buf: &'a [u8],
    pos: usize,
    /// end of the readable region (`b.end`), `<= buf.len()`; only `shrink_remaining` lowers it
    end: usize,
    err: bool,
}

impl<'a> Bsb<'a> {
    /// `BSB_INIT`
    pub fn new(buf: &'a [u8]) -> Self {
        Bsb { buf, pos: 0, end: buf.len(), err: false }
    }
    /// A BSB already in error (`BSB_INIT(b, NULL, 0)`).
    pub fn error() -> Self {
        Bsb { buf: &[], pos: 0, end: 0, err: true }
    }
    /// `BSB_REMAINING`
    #[inline]
    pub fn remaining(&self) -> usize {
        if self.err { 0 } else { self.end - self.pos }
    }
    #[inline]
    pub fn is_error(&self) -> bool {
        self.err
    }
    #[inline]
    pub fn not_error(&self) -> bool {
        !self.err
    }
    /// `BSB_INIT(b, data, len)` with a C int length: negative is an error, longer is clamped.
    pub fn new_len(data: &'a [u8], len: i64) -> Self {
        if len < 0 {
            return Bsb::error();
        }
        Bsb::new(&data[..(len as usize).min(data.len())])
    }
    /// `BSB_IMPORT_rewind`
    pub fn rewind(&mut self, n: usize) {
        if !self.err && n <= self.pos {
            self.pos -= n;
        } else {
            self.err = true;
        }
    }
    /// `BSB_SHRINK_REMAINING`
    pub fn shrink_remaining(&mut self, n: usize) {
        if !self.err && n < self.end - self.pos {
            self.end = self.pos + n;
        }
    }
    #[inline]
    pub fn set_error(&mut self) {
        self.err = true;
    }
    /// `BSB_POSITION`
    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }
    /// `BSB_SIZE`
    #[inline]
    pub fn size(&self) -> usize {
        self.buf.len()
    }
    /// The whole underlying buffer (`b.buf`).
    #[inline]
    pub fn buf(&self) -> &'a [u8] {
        self.buf
    }
    /// Bytes from the work pointer to the end (empty once in error).
    #[inline]
    pub fn work(&self) -> &'a [u8] {
        if self.err { &[] } else { &self.buf[self.pos..self.end] }
    }
    /// `BSB_IMPORT_skip`
    pub fn skip(&mut self, n: usize) {
        if !self.err && n <= self.end - self.pos {
            self.pos += n;
        } else {
            self.err = true;
        }
    }
    /// `BSB_IMPORT_ptr`
    pub fn ptr(&mut self, n: usize) -> Option<&'a [u8]> {
        if !self.err && n <= self.end - self.pos {
            let v = &self.buf[self.pos..self.pos + n];
            self.pos += n;
            Some(v)
        } else {
            self.err = true;
            None
        }
    }
    /// `BSB_IMPORT_bsb`: a sub-cursor over the next `n` bytes (in error if they are not there).
    pub fn sub(&mut self, n: usize) -> Bsb<'a> {
        match self.ptr(n) {
            Some(v) => Bsb::new(v),
            None => Bsb::error(),
        }
    }
    #[inline]
    pub fn u8(&mut self) -> Option<u8> {
        self.ptr(1).map(|v| v[0])
    }
    /// big-endian
    pub fn u16(&mut self) -> Option<u16> {
        self.ptr(2).map(|v| u16::from_be_bytes([v[0], v[1]]))
    }
    pub fn u16le(&mut self) -> Option<u16> {
        self.ptr(2).map(|v| u16::from_le_bytes([v[0], v[1]]))
    }
    pub fn u24(&mut self) -> Option<u32> {
        self.ptr(3).map(|v| ((v[0] as u32) << 16) | ((v[1] as u32) << 8) | v[2] as u32)
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.ptr(4).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.ptr(8).map(|v| u64::from_be_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]))
    }
    pub fn u32le(&mut self) -> Option<u32> {
        self.ptr(4).map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
    }
}

/// Result of `get_tlv`. On error `pc`, `tag`, `len` are 0 and `value` is `None`.
/// `value` may be `Some(&[])` for a zero-length element (the C pointer is non-NULL then).
#[derive(Clone, Copy, Debug, Default)]
pub struct Tlv<'a> {
    pub pc: u32,
    pub tag: u32,
    pub len: u32,
    pub value: Option<&'a [u8]>,
}

/// `arkime_parsers_asn_get_tlv`. Lengths beyond the buffer are clamped to what remains.
pub fn get_tlv<'a>(bsb: &mut Bsb<'a>) -> Tlv<'a> {
    const ERR: Tlv<'static> = Tlv { pc: 0, tag: 0, len: 0, value: None };
    if bsb.remaining() < 2 {
        return ERR;
    }
    let mut ch = bsb.u8().unwrap_or(0);
    let pc = ((ch >> 5) & 1) as u32;
    let mut tag: u32 = 0;
    if ch & 0x1f == 0x1f {
        while bsb.remaining() > 0 {
            ch = bsb.u8().unwrap_or(0);
            tag = (tag << 7) | (ch & 0x7f) as u32;
            if ch & 0x80 == 0 {
                break;
            }
            if tag & 0xFE00_0000 != 0 {
                return ERR;
            }
        }
        if let Some(c) = bsb.u8() {
            ch = c;
        }
    } else {
        tag = (ch & 0x1f) as u32;
        if let Some(c) = bsb.u8() {
            ch = c;
        }
    }
    if bsb.is_error() || ch == 0x80 {
        return ERR;
    }
    let mut len: u32;
    if ch & 0x80 != 0 {
        let mut cnt = (ch & 0x7f) as i32;
        len = 0;
        if cnt > 4 {
            return ERR;
        }
        while cnt > 0 && bsb.remaining() > 0 {
            let c = bsb.u8().unwrap_or(0);
            len = (len << 8) | c as u32;
            cnt -= 1;
        }
        if cnt > 0 {
            return ERR;
        }
    } else {
        len = ch as u32;
    }
    if len as usize > bsb.remaining() {
        len = bsb.remaining() as u32;
    }
    match bsb.ptr(len as usize) {
        Some(v) => Tlv { pc, tag, len, value: Some(v) },
        None => ERR,
    }
}

/// `ArkimeASNSeq_t`
#[derive(Clone, Copy, Debug)]
pub struct AsnSeq<'a> {
    pub pc: u32,
    pub tag: u32,
    pub len: u32,
    pub value: &'a [u8],
}

/// `arkime_parsers_asn_get_sequence`: up to `max` elements; with `wrapper` the data must be a
/// constructed SEQUENCE (tag 16) whose contents are iterated.
pub fn get_sequence(data: &[u8], max: usize, wrapper: bool) -> Vec<AsnSeq<'_>> {
    let mut out = Vec::new();
    let mut bsb = Bsb::new(data);
    if wrapper {
        let t = get_tlv(&mut bsb);
        if t.pc == 0 || t.tag != 16 {
            return out;
        }
        bsb = Bsb::new(t.value.unwrap_or(&[]));
    }
    while !bsb.is_error() && out.len() < max {
        let t = get_tlv(&mut bsb);
        let Some(v) = t.value else { break };
        out.push(AsnSeq { pc: t.pc, tag: t.tag, len: t.len, value: v });
    }
    out
}

/// `arkime_parsers_asn_sequence_to_string`: primitive -> its bytes; constructed -> first inner value.
pub fn sequence_to_string<'a>(seq: &AsnSeq<'a>) -> Option<&'a [u8]> {
    if seq.pc == 0 {
        return Some(seq.value);
    }
    let mut bsb = Bsb::new(seq.value);
    get_tlv(&mut bsb).value
}

/// `arkime_parsers_asn_sequence_to_int`: big-endian unsigned up to 4 bytes, -1 on error.
pub fn sequence_to_int(seq: &AsnSeq<'_>) -> i32 {
    let mut value = seq.value;
    if seq.pc != 0 {
        let mut bsb = Bsb::new(seq.value);
        match get_tlv(&mut bsb).value {
            Some(v) => value = v,
            None => return -1,
        }
    }
    if value.is_empty() || value.len() > 4 {
        return -1;
    }
    let mut r: i32 = 0;
    for &b in value {
        r = (r << 8) | b as i32;
    }
    r
}

/// `arkime_parsers_asn_decode_oid` into a C buffer of `bufsz` bytes (result is at most `bufsz - 1` chars).
pub fn decode_oid(oid: &[u8], bufsz: usize) -> String {
    let mut out = String::new();
    let mut first = true;
    let mut value: u64 = 0;
    for &b in oid {
        if value & 0xFE00_0000_0000_0000 != 0 {
            break;
        }
        value = (value << 7) | (b & 0x7f) as u64;
        if b & 0x80 != 0 {
            continue;
        }
        if first {
            first = false;
            if value < 40 {
                out = format!("0.{value}");
            } else if value < 80 {
                out = format!("1.{}", value - 40);
            } else {
                out = format!("2.{}", value - 80);
            }
        } else {
            out.push_str(&format!(".{value}"));
        }
        value = 0;
    }
    out.truncate(bufsz.saturating_sub(1));
    out
}

/// glibc `timegm` with field normalisation; `year` is the full year, `mon` 0-based.
pub fn timegm(year: i64, mon: i64, mday: i64, hour: i64, min: i64, sec: i64) -> i64 {
    let y = year + mon.div_euclid(12);
    let m = mon.rem_euclid(12) + 1;
    // days_from_civil (Howard Hinnant)
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468 + (mday - 1);
    days * 86400 + hour * 3600 + min * 60 + sec
}

fn char2num(c: u8) -> i64 {
    if c.is_ascii_digit() { (c - b'0') as i64 } else { 0 }
}
fn str2num(v: &[u8], i: usize) -> i64 {
    char2num(*v.get(i).unwrap_or(&0)) * 10 + char2num(*v.get(i + 1).unwrap_or(&0))
}
fn str4num(v: &[u8], i: usize) -> i64 {
    str2num(v, i) * 100 + str2num(v, i + 2)
}

/// `arkime_parsers_asn_parse_time`: UTCTime (tag 23) / GeneralizedTime (tag 24) -> epoch seconds.
pub fn parse_time(session: &mut Session, tag: u32, value: &[u8]) -> u64 {
    let len = value.len();
    let at = |i: usize| *value.get(i).unwrap_or(&0);
    let mut offset: i64 = 0;
    let val: i64;
    if tag == 23 && len > 12 {
        if len >= 17 && at(12) != b'Z' {
            offset = str2num(value, 13) * 3600 + str2num(value, 15) * 60;
        }
        if at(12) == b'+' {
            offset = -offset;
        }
        let mut year = str2num(value, 0);
        if year < 50 {
            year += 100;
        }
        val = timegm(1900 + year, str2num(value, 2) - 1, str2num(value, 4), str2num(value, 6), str2num(value, 8), str2num(value, 10)) + offset;
    } else if tag == 24 && len >= 10 {
        let year = str4num(value, 0);
        let mon = str2num(value, 4) - 1;
        let mday = str2num(value, 6);
        let hour = str2num(value, 8);
        let (mut min, mut sec) = (0, 0);
        let tz = |c: u8| c == b'Z' || c == b'+' || c == b'-';
        let pos: usize = 'gt: {
            if len < 12 || tz(at(10)) {
                break 'gt 10;
            }
            min = str2num(value, 10);
            if len < 14 || tz(at(12)) {
                break 'gt 12;
            }
            sec = str2num(value, 12);
            if len < 15 || tz(at(14)) {
                break 'gt 14;
            }
            if at(14) == b'.' { 18 } else { 14 }
        };
        let t = timegm(year, mon, mday, hour, min, sec);
        if pos == len {
            val = t;
        } else {
            if pos + 5 <= len && (at(pos) == b'+' || at(pos) == b'-') {
                offset = str2num(value, pos + 1) * 3600 + str2num(value, pos + 3) * 60;
                if at(pos) == b'+' {
                    offset = -offset;
                }
            }
            val = t + offset;
        }
    } else {
        return 0;
    }
    if val < 0 {
        session.add_tag("cert:pre-epoch-time");
        return 0;
    }
    val as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_short_long_and_clamp() {
        let d = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut b = Bsb::new(&d);
        let t = get_tlv(&mut b);
        assert_eq!((t.pc, t.tag, t.len), (1, 16, 3));
        let s = get_sequence(&d, 5, true);
        assert_eq!(s.len(), 1);
        assert_eq!(sequence_to_int(&s[0]), 5);
        // long-form length clamped to the buffer
        let d = [0x04, 0x82, 0x01, 0x00, b'a', b'b'];
        let t = get_tlv(&mut Bsb::new(&d));
        assert_eq!(t.len, 2);
        assert_eq!(t.value, Some(&b"ab"[..]));
        // indefinite length is an error
        assert!(get_tlv(&mut Bsb::new(&[0x30, 0x80, 0])).value.is_none());
        // long-form tag
        let t = get_tlv(&mut Bsb::new(&[0x7f, 0x65, 0x01, 0xaa]));
        assert_eq!((t.pc, t.tag, t.len), (1, 0x65, 1));
        // zero-length value is Some(empty)
        assert_eq!(get_tlv(&mut Bsb::new(&[0x04, 0x00])).value, Some(&[][..]));
    }

    #[test]
    fn oid_and_time() {
        assert_eq!(decode_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01], 100), "1.2.840.113549.1.1.1");
        assert_eq!(decode_oid(&[0x2a, 0x86, 0x48], 5), "1.2.");
        assert_eq!(timegm(1970, 0, 1, 0, 0, 0), 0);
        assert_eq!(timegm(2000, 12, 1, 0, 0, 0), timegm(2001, 0, 1, 0, 0, 0));
        assert_eq!(timegm(2024, 1, 29, 12, 0, 0), 1709208000);
    }

    #[test]
    fn garbage_never_panics() {
        let mut x: u32 = 12345;
        for n in 0..2000 {
            let len = n % 40;
            let d: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let mut b = Bsb::new(&d);
            while b.remaining() > 0 {
                if get_tlv(&mut b).value.is_none() {
                    break;
                }
            }
            for s in get_sequence(&d, 10, n % 2 == 0) {
                let _ = sequence_to_string(&s);
                let _ = sequence_to_int(&s);
            }
            let _ = decode_oid(&d, 64);
        }
    }
}
