//! JSON string escaping exactly like Arkime's `arkime_db_js0n_str` (db.c).
//!
//! * Bytes 0x20..0x7f (except `"` and `\`) pass through.
//! * With `utf8 == true`, well-formed UTF-8 sequences (no overlongs, surrogates or
//!   > U+10FFFF) pass through unchanged.
//! * `\b \n \r \f \t \" \\` use short escapes, other control bytes `\u00XX`.
//! * Any other byte >= 0x80 is treated as Latin-1 and re-encoded as 2-byte UTF-8.
//! * The quoted variant stops at the first NUL byte (C string semantics).

#[inline]
fn at(s: &[u8], i: usize) -> u8 {
    if i < s.len() { s[i] } else { 0 }
}

fn escape_into(out: &mut Vec<u8>, s: &[u8], utf8: bool, stop_at_nul: bool) {
    let end = if stop_at_nul { memchr::memchr(0, s).unwrap_or(s.len()) } else { s.len() };
    let s = &s[..end];
    let mut i = 0;
    while i < end {
        let start = i;
        while i < end {
            let c = s[i];
            if (0x20..0x80).contains(&c) && c != b'"' && c != b'\\' {
                i += 1;
                continue;
            }
            if utf8 {
                let c1 = at(s, i + 1);
                let c2 = at(s, i + 2);
                let c3 = at(s, i + 3);
                let cont = |x: u8| (x & 0xc0) == 0x80;
                if (c & 0xf8) == 0xf0
                    && i + 3 < end
                    && cont(c1)
                    && cont(c2)
                    && cont(c3)
                    && c <= 0xf4
                    && !(c == 0xf0 && c1 < 0x90)
                    && !(c == 0xf4 && c1 > 0x8f)
                {
                    i += 4;
                    continue;
                }
                if (c & 0xf0) == 0xe0 && i + 2 < end && cont(c1) && cont(c2) && !(c == 0xe0 && c1 < 0xa0) && !(c == 0xed && c1 > 0x9f) {
                    i += 3;
                    continue;
                }
                if (c & 0xe0) == 0xc0 && c >= 0xc2 && i + 1 < end && cont(c1) {
                    i += 2;
                    continue;
                }
            }
            break;
        }
        if i > start {
            out.extend_from_slice(&s[start..i]);
        }
        if i >= end {
            break;
        }
        let c = s[i];
        match c {
            0x08 => out.extend_from_slice(b"\\b"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            _ => {
                if c < 32 {
                    out.extend_from_slice(format!("\\u{:04x}", c).as_bytes());
                } else {
                    out.push(0xc0 | (c >> 6));
                    out.push(0x80 | (c & 0x3f));
                }
            }
        }
        i += 1;
    }
}

/// `arkime_db_js0n_str`: quoted, stops at NUL.
pub fn js0n_str(out: &mut Vec<u8>, s: &[u8], utf8: bool) {
    out.push(b'"');
    escape_into(out, s, utf8, true);
    out.push(b'"');
}

/// `arkime_db_js0n_str_unquoted`: explicit length, no quotes, NUL bytes escaped as \u0000.
pub fn js0n_str_unquoted(out: &mut Vec<u8>, s: &[u8], utf8: bool) {
    escape_into(out, s, utf8, false);
}

/// C `%f` formatting.
pub fn fmt_f(f: f64) -> String {
    if f.is_nan() {
        if f.is_sign_negative() { "-nan".into() } else { "nan".into() }
    } else if f.is_infinite() {
        if f < 0.0 { "-inf".into() } else { "inf".into() }
    } else {
        format!("{:.6}", f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(s: &[u8], utf8: bool) -> String {
        let mut o = Vec::new();
        js0n_str(&mut o, s, utf8);
        String::from_utf8(o).unwrap()
    }

    #[test]
    fn ascii_and_escapes() {
        assert_eq!(q(b"abc", false), "\"abc\"");
        assert_eq!(q(b"a\"b\\c", false), "\"a\\\"b\\\\c\"");
        assert_eq!(q(b"\x08\n\r\x0c\t", false), "\"\\b\\n\\r\\f\\t\"");
        assert_eq!(q(b"\x01\x1f", false), "\"\\u0001\\u001f\"");
        assert_eq!(q(b"\x7f", false), "\"\x7f\"");
    }

    #[test]
    fn stops_at_nul() {
        assert_eq!(q(b"ab\0cd", true), "\"ab\"");
        let mut o = Vec::new();
        js0n_str_unquoted(&mut o, b"ab\0cd", true);
        assert_eq!(String::from_utf8(o).unwrap(), "ab\\u0000cd");
    }

    #[test]
    fn latin1_and_utf8() {
        // invalid utf-8 byte -> latin1 re-encoding
        assert_eq!(q(b"\xe9", true), "\"\u{e9}\"");
        assert_eq!(q(b"\xe9", false), "\"\u{e9}\"");
        // valid utf-8 passes only in utf8 mode
        assert_eq!(q("é".as_bytes(), true), "\"é\"");
        assert_eq!(q("é".as_bytes(), false), "\"\u{c3}\u{a9}\"");
        // overlong 2-byte and surrogates rejected
        assert_eq!(q(b"\xc0\x80", true), "\"\u{c0}\u{80}\"");
        assert_eq!(q(b"\xed\xa0\x80", true), "\"\u{ed}\u{a0}\u{80}\"");
        // 4 byte
        assert_eq!(q("😀".as_bytes(), true), "\"😀\"");
        // truncated multi-byte at end
        assert_eq!(q(b"\xe2\x82", true), "\"\u{e2}\u{82}\"");
    }

    #[test]
    fn floats() {
        assert_eq!(fmt_f(1.5), "1.500000");
        assert_eq!(fmt_f(0.1f32 as f64), "0.100000");
    }
}
