//! Small glib / libc emulations parsers need for byte-exact parity.

/// glib `mime_base64_rank` lookup: 0xff = not a base64 char, '=' ranks 0.
fn b64_rank(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        b'=' => 0,
        _ => 0xff,
    }
}

/// `g_base64_decode_step` starting from a fresh state (`state = save = 0`).
/// Invalid characters are skipped; '=' suppresses output bytes like glib does.
pub fn base64_decode_step(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let mut v: u32 = 0;
    let mut i = 0;
    let mut last = [0u8; 2];
    for &c in input {
        let rank = b64_rank(c);
        if rank != 0xff {
            last[1] = last[0];
            last[0] = c;
            v = (v << 6) | rank as u32;
            i += 1;
            if i == 4 {
                out.push((v >> 16) as u8);
                if last[1] != b'=' {
                    out.push((v >> 8) as u8);
                }
                if last[0] != b'=' {
                    out.push(v as u8);
                }
                i = 0;
            }
        }
    }
    out
}

/// `g_base64_decode_inplace` on a NUL terminated C string: the decoded bytes overwrite the start of the
/// buffer but are NOT NUL terminated, so the original tail stays behind them. Returns (buffer, decoded_len).
pub fn base64_decode_inplace(s: &[u8]) -> (Vec<u8>, usize) {
    let n = memchr::memchr(0, s).unwrap_or(s.len());
    let mut buf = s[..n].to_vec();
    if n <= 1 {
        return (buf, 0);
    }
    let d = base64_decode_step(&buf);
    let dl = d.len();
    buf[..dl].copy_from_slice(&d);
    (buf, dl)
}

/// `g_uri_unescape_segment(start, end, NULL)`: None on a bad/partial escape or an escaped NUL.
pub fn uri_unescape_segment(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if c == b'%' {
            if i + 2 >= s.len() || !s[i + 1].is_ascii_hexdigit() || !s[i + 2].is_ascii_hexdigit() {
                return None;
            }
            let v = (hexval(s[i + 1]) << 4) | hexval(s[i + 2]);
            if v == 0 {
                return None;
            }
            out.push(v);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    if memchr::memchr(0, &out).is_some() {
        return None;
    }
    Some(out)
}

#[inline]
pub fn hexval(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

/// C `isspace` in the "C" locale.
#[inline]
pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The bytes of a C string (up to the first NUL).
#[inline]
pub fn cstr(s: &[u8]) -> &[u8] {
    match memchr::memchr(0, s) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// `arkime_memcasestr`: `needle` must be lowercase.
pub fn memcasestr(hay: &[u8], needle: &[u8]) -> bool {
    if needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w.iter().zip(needle).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

/// `arkime_atoin`
pub fn atoin(s: &[u8]) -> i32 {
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    if i >= s.len() {
        return 0;
    }
    let mut sign: i32 = 1;
    if s[i] == b'-' {
        sign = -1;
        i += 1;
    } else if s[i] == b'+' {
        i += 1;
    }
    let mut r: i32 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        r = r.wrapping_mul(10).wrapping_add((s[i] - b'0') as i32);
        i += 1;
    }
    sign.wrapping_mul(r)
}

/// libc `atof` on a (C) string: leading whitespace, the longest valid float prefix, else 0.
pub fn atof(s: &[u8]) -> f64 {
    let s = cstr(s);
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let t = &s[i..];
    let mut best = 0.0;
    // try decreasing prefixes; inputs are at most 31 bytes
    for end in (1..=t.len()).rev() {
        if let Ok(st) = std::str::from_utf8(&t[..end]) {
            let ok = st.bytes().all(|c| c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.' | b'e' | b'E'));
            if ok && let Ok(v) = st.parse::<f64>() {
                best = v;
                break;
            }
        }
    }
    best
}

/// glibc `inet_aton` (accepts a/a.b/a.b.c/a.b.c.d with C radix prefixes, trailing whitespace+junk).
pub fn inet_aton(s: &[u8]) -> Option<[u8; 4]> {
    let s = cstr(s);
    let mut parts: Vec<u32> = Vec::with_capacity(4);
    let mut i = 0;
    let at = |i: usize| -> u8 { s.get(i).copied().unwrap_or(0) };
    let val: u64;
    loop {
        if !at(i).is_ascii_digit() {
            return None;
        }
        // strtoul(cp, &end, 0)
        let (mut v, start): (u64, usize);
        let base: u64;
        if at(i) == b'0' && (at(i + 1) == b'x' || at(i + 1) == b'X') && at(i + 2).is_ascii_hexdigit() {
            base = 16;
            start = i + 2;
        } else if at(i) == b'0' {
            base = 8;
            start = i;
        } else {
            base = 10;
            start = i;
        }
        v = 0;
        let mut j = start;
        loop {
            let c = at(j);
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u64,
                b'a'..=b'f' => (c - b'a' + 10) as u64,
                b'A'..=b'F' => (c - b'A' + 10) as u64,
                _ => 99,
            };
            if d >= base {
                break;
            }
            v = v.checked_mul(base)?.checked_add(d)?;
            j += 1;
        }
        if v > 0xffff_ffff {
            return None;
        }
        i = j;
        if at(i) == b'.' {
            if parts.len() > 2 || v > 0xff {
                return None;
            }
            parts.push(v as u32);
            i += 1;
        } else {
            val = v;
            break;
        }
    }
    let c = at(i);
    if !(c == 0 || (c.is_ascii() && is_space(c))) {
        return None;
    }
    let max = [0xffff_ffffu64, 0xff_ffff, 0xffff, 0xff];
    if val > max[parts.len()] {
        return None;
    }
    let mut w: u32 = 0;
    for (k, p) in parts.iter().enumerate() {
        w |= p << (24 - 8 * k);
    }
    w |= val as u32;
    Some(w.to_be_bytes())
}

/// `g_utf8_validate(s, len, &end)`: (valid, length of the valid prefix). NUL is invalid.
pub fn utf8_validate(s: &[u8]) -> (bool, usize) {
    let n = memchr::memchr(0, s).unwrap_or(s.len());
    match std::str::from_utf8(&s[..n]) {
        Ok(_) => (n == s.len(), n),
        Err(e) => (false, e.valid_up_to()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64() {
        assert_eq!(base64_decode_step(b"dXNlcjpwYXNz"), b"user:pass");
        assert_eq!(base64_decode_step(b"YQ=="), b"a");
        let (b, n) = base64_decode_inplace(b"dXNlcjpwYXNz");
        assert_eq!(&b[..n], b"user:pass");
    }

    #[test]
    fn aton() {
        assert_eq!(inet_aton(b"1.2.3.4"), Some([1, 2, 3, 4]));
        assert_eq!(inet_aton(b"1.2.3.4 junk"), Some([1, 2, 3, 4]));
        assert_eq!(inet_aton(b" 1.2.3.4"), None);
        assert_eq!(inet_aton(b"0x7f.1"), Some([127, 0, 0, 1]));
        assert_eq!(inet_aton(b"010.0.0.1"), Some([8, 0, 0, 1]));
        assert_eq!(inet_aton(b"1.2.3.256"), None);
        assert_eq!(inet_aton(b"1.2.3.4.5"), None);
    }

    #[test]
    fn unescape() {
        assert_eq!(uri_unescape_segment(b"a%20b"), Some(b"a b".to_vec()));
        assert_eq!(uri_unescape_segment(b"a%2"), None);
        assert_eq!(uri_unescape_segment(b"a%00"), None);
        assert_eq!(uri_unescape_segment(b"a+b"), Some(b"a+b".to_vec()));
    }
}
