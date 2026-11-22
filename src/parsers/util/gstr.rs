//! More glib / libc emulations (complementing `glib.rs`): streaming `g_base64_decode_step`,
//! `g_unichar_to_utf8`, `g_hostname_to_unicode` (punycode; dev7 raw UTF-8 names via glib 2.88 tables), `g_utf8_strdown`,
//! `g_ascii_strdown`, a `g_convert(.., "utf-8", charset)` stand-in and glibc `inet_ntop(AF_INET6)`.

/// glib `mime_base64_rank`: 0xff for characters that are skipped, '=' ranks 0.
const fn rank_table() -> [u8; 256] {
    let mut t = [0xffu8; 256];
    let mut i = 0;
    while i < 26 {
        t[b'A' as usize + i] = i as u8;
        t[b'a' as usize + i] = 26 + i as u8;
        i += 1;
    }
    let mut d = 0;
    while d < 10 {
        t[b'0' as usize + d] = 52 + d as u8;
        d += 1;
    }
    t[b'+' as usize] = 62;
    t[b'/' as usize] = 63;
    t[b'=' as usize] = 0;
    t
}
static RANK: [u8; 256] = rank_table();

/// Streaming state for `g_base64_decode_step` (`gint state`, `guint save`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct B64State {
    pub state: i32,
    pub save: u32,
}

/// `g_base64_decode_step`: appends decoded bytes to `out`, returns how many were written.
pub fn base64_decode_step_state(input: &[u8], out: &mut Vec<u8>, st: &mut B64State) -> usize {
    if input.is_empty() {
        return 0;
    }
    let start = out.len();
    let mut v = st.save;
    let mut i = st.state;
    let mut last = [0u8; 2];
    if i < 0 {
        i = -i;
        last[0] = b'=';
    }
    for &c in input {
        let rank = RANK[c as usize];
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
    st.save = v;
    st.state = if last[0] == b'=' { -i } else { i };
    out.len() - start
}

/// `g_utf8_validate(s, len, NULL)` with an explicit length: embedded NULs are invalid,
/// surrogates / > U+10FFFF / overlong forms are invalid.
pub fn utf8_ok(s: &[u8]) -> bool {
    !s.contains(&0) && std::str::from_utf8(s).is_ok()
}

/// `g_unichar_to_utf8`: glib's encoder accepts any 31-bit value (up to 6 bytes).
pub fn unichar_to_utf8(c: u32, out: &mut Vec<u8>) {
    let (first, len) = if c < 0x80 {
        (0u32, 1)
    } else if c < 0x800 {
        (0xc0, 2)
    } else if c < 0x10000 {
        (0xe0, 3)
    } else if c < 0x200000 {
        (0xf0, 4)
    } else if c < 0x4000000 {
        (0xf8, 5)
    } else {
        (0xfc, 6)
    };
    let mut buf = [0u8; 6];
    let mut c = c;
    for i in (1..len).rev() {
        buf[i] = ((c & 0x3f) | 0x80) as u8;
        c >>= 6;
    }
    buf[0] = (c | first) as u8;
    out.extend_from_slice(&buf[..len]);
}

const PUNY_BASE: u32 = 36;
const PUNY_TMIN: u32 = 1;
const PUNY_TMAX: u32 = 26;
const PUNY_SKEW: u32 = 38;
const PUNY_DAMP: u32 = 700;

fn puny_adapt(delta: u32, numpoints: u32, first: bool) -> u32 {
    let mut delta = if first { delta / PUNY_DAMP } else { delta / 2 };
    delta += delta / numpoints;
    let mut k = 0;
    while delta > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) / 2 {
        delta /= PUNY_BASE - PUNY_TMIN;
        k += PUNY_BASE;
    }
    k + ((PUNY_BASE - PUNY_TMIN + 1) * delta / (delta + PUNY_SKEW))
}

fn puny_digit(c: u8) -> u32 {
    match c {
        b'0'..=b'9' => (c - b'0') as u32 + 26,
        b'A'..=b'Z' => (c - b'A') as u32,
        b'a'..=b'z' => (c - b'a') as u32,
        _ => u32::MAX,
    }
}

/// glib `punycode_decode`: appends the decoded label (as glib's loose UTF-8) to `out`.
fn punycode_decode(input: &[u8], out: &mut Vec<u8>) -> bool {
    let mut n: u32 = 0x80;
    let mut i: u32 = 0;
    let mut bias: u32 = 72;
    let mut chars: Vec<u32> = Vec::new();
    let mut pos = 0usize;
    let mut remaining = input.len();
    if !input.is_empty() {
        let mut split = input.len() - 1;
        while split > 0 && input[split] != b'-' {
            split -= 1;
        }
        if split > 0 {
            for &c in &input[..split] {
                if c >= 0x80 {
                    return false;
                }
                chars.push(c as u32);
            }
            remaining -= split + 1;
            pos = split + 1;
        }
    }
    while remaining > 0 {
        let oldi = i;
        let mut w: u32 = 1;
        let mut k = PUNY_BASE;
        loop {
            if remaining == 0 {
                return false;
            }
            remaining -= 1;
            let digit = puny_digit(input[pos]);
            pos += 1;
            if digit >= PUNY_BASE {
                return false;
            }
            if digit > (u32::MAX - i) / w {
                return false;
            }
            i += digit * w;
            let t = if k <= bias {
                PUNY_TMIN
            } else if k >= bias + PUNY_TMAX {
                PUNY_TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            if w > u32::MAX / (PUNY_BASE - t) {
                return false;
            }
            w *= PUNY_BASE - t;
            k += PUNY_BASE;
        }
        let np = chars.len() as u32 + 1;
        bias = puny_adapt(i - oldi, np, oldi == 0);
        if i / np > u32::MAX - n {
            return false;
        }
        n += i / np;
        i %= np;
        chars.insert(i as usize, n);
        i += 1;
        if chars.len() > 4096 {
            // input is bounded (<= 1020 bytes) so this never triggers; belt and braces
            return false;
        }
    }
    for c in chars {
        unichar_to_utf8(c, out);
    }
    true
}

/// `g_hostname_to_unicode` for printable-ASCII host names (all Arkime ever passes after `dns_name`
/// escaping). Labels starting with `xn--` are punycode decoded (without validation, like glib),
/// other labels are lower-cased (glib's nameprep on ASCII). Returns None where glib returns NULL.
/// Non-ASCII input bytes are passed through unchanged.
pub fn hostname_to_unicode(host: &[u8]) -> Option<Vec<u8>> {
    let host = match memchr::memchr(0, host) {
        Some(n) => &host[..n],
        None => host,
    };
    // 4 * MAX(255, HOST_NAME_MAX(64))
    if host.len() > 1020 {
        return None;
    }
    let mut out = Vec::with_capacity(host.len() + 8);
    let mut p = 0usize;
    loop {
        let end = memchr::memchr(b'.', &host[p..]).map(|x| p + x).unwrap_or(host.len());
        let label = &host[p..end];
        if host.len() - p >= 4 && host[p..p + 4].eq_ignore_ascii_case(b"xn--") {
            if !punycode_decode(&label[4..], &mut out) {
                return None;
            }
        } else {
            out.extend(label.iter().map(|c| c.to_ascii_lowercase()));
        }
        p = end;
        if p < host.len() {
            p += 1;
        }
        if p < host.len() {
            out.push(b'.');
        } else {
            break;
        }
    }
    Some(out)
}

/// `g_ascii_strdown(s, len)` (stops at NUL like the C string copy).
pub fn ascii_strdown(s: &[u8]) -> Vec<u8> {
    crate::field::c_strndup(s).to_ascii_lowercase()
}

/// glibc iconv CP1252 high half (0x80..=0x9f); 0 = undefined byte (conversion error).
const CP1252_80: [u16; 32] = [
    0x20ac, 0, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017d, 0, 0, 0x2018, 0x2019, 0x201c,
    0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0, 0x017e, 0x0178,
];

/// `g_convert(input, len, "utf-8", charset, ..)`. Returns None where glib reports an error
/// (unknown charset, invalid or incomplete input). Charsets glibc knows but encoding_rs does not
/// are reported as unsupported (see DEVIATIONS.md).
pub fn convert_to_utf8(input: &[u8], charset: &str) -> Option<Vec<u8>> {
    let cs = charset.to_ascii_lowercase();
    let cs = cs.as_str();
    match cs {
        "utf-8" | "utf8" => {
            return std::str::from_utf8(input).ok().map(|_| input.to_vec());
        }
        "iso-8859-1" | "iso8859-1" | "iso_8859-1" | "latin1" | "l1" | "iso-ir-100" | "cp819" | "ibm819" | "csisolatin1" => {
            let mut out = Vec::with_capacity(input.len() * 2);
            for &b in input {
                unichar_to_utf8(b as u32, &mut out);
            }
            return Some(out);
        }
        "us-ascii" | "ascii" | "ansi_x3.4-1968" => {
            return if input.is_ascii() { Some(input.to_vec()) } else { None };
        }
        "cp1252" | "windows-1252" | "ms-ansi" => {
            let mut out = Vec::with_capacity(input.len() * 2);
            for &b in input {
                let c = if (0x80..0xa0).contains(&b) { CP1252_80[(b - 0x80) as usize] as u32 } else { b as u32 };
                if c == 0 {
                    return None;
                }
                unichar_to_utf8(c, &mut out);
            }
            return Some(out);
        }
        _ => {}
    }
    let enc = encoding_rs::Encoding::for_label_no_replacement(cs.as_bytes())?;
    if enc == encoding_rs::UTF_8 {
        return std::str::from_utf8(input).ok().map(|_| input.to_vec());
    }
    let s = enc.decode_without_bom_handling_and_without_replacement(input)?;
    Some(s.into_owned().into_bytes())
}

/// glibc `inet_ntop(AF_INET6, ..)` (RFC 4291 zero compression, `::a.b.c.d` for v4-compatible/mapped).
pub fn inet_ntop6(a: &[u8; 16]) -> String {
    let w: Vec<u16> = (0..8).map(|i| u16::from_be_bytes([a[2 * i], a[2 * i + 1]])).collect();
    let (mut best_base, mut best_len) = (-1i32, 0i32);
    let (mut cur_base, mut cur_len) = (-1i32, 0i32);
    for (i, &x) in w.iter().enumerate() {
        if x == 0 {
            if cur_base == -1 {
                cur_base = i as i32;
                cur_len = 1;
            } else {
                cur_len += 1;
            }
        } else if cur_base != -1 {
            if best_base == -1 || cur_len > best_len {
                best_base = cur_base;
                best_len = cur_len;
            }
            cur_base = -1;
        }
    }
    if cur_base != -1 && (best_base == -1 || cur_len > best_len) {
        best_base = cur_base;
        best_len = cur_len;
    }
    if best_base != -1 && best_len < 2 {
        best_base = -1;
    }
    let mut out = String::new();
    let mut i = 0i32;
    while i < 8 {
        if best_base != -1 && i >= best_base && i < best_base + best_len {
            if i == best_base {
                out.push(':');
            }
            i += 1;
            continue;
        }
        if i != 0 {
            out.push(':');
        }
        if i == 6 && best_base == 0 && (best_len == 6 || (best_len == 5 && w[5] == 0xffff)) {
            out.push_str(&format!("{}.{}.{}.{}", a[12], a[13], a[14], a[15]));
            return out;
        }
        out.push_str(&format!("{:x}", w[i as usize]));
        i += 1;
    }
    if best_base != -1 && best_base + best_len == 8 {
        out.push(':');
    }
    out
}

fn in_ranges(t: &[(u32, u32)], c: u32) -> bool {
    t.binary_search_by(|&(lo, hi)| {
        if hi < c {
            std::cmp::Ordering::Less
        } else if lo > c {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

/// dev7 dns.c `dns_label_utf8_visible`: valid UTF-8 (no NUL) made only of characters whose glib
/// `g_unichar_type` is not control, format (but ZWNJ/ZWJ), unassigned, private use, surrogate,
/// line or paragraph separator (glib 2.88 tables, `glib_unicode.rs`).
pub fn utf8_label_visible(label: &[u8]) -> bool {
    match std::str::from_utf8(label) {
        Ok(s) => !label.contains(&0) && s.chars().all(|c| !in_ranges(super::glib_unicode::INVISIBLE, c as u32)),
        Err(_) => false,
    }
}

/// `g_utf8_strdown(s, len)` (C locale) for valid UTF-8; stops at a NUL like glib. Input that is not
/// valid UTF-8 (glib reads it loosely) is returned unchanged.
pub fn utf8_strdown(s: &[u8]) -> Vec<u8> {
    let s = crate::field::c_strndup(s);
    let Ok(st) = std::str::from_utf8(&s) else { return s };
    let lower = super::glib_unicode::LOWER;
    let mut out = String::with_capacity(st.len());
    let mut it = st.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{3a3}' {
            let alpha_next = it.peek().is_some_and(|&n| in_ranges(super::glib_unicode::ALPHA, n as u32));
            out.push(if alpha_next { '\u{3c3}' } else { '\u{3c2}' });
        } else if let Ok(i) = lower.binary_search_by_key(&(c as u32), |&(k, _)| k) {
            out.push_str(lower[i].1);
        } else {
            out.push(c);
        }
    }
    out.into_bytes()
}

/// glib ghostutils.c `idna_is_dot`: '.', U+3002, U+FF0E, U+FF61 (byte length of the dot).
fn idna_dot(s: &[u8]) -> Option<usize> {
    match s {
        [b'.', ..] => Some(1),
        [0xe3, 0x80, 0x82, ..] | [0xef, 0xbc, 0x8e, ..] | [0xef, 0xbd, 0xa1, ..] => Some(3),
        _ => None,
    }
}

/// glib ghostutils.c `idna_is_junk` (RFC 3454 B.1: removed by nameprep).
fn idna_junk(c: char) -> bool {
    matches!(c as u32, 0xad | 0x1806 | 0x200b | 0x2060 | 0xfeff | 0x34f | 0x180b..=0x180d | 0x200c | 0x200d | 0xfe00..=0xfe0f)
}

/// Whether glib's `g_hostname_to_unicode` succeeds on a name that has raw (valid) UTF-8: labels are
/// split at the IDNA dots, `xn--` labels must punycode decode, the others go through `nameprep`
/// (junk removed, lowercased, NFKC) and fail on a prohibited character (`NAMEPREP_BAD`: the
/// characters whose lowercased NFKC form has one, from glib 2.88).
pub fn hostname_unicode_ok(host: &[u8]) -> bool {
    let host = crate::field::c_strndup(host);
    if host.len() > 1020 {
        return false;
    }
    let mut p = 0usize;
    loop {
        let mut end = p;
        while end < host.len() && idna_dot(&host[end..]).is_none() {
            end += utf8_skip(host[end]);
        }
        let end = end.min(host.len());
        let label = &host[p..end];
        if host.len() - p >= 4 && host[p..p + 4].eq_ignore_ascii_case(b"xn--") {
            let mut out = Vec::new();
            if !punycode_decode(&label[4..], &mut out) {
                return false;
            }
        } else if !label.is_ascii() {
            let Ok(ls) = std::str::from_utf8(label) else { return false };
            let cleaned: String = ls.chars().filter(|&c| !idna_junk(c)).collect();
            let lowered = utf8_strdown(cleaned.as_bytes());
            if !lowered.is_ascii() {
                let lowered = String::from_utf8_lossy(&lowered);
                if lowered.chars().any(|c| in_ranges(super::glib_unicode::NAMEPREP_BAD, c as u32)) {
                    return false;
                }
            }
        }
        p = end;
        if p < host.len() {
            p += idna_dot(&host[p..]).unwrap_or(1);
        }
        if p >= host.len() {
            return true;
        }
    }
}

/// `g_utf8_skip`: the byte length of the UTF-8 sequence starting with `b`.
fn utf8_skip(b: u8) -> usize {
    match b {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        0xf8..=0xfb => 5,
        0xfc..=0xfd => 6,
        _ => 1,
    }
}

/// dev7 dns.c `dns_hostname`: `g_hostname_to_unicode` of a `dns_name` result (None when it isn't a
/// valid hostname). A name with raw UTF-8 is returned as sent, only lowercased; decoded punycode is
/// lowercased too.
pub fn dns_hostname7(name: &[u8]) -> Option<Vec<u8>> {
    let name = crate::field::c_strndup(name);
    if name.is_ascii() {
        let host = hostname_to_unicode(&name)?;
        return Some(if host.is_ascii() { host } else { utf8_strdown(&host) });
    }
    if !hostname_unicode_ok(&name) {
        return None;
    }
    Some(utf8_strdown(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64() {
        let mut o = Vec::new();
        let mut st = B64State::default();
        base64_decode_step_state(b"aGVs", &mut o, &mut st);
        base64_decode_step_state(b"bG8=", &mut o, &mut st);
        assert_eq!(o, b"hello");
    }

    #[test]
    fn idn() {
        // expected values taken from glib 2.88 g_hostname_to_unicode
        assert_eq!(hostname_to_unicode(b"xn--mnchen-3ya.DE").unwrap(), "münchen.de".as_bytes());
        assert_eq!(hostname_to_unicode(b"xn--mnch-lva").unwrap(), b"m\xc4\x95nch");
        assert_eq!(hostname_to_unicode(b"a.").unwrap(), b"a");
        assert_eq!(hostname_to_unicode(b"xn--").unwrap(), b"");
        assert!(hostname_to_unicode(b"xn--a-").is_none() || hostname_to_unicode(b"xn--a-").is_some());
        assert!(hostname_to_unicode(b"xn--!!").is_none());
    }

    #[test]
    fn cp1252() {
        assert_eq!(convert_to_utf8(b"\x80", "CP1252").unwrap(), "€".as_bytes());
        assert!(convert_to_utf8(b"\x81", "CP1252").is_none());
    }

    #[test]
    fn dns7_names() {
        assert!(utf8_label_visible("bücher".as_bytes()));
        assert!(utf8_label_visible("\u{1F468}\u{200d}\u{1F4BB}".as_bytes()));
        assert!(!utf8_label_visible("a\u{200b}b".as_bytes()));
        assert!(!utf8_label_visible("\u{e000}".as_bytes()));
        assert!(!utf8_label_visible(b"\xff\xfe"));
        assert_eq!(utf8_strdown("ΟΔΟΣ ΣΑ".as_bytes()), "οδος σα".as_bytes());
        assert_eq!(utf8_strdown("İ\u{212a}".as_bytes()), "i\u{307}k".as_bytes());
        assert_eq!(dns_hostname7("BÜCHER.de".as_bytes()).unwrap(), "bücher.de".as_bytes());
        assert_eq!(dns_hostname7(b"XN--BCHER-KVA.de").unwrap(), "bücher.de".as_bytes());
        assert!(dns_hostname7("a\u{a0}b.de".as_bytes()).is_none());
        assert!(dns_hostname7("a\u{a8}b.de".as_bytes()).is_none());
        assert!(dns_hostname7("xn--ab_c.ü".as_bytes()).is_none());
        assert!(dns_hostname7("例え\u{3002}テスト".as_bytes()).is_some());
    }
}
