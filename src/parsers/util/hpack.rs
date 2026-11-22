//! HPACK header block decoder (RFC 7541) mirroring `nghttp2_hd_inflate_hd2` as used by Arkime's http2 parser.
//!
//! The inflater is incremental across header block fragments (HEADERS + CONTINUATION frames), keeps the
//! dynamic table per direction and, like nghttp2, becomes permanently unusable after an error.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// (code, bit length) for symbols 0..=256 (256 = EOS), extracted from nghttp2's table.
const HUFF: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

const DEFAULT_TABLE_SIZE: usize = 4096;
/// NGHTTP2_HD_MAX_NV: longest name/value accepted.
const MAX_NV: u64 = 65536;
const ENTRY_OVERHEAD: usize = 32;

fn huff_map() -> &'static HashMap<(u8, u32), u16> {
    static M: OnceLock<HashMap<(u8, u32), u16>> = OnceLock::new();
    M.get_or_init(|| HUFF.iter().enumerate().map(|(i, &(code, bits))| ((bits, code), i as u16)).collect())
}

/// Huffman decode a complete string literal. None on EOS in the data or bad padding.
pub fn huff_decode(src: &[u8]) -> Option<Vec<u8>> {
    let map = huff_map();
    let mut out = Vec::with_capacity(src.len() * 8 / 5);
    let mut code: u32 = 0;
    let mut bits: u8 = 0;
    for &b in src {
        for k in (0..8).rev() {
            code = (code << 1) | ((b >> k) & 1) as u32;
            bits += 1;
            if bits >= 5
                && let Some(&sym) = map.get(&(bits, code))
            {
                if sym == 256 {
                    return None;
                }
                out.push(sym as u8);
                code = 0;
                bits = 0;
            } else if bits > 30 {
                return None;
            }
        }
    }
    // padding: at most 7 bits, all ones (a prefix of EOS)
    if bits > 7 || code != (1u32 << bits) - 1 {
        return None;
    }
    Some(out)
}

/// Decoded header: (name, value).
pub type Nv = (Vec<u8>, Vec<u8>);

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Inflater {
    dyn_table: VecDeque<Nv>,
    dyn_size: usize,
    max_size: usize,
    settings_max: usize,
    /// a header field was emitted in the current block (table size updates no longer allowed)
    in_block: bool,
    pending: Vec<u8>,
    pub bad: bool,
}

impl Default for Inflater {
    fn default() -> Self {
        Inflater {
            dyn_table: VecDeque::new(),
            dyn_size: 0,
            max_size: DEFAULT_TABLE_SIZE,
            settings_max: DEFAULT_TABLE_SIZE,
            in_block: false,
            pending: Vec::new(),
            bad: false,
        }
    }
}

enum Step {
    /// need more input
    Incomplete,
    Error,
    /// consumed n bytes, maybe emitted a header
    Ok(usize, Option<Nv>),
}

/// Decode an HPACK integer with an `n`-bit prefix starting at buf[0]. Ok(None) = incomplete.
fn read_int(buf: &[u8], n: u8, max: u64) -> Result<Option<(u64, usize)>, ()> {
    let Some(&first) = buf.first() else { return Ok(None) };
    let mask = (1u16 << n) as u64 - 1;
    let mut v = first as u64 & mask;
    if v < mask {
        if v > max {
            return Err(());
        }
        return Ok(Some((v, 1)));
    }
    let mut shift = 0u32;
    let mut i = 1;
    loop {
        let Some(&b) = buf.get(i) else { return Ok(None) };
        i += 1;
        if shift > 28 {
            return Err(());
        }
        v += ((b & 0x7f) as u64) << shift;
        if v > max || v > u32::MAX as u64 {
            return Err(());
        }
        shift += 7;
        if b & 0x80 == 0 {
            return Ok(Some((v, i)));
        }
    }
}

fn read_str(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, ()> {
    let Some(&first) = buf.first() else { return Ok(None) };
    let huff = first & 0x80 != 0;
    let Some((len, n)) = read_int(buf, 7, MAX_NV)? else { return Ok(None) };
    let len = len as usize;
    if buf.len() < n + len {
        return Ok(None);
    }
    let raw = &buf[n..n + len];
    let s = if huff { huff_decode(raw).ok_or(())? } else { raw.to_vec() };
    Ok(Some((s, n + len)))
}

impl Inflater {
    fn max_index(&self) -> u64 {
        (STATIC.len() + self.dyn_table.len()) as u64
    }

    fn get(&self, idx: u64) -> Option<Nv> {
        let i = idx as usize;
        if i == 0 {
            return None;
        }
        if i <= STATIC.len() {
            let (n, v) = STATIC[i - 1];
            return Some((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        self.dyn_table.get(i - STATIC.len() - 1).cloned()
    }

    fn evict(&mut self, limit: usize) {
        while self.dyn_size > limit {
            match self.dyn_table.pop_back() {
                Some((n, v)) => self.dyn_size -= n.len() + v.len() + ENTRY_OVERHEAD,
                None => {
                    self.dyn_size = 0;
                    break;
                }
            }
        }
    }

    fn add(&mut self, nv: &Nv) {
        let sz = nv.0.len() + nv.1.len() + ENTRY_OVERHEAD;
        if sz > self.max_size {
            self.dyn_table.clear();
            self.dyn_size = 0;
            return;
        }
        self.evict(self.max_size - sz);
        self.dyn_table.push_front(nv.clone());
        self.dyn_size += sz;
    }

    fn step(&mut self, buf: &[u8]) -> Step {
        let b = buf[0];
        macro_rules! tri {
            ($e:expr) => {
                match $e {
                    Err(()) => return Step::Error,
                    Ok(None) => return Step::Incomplete,
                    Ok(Some(x)) => x,
                }
            };
        }
        if b & 0xe0 == 0x20 {
            if self.in_block {
                return Step::Error;
            }
            let (v, n) = tri!(read_int(buf, 5, self.settings_max as u64));
            self.max_size = v as usize;
            self.evict(self.max_size);
            return Step::Ok(n, None);
        }
        if b & 0x80 != 0 {
            let (idx, n) = tri!(read_int(buf, 7, self.max_index()));
            let Some(nv) = (if idx == 0 { None } else { self.get(idx) }) else { return Step::Error };
            self.in_block = true;
            return Step::Ok(n, Some(nv));
        }
        let (prefix, incr) = if b & 0x40 != 0 { (6, true) } else { (4, false) };
        let (idx, mut n) = tri!(read_int(buf, prefix, self.max_index()));
        let name = if idx == 0 {
            let (s, m) = tri!(read_str(&buf[n..]));
            n += m;
            s
        } else {
            match self.get(idx) {
                Some((nm, _)) => nm,
                None => return Step::Error,
            }
        };
        let (value, m) = tri!(read_str(&buf[n..]));
        n += m;
        let nv = (name, value);
        if incr {
            self.add(&nv);
        }
        self.in_block = true;
        Step::Ok(n, Some(nv))
    }

    /// Feed a header block fragment; returns the headers emitted (in order) and whether an error occurred.
    /// With `final_`, the block ends here (`nghttp2_hd_inflate_end_headers`).
    pub fn inflate(&mut self, input: &[u8], final_: bool) -> (Vec<Nv>, bool) {
        let mut out = Vec::new();
        if self.bad {
            return (out, true);
        }
        self.pending.extend_from_slice(input);
        let buf = std::mem::take(&mut self.pending);
        let mut pos = 0;
        while pos < buf.len() {
            match self.step(&buf[pos..]) {
                Step::Ok(n, nv) => {
                    pos += n;
                    if let Some(nv) = nv {
                        out.push(nv);
                    }
                }
                Step::Incomplete => break,
                Step::Error => {
                    self.bad = true;
                    return (out, true);
                }
            }
        }
        if pos < buf.len() {
            if final_ {
                self.bad = true;
                return (out, true);
            }
            self.pending = buf[pos..].to_vec();
        }
        if final_ {
            self.in_block = false;
        }
        (out, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7541_c4() {
        // C.4.1 first request with huffman
        let mut inf = Inflater::default();
        let blk = [0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        let (h, e) = inf.inflate(&blk, true);
        assert!(!e);
        assert_eq!(h[3], (b":authority".to_vec(), b"www.example.com".to_vec()));
        // C.4.2 uses the dynamic table entry
        let blk2 = [0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        let (h, e) = inf.inflate(&blk2, true);
        assert!(!e);
        assert_eq!(h[3], (b":authority".to_vec(), b"www.example.com".to_vec()));
        assert_eq!(h[4], (b"cache-control".to_vec(), b"no-cache".to_vec()));
    }

    #[test]
    fn split_and_errors() {
        let mut inf = Inflater::default();
        let blk = [0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        let (h, e) = inf.inflate(&blk[..6], false);
        assert_eq!((h.len(), e), (3, false));
        let (h, e) = inf.inflate(&blk[6..], true);
        assert_eq!((h.len(), e), (1, false));
        let (_, e) = inf.inflate(&[0x80], true);
        assert!(e);
        let (h, e) = inf.inflate(&[0x82], true);
        assert!(e && h.is_empty());
    }
}
