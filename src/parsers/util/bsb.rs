//! Byte Safe Buffers (capture/bsb.h): the export side (`BsbOut`). The import cursor is `asn1::Bsb`.
//!
//! `Bsb` is the import side: once an import fails the buffer is in error, `remaining()` is 0 and every
//! later import fails too (C sets `end = NULL`). `BsbOut` is the export side over a fixed capacity
//! (the C stack buffer size); `sprintf` needs room for the trailing NUL like `snprintf`.

pub use super::asn1::Bsb;

/// Export buffer with a fixed capacity (the C array size).
#[derive(Clone, Debug)]
pub struct BsbOut {
    pub buf: Vec<u8>,
    cap: usize,
    err: bool,
}

impl BsbOut {
    pub fn new(cap: usize) -> BsbOut {
        BsbOut { buf: Vec::with_capacity(cap.min(4096)), cap, err: false }
    }
    #[inline]
    pub fn is_error(&self) -> bool {
        self.err
    }
    #[inline]
    pub fn not_error(&self) -> bool {
        !self.err
    }
    pub fn set_error(&mut self) {
        self.err = true;
    }
    /// `BSB_LENGTH` (still valid after an error)
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn data(&self) -> &[u8] {
        &self.buf
    }
    /// `BSB_EXPORT_sprintf`: needs `len < room` (snprintf reserves the NUL).
    pub fn sprintf(&mut self, s: &[u8]) {
        if self.err {
            return;
        }
        if s.len() < self.cap - self.buf.len() {
            self.buf.extend_from_slice(s);
        } else {
            self.err = true;
        }
    }
    /// `BSB_EXPORT_u08`
    pub fn u8(&mut self, c: u8) {
        if !self.err && self.buf.len() < self.cap {
            self.buf.push(c);
        } else {
            self.err = true;
        }
    }
    /// `BSB_EXPORT_ptr`
    pub fn ptr(&mut self, s: &[u8]) {
        if !self.err && self.buf.len() + s.len() <= self.cap {
            self.buf.extend_from_slice(s);
        } else {
            self.err = true;
        }
    }
    /// `BSB_EXPORT_rewind`
    pub fn rewind(&mut self, n: usize) {
        if !self.err && n <= self.buf.len() {
            let l = self.buf.len() - n;
            self.buf.truncate(l);
        } else {
            self.err = true;
        }
    }
}

/// `arkime_char_to_hexstr`-style lowercase hex.
pub fn hex_lower(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xf) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_sprintf_reserves_nul() {
        let mut o = BsbOut::new(4);
        o.sprintf(b"abc");
        assert!(o.not_error());
        o.sprintf(b"");
        assert!(o.not_error());
        o.sprintf(b"d");
        assert!(o.is_error());
        let mut o = BsbOut::new(3);
        o.sprintf(b"abc");
        assert!(o.is_error());
        assert_eq!(o.len(), 0);
    }

    #[test]
    fn rewind_and_shrink() {
        let mut o = BsbOut::new(10);
        o.rewind(1);
        assert!(o.is_error());
        let d = [0u8; 10];
        let mut b = Bsb::new(&d);
        b.skip(2);
        b.rewind(1);
        b.skip(1);
        b.shrink_remaining(3);
        assert_eq!(b.remaining(), 3);
        b.shrink_remaining(30);
        assert_eq!(b.remaining(), 3);
    }
}
