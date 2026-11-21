//! Byte Safe Buffers (capture/bsb.h) with the exact C error semantics.
//!
//! `Bsb` is the import side: once an import fails the buffer is in error, `remaining()` is 0 and every
//! later import fails too (C sets `end = NULL`). `BsbOut` is the export side over a fixed capacity
//! (the C stack buffer size); `sprintf` needs room for the trailing NUL like `snprintf`.

/// Reader over `buf[ptr..end]`.
#[derive(Clone, Copy, Debug)]
pub struct Bsb<'a> {
    buf: &'a [u8],
    ptr: usize,
    end: usize,
    err: bool,
}

impl<'a> Bsb<'a> {
    pub fn new(buf: &'a [u8]) -> Bsb<'a> {
        Bsb { buf, ptr: 0, end: buf.len(), err: false }
    }

    /// `BSB_INIT` with a negative size (or NULL buffer): already in error.
    pub fn error() -> Bsb<'a> {
        Bsb { buf: &[], ptr: 0, end: 0, err: true }
    }

    /// `BSB_INIT(b, data, len)` where `len` may be negative / larger than `data`.
    pub fn new_len(data: &'a [u8], len: i64) -> Bsb<'a> {
        if len < 0 {
            return Bsb::error();
        }
        Bsb::new(&data[..(len as usize).min(data.len())])
    }

    #[inline]
    pub fn is_error(&self) -> bool {
        self.err
    }
    #[inline]
    pub fn not_error(&self) -> bool {
        !self.err
    }
    #[inline]
    pub fn set_error(&mut self) {
        self.err = true;
    }
    /// `BSB_REMAINING`
    #[inline]
    pub fn remaining(&self) -> usize {
        if self.err { 0 } else { self.end - self.ptr }
    }
    /// `BSB_LENGTH` / `BSB_POSITION`
    #[inline]
    pub fn position(&self) -> usize {
        self.ptr
    }
    /// `BSB_WORK_PTR` as a slice up to the (pre-error) end.
    #[inline]
    pub fn work(&self) -> &'a [u8] {
        &self.buf[self.ptr.min(self.end)..self.end]
    }
    /// The whole underlying buffer (`BSB_INIT` base).
    #[inline]
    pub fn base(&self) -> &'a [u8] {
        self.buf
    }

    #[inline]
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.err || self.end - self.ptr < n {
            self.err = true;
            return None;
        }
        let s = &self.buf[self.ptr..self.ptr + n];
        self.ptr += n;
        Some(s)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }
    pub fn u24(&mut self) -> Option<u32> {
        self.take(3).map(|s| ((s[0] as u32) << 16) | ((s[1] as u32) << 8) | s[2] as u32)
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }
    /// `BSB_LIMPORT_u16` (little endian)
    pub fn lu16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_le_bytes([s[0], s[1]]))
    }
    /// `BSB_LIMPORT_u32` (little endian)
    pub fn lu32(&mut self) -> Option<u32> {
        self.take(4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// `BSB_IMPORT_skip` (negative sizes move backwards, within the buffer).
    pub fn skip(&mut self, n: i64) {
        if self.err {
            return;
        }
        let np = self.ptr as i64 + n;
        if np < 0 || np > self.end as i64 {
            self.err = true;
        } else {
            self.ptr = np as usize;
        }
    }

    /// `BSB_IMPORT_rewind`
    pub fn rewind(&mut self, n: usize) {
        self.skip(-(n as i64));
    }

    /// `BSB_IMPORT_ptr`
    pub fn ptr(&mut self, n: usize) -> Option<&'a [u8]> {
        self.take(n)
    }

    /// `BSB_IMPORT_bsb`: a sub-buffer of `n` bytes (error buffer on failure).
    pub fn sub(&mut self, n: usize) -> Bsb<'a> {
        match self.take(n) {
            Some(s) => Bsb::new(s),
            None => Bsb::error(),
        }
    }

    /// `BSB_SHRINK_REMAINING`
    pub fn shrink_remaining(&mut self, n: usize) {
        if !self.err && self.ptr + n < self.end {
            self.end = self.ptr + n;
        }
    }
}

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
    fn import_error_is_sticky() {
        let d = [1u8, 2, 3];
        let mut b = Bsb::new(&d);
        assert_eq!(b.u16(), Some(0x0102));
        assert_eq!(b.u16(), None);
        assert!(b.is_error());
        assert_eq!(b.remaining(), 0);
        assert_eq!(b.u8(), None);
    }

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
        b.shrink_remaining(3);
        assert_eq!(b.remaining(), 3);
        b.shrink_remaining(30);
        assert_eq!(b.remaining(), 3);
    }
}
