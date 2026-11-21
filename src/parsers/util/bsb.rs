//! Byte Safe Buffers (capture/bsb.h) with the exact C error semantics.
//!
//! `Bsb` is the import side: once an import fails the buffer is in error, `remaining()` is 0 and every
//! later import fails too (C sets `end = NULL`).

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
    fn rewind_and_shrink() {
        let d = [0u8; 10];
        let mut b = Bsb::new(&d);
        b.skip(2);
        b.shrink_remaining(3);
        assert_eq!(b.remaining(), 3);
        b.shrink_remaining(30);
        assert_eq!(b.remaining(), 3);
    }
}
