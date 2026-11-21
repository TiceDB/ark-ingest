//! Read-side emulation of Arkime's `BSB` byte-stream macros (capture/bsb.h), including the sticky
//! error state: once an import fails every later import fails and `remaining()` is 0.
//! Failed imports leave the destination untouched (callers pre-initialise like the C code).

#[derive(Clone, Copy, Debug)]
pub struct Bsb<'a> {
    pub buf: &'a [u8],
    pub pos: usize,
    pub err: bool,
}

impl<'a> Bsb<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Bsb { buf, pos: 0, err: false }
    }
    /// An errored BSB (e.g. the `x` of a failed `BSB_IMPORT_bsb`).
    pub fn error() -> Self {
        Bsb { buf: &[], pos: 0, err: true }
    }
    #[inline]
    pub fn remaining(&self) -> usize {
        if self.err { 0 } else { self.buf.len() - self.pos }
    }
    #[inline]
    pub fn is_error(&self) -> bool {
        self.err
    }
    /// BSB_LENGTH / BSB_POSITION
    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }
    /// Bytes from the work pointer to the end (empty when errored).
    pub fn rest(&self) -> &'a [u8] {
        if self.err { &[] } else { &self.buf[self.pos..] }
    }
    pub fn u8(&mut self) -> Option<u8> {
        if !self.err && self.pos < self.buf.len() {
            self.pos += 1;
            Some(self.buf[self.pos - 1])
        } else {
            self.err = true;
            None
        }
    }
    pub fn u16(&mut self) -> Option<u16> {
        let b = self.ptr(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        let b = self.ptr(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn le16(&mut self) -> Option<u16> {
        let b = self.ptr(2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn le32(&mut self) -> Option<u32> {
        let b = self.ptr(4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// BSB_IMPORT_ptr: None (and error) when fewer than `n` bytes remain.
    pub fn ptr(&mut self, n: usize) -> Option<&'a [u8]> {
        if !self.err && self.buf.len() - self.pos >= n {
            self.pos += n;
            Some(&self.buf[self.pos - n..self.pos])
        } else {
            self.err = true;
            None
        }
    }
    /// BSB_IMPORT_skip
    pub fn skip(&mut self, n: usize) {
        let _ = self.ptr(n);
    }
    /// BSB_IMPORT_rewind
    pub fn rewind(&mut self, n: usize) {
        if !self.err && self.pos >= n {
            self.pos -= n;
        } else {
            self.err = true;
        }
    }
    /// BSB_IMPORT_bsb
    pub fn sub(&mut self, n: usize) -> Bsb<'a> {
        match self.ptr(n) {
            Some(b) => Bsb::new(b),
            None => Bsb::error(),
        }
    }
    /// BSB_PEEK (None for -1)
    pub fn peek(&self) -> Option<u8> {
        if !self.err && self.pos < self.buf.len() { Some(self.buf[self.pos]) } else { None }
    }
}
