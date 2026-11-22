//! LZO1X decompression (the format `lzo1x_1_compress` / minilzo writes; nfdump's LZO block compression).
//! A bounds-checked port of the reference `lzo1x_decompress_safe`: every input read and output write
//! is checked, back references may not reach before the output start, output is capped at `cap`.

fn err(what: &str) -> String {
    format!("lzo: {what}")
}

struct In<'a> {
    b: &'a [u8],
    i: usize,
}

impl In<'_> {
    fn byte(&mut self) -> Result<usize, String> {
        let v = *self.b.get(self.i).ok_or_else(|| err("input overrun"))?;
        self.i += 1;
        Ok(v as usize)
    }
    fn le16(&mut self) -> Result<usize, String> {
        let lo = self.byte()?;
        Ok(lo | (self.byte()? << 8))
    }
    /// Run-length extension: `zeros * 255 + base + next byte`.
    fn ext(&mut self, base: usize) -> Result<usize, String> {
        let mut t = base;
        loop {
            let b = self.byte()?;
            if b != 0 {
                return Ok(t + b);
            }
            t += 255;
            if t > (1 << 26) {
                return Err(err("length overflow"));
            }
        }
    }
}

fn literals(inp: &mut In, out: &mut Vec<u8>, n: usize, cap: usize) -> Result<(), String> {
    let s = inp.b.get(inp.i..inp.i + n).ok_or_else(|| err("input overrun"))?;
    if out.len() + n > cap {
        return Err(err("output overrun"));
    }
    out.extend_from_slice(s);
    inp.i += n;
    Ok(())
}

fn copy_match(out: &mut Vec<u8>, dist: usize, n: usize, cap: usize) -> Result<(), String> {
    if dist == 0 || dist > out.len() {
        return Err(err("lookbehind overrun"));
    }
    if out.len() + n > cap {
        return Err(err("output overrun"));
    }
    let start = out.len() - dist;
    for k in 0..n {
        let b = out[start + k];
        out.push(b);
    }
    Ok(())
}

/// Decompress one LZO1X block; the output may not exceed `cap` bytes.
pub fn decompress(src: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(cap.min(src.len().saturating_mul(4)));
    let mut inp = In { b: src, i: 0 };
    // state: 0 = after a match with no trailing literals, 1..3 = that many trailing literals were
    // copied, 4 = after a literal run of >= 4 bytes
    let mut state: usize;
    let first = inp.byte()?;
    if first > 17 {
        let t = first - 17;
        literals(&mut inp, &mut out, t, cap)?;
        state = if t < 4 { t } else { 4 };
    } else {
        inp.i = 0;
        state = 0;
    }
    loop {
        let mut t = inp.byte()?;
        let (dist, len, next);
        if t < 16 {
            if state == 0 {
                // literal run
                if t == 0 {
                    t = inp.ext(15)?;
                }
                literals(&mut inp, &mut out, t + 3, cap)?;
                state = 4;
                continue;
            } else if state != 4 {
                // 2-byte match close behind (after 1..3 trailing literals)
                next = t & 3;
                dist = 1 + (t >> 2) + (inp.byte()? << 2);
                len = 2;
            } else {
                // 3-byte match right after a literal run
                next = t & 3;
                dist = 1 + 0x0800 + (t >> 2) + (inp.byte()? << 2);
                len = 3;
            }
        } else if t >= 64 {
            // M2
            next = t & 3;
            dist = 1 + ((t >> 2) & 7) + (inp.byte()? << 3);
            len = (t >> 5) + 1;
        } else if t >= 32 {
            // M3
            let mut l = t & 31;
            if l == 0 {
                l = inp.ext(31)?;
            }
            len = l + 2;
            let v = inp.le16()?;
            dist = 1 + (v >> 2);
            next = v & 3;
        } else {
            // M4 (16..31), or the end-of-stream marker
            let hi = (t & 8) << 11;
            let mut l = t & 7;
            if l == 0 {
                l = inp.ext(7)?;
            }
            let v = inp.le16()?;
            let d = hi + (v >> 2);
            if d == 0 {
                if l + 2 != 3 {
                    return Err(err("bad end marker"));
                }
                if inp.i != src.len() {
                    return Err(err("trailing input"));
                }
                return Ok(out);
            }
            dist = d + 0x4000;
            len = l + 2;
            next = v & 3;
        }
        copy_match(&mut out, dist, len, cap)?;
        state = next;
        if next > 0 {
            literals(&mut inp, &mut out, next, cap)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::decompress;

    #[test]
    fn known_streams() {
        // python-lzo / liblzo2 lzo1x_1_compress output (no header)
        assert_eq!(decompress(&[0x11, 0, 0], 10).unwrap(), b"");
        let abc = [0x15u8, b'a', b'b', b'c', b'd', 0x11, 0, 0];
        assert_eq!(decompress(&abc, 10).unwrap(), b"abcd");
        // garbage and truncation never panic
        for n in 0..abc.len() {
            let _ = decompress(&abc[..n], 100);
        }
        assert!(decompress(&[0x20, 0xff, 0xff], 100).is_err());
    }
}
