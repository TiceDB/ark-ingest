//! bzip2 decompression (nfdump's BZ2 block compression: each data block is one complete bzip2 stream).
//! Pure Rust, bounds-checked: Huffman tables are validated, the output is capped at `cap`, block and
//! stream CRCs are verified. Concatenated streams are decoded one after the other.

fn err(what: &str) -> String {
    format!("bz2: {what}")
}

struct Bits<'a> {
    b: &'a [u8],
    pos: usize, // bit position
}

impl Bits<'_> {
    fn bit(&mut self) -> Result<u32, String> {
        let byte = *self.b.get(self.pos >> 3).ok_or_else(|| err("input overrun"))?;
        let v = (byte >> (7 - (self.pos & 7))) & 1;
        self.pos += 1;
        Ok(v as u32)
    }
    fn get(&mut self, n: u32) -> Result<u32, String> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Ok(v)
    }
    fn get48(&mut self) -> Result<u64, String> {
        Ok(((self.get(24)? as u64) << 24) | self.get(24)? as u64)
    }
}

fn crc_table() -> &'static [u32; 256] {
    static T: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = (i as u32) << 24;
            for _ in 0..8 {
                c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04c1_1db7 } else { c << 1 };
            }
            *e = c;
        }
        t
    })
}

/// Canonical Huffman decoder (code lengths 1..=20).
struct Huff {
    limit: [i32; 21],
    base: [i32; 21],
    perm: Vec<u16>,
    min_len: u32,
}

impl Huff {
    fn new(lens: &[u8]) -> Result<Huff, String> {
        let min_len = *lens.iter().min().unwrap_or(&1) as u32;
        let max_len = *lens.iter().max().unwrap_or(&1) as u32;
        let mut perm = Vec::with_capacity(lens.len());
        for l in min_len..=max_len {
            for (s, &x) in lens.iter().enumerate() {
                if x as u32 == l {
                    perm.push(s as u16);
                }
            }
        }
        let mut count = [0i32; 22];
        for &l in lens {
            count[l as usize] += 1;
        }
        let mut limit = [-1i32; 21];
        let mut base = [0i32; 21];
        let (mut code, mut idx) = (0i32, 0i32);
        for l in 1..=20usize {
            // codes of length l: code .. code + count[l]
            base[l] = idx - code;
            code += count[l];
            idx += count[l];
            limit[l] = code - 1;
            if code > (1 << l) {
                return Err(err("over-subscribed Huffman table"));
            }
            code <<= 1;
        }
        Ok(Huff { limit, base, perm, min_len })
    }

    fn decode(&self, bits: &mut Bits) -> Result<u16, String> {
        let mut l = self.min_len;
        let mut v = bits.get(l)? as i32;
        loop {
            if l > 20 {
                return Err(err("bad Huffman code"));
            }
            if self.limit[l as usize] >= v && v >= 0 && self.limit[l as usize] >= 0 {
                let i = (self.base[l as usize] + v) as usize;
                return self.perm.get(i).copied().ok_or_else(|| err("bad Huffman code"));
            }
            v = (v << 1) | bits.bit()? as i32;
            l += 1;
        }
    }
}

/// Decompress a bzip2 stream (or several concatenated); output capped at `cap` bytes.
pub fn decompress(src: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut bits = Bits { b: src, pos: 0 };
    loop {
        stream(&mut bits, &mut out, cap)?;
        // streams are byte aligned; anything after the last one must be another stream
        bits.pos = bits.pos.div_ceil(8) * 8;
        if bits.pos / 8 >= src.len() {
            return Ok(out);
        }
    }
}

fn stream(bits: &mut Bits, out: &mut Vec<u8>, cap: usize) -> Result<(), String> {
    if bits.get(24)? != 0x425a68 {
        return Err(err("bad stream magic"));
    }
    let level = bits.get(8)?;
    if !(b'1' as u32..=b'9' as u32).contains(&level) {
        return Err(err("bad block size"));
    }
    let max_block = (level - b'0' as u32) as usize * 100_000;
    let mut combined = 0u32;
    let mut tt: Vec<u32> = Vec::new();
    loop {
        let magic = bits.get48()?;
        if magic == 0x1772_4538_5090 {
            let crc = bits.get(32)?;
            if crc != combined {
                return Err(err("stream CRC mismatch"));
            }
            return Ok(());
        }
        if magic != 0x3141_5926_5359 {
            return Err(err("bad block magic"));
        }
        let want_crc = bits.get(32)?;
        let start = out.len();
        block(bits, out, cap, max_block, &mut tt)?;
        let t = crc_table();
        let mut crc = 0xffff_ffffu32;
        for &b in &out[start..] {
            crc = (crc << 8) ^ t[((crc >> 24) as u8 ^ b) as usize];
        }
        let crc = !crc;
        if crc != want_crc {
            return Err(err("block CRC mismatch"));
        }
        combined = combined.rotate_left(1) ^ crc;
    }
}

fn block(bits: &mut Bits, out: &mut Vec<u8>, cap: usize, max_block: usize, tt: &mut Vec<u32>) -> Result<(), String> {
    if bits.bit()? != 0 {
        return Err(err("randomised blocks are not supported"));
    }
    let orig_ptr = bits.get(24)? as usize;
    // symbol map
    let used16 = bits.get(16)?;
    let mut seq_to_unseq: Vec<u8> = Vec::with_capacity(256);
    for i in 0..16 {
        if used16 & (0x8000 >> i) != 0 {
            let u = bits.get(16)?;
            for j in 0..16 {
                if u & (0x8000 >> j) != 0 {
                    seq_to_unseq.push((i * 16 + j) as u8);
                }
            }
        }
    }
    if seq_to_unseq.is_empty() {
        return Err(err("no symbols in use"));
    }
    let alpha = seq_to_unseq.len() + 2;
    let ngroups = bits.get(3)? as usize;
    if !(2..=6).contains(&ngroups) {
        return Err(err("bad number of Huffman groups"));
    }
    let nsel = bits.get(15)? as usize;
    if nsel == 0 {
        return Err(err("no selectors"));
    }
    let mut mtf_groups: Vec<u8> = (0..ngroups as u8).collect();
    let mut selectors = Vec::with_capacity(nsel.min(18002));
    for _ in 0..nsel {
        let mut j = 0usize;
        while bits.bit()? == 1 {
            j += 1;
            if j >= ngroups {
                return Err(err("bad selector"));
            }
        }
        let v = mtf_groups[j];
        mtf_groups.copy_within(0..j, 1);
        mtf_groups[0] = v;
        // bzip2 >= 1.0.8 ignores selectors beyond the 18002 maximum
        if selectors.len() < 18002 {
            selectors.push(v);
        }
    }
    let mut tables = Vec::with_capacity(ngroups);
    for _ in 0..ngroups {
        let mut lens = vec![0u8; alpha];
        let mut cur = bits.get(5)? as i32;
        for l in lens.iter_mut() {
            loop {
                if !(1..=20).contains(&cur) {
                    return Err(err("bad code length"));
                }
                if bits.bit()? == 0 {
                    break;
                }
                if bits.bit()? == 0 {
                    cur += 1;
                } else {
                    cur -= 1;
                }
            }
            *l = cur as u8;
        }
        tables.push(Huff::new(&lens)?);
    }
    // MTF / RLE2 decode into tt (byte values), counting occurrences
    let eob = (alpha - 1) as u16;
    let mut mtf: Vec<u8> = (0..=255u8).collect();
    let mut counts = [0u32; 256];
    tt.clear();
    let mut group_pos = 0usize;
    let mut sel_idx = 0usize;
    let mut table = &tables[0];
    let (mut run, mut run_w) = (0usize, 1usize);
    loop {
        if group_pos == 0 {
            let s = *selectors.get(sel_idx).ok_or_else(|| err("selectors exhausted"))? as usize;
            table = tables.get(s).ok_or_else(|| err("bad selector"))?;
            sel_idx += 1;
            group_pos = 50;
        }
        group_pos -= 1;
        let sym = table.decode(bits)?;
        if sym <= 1 {
            // RUNA / RUNB
            run += run_w << sym;
            run_w <<= 1;
            if run > max_block {
                return Err(err("run too long"));
            }
            continue;
        }
        if run > 0 {
            let b = seq_to_unseq[mtf[0] as usize % seq_to_unseq.len()];
            if tt.len() + run > max_block {
                return Err(err("block too long"));
            }
            counts[b as usize] += run as u32;
            tt.extend(std::iter::repeat_n(b as u32, run));
            run = 0;
            run_w = 1;
        }
        if sym == eob {
            break;
        }
        let i = (sym - 1) as usize;
        if i >= seq_to_unseq.len() {
            return Err(err("bad MTF index"));
        }
        let v = mtf[i];
        mtf.copy_within(0..i, 1);
        mtf[0] = v;
        let b = seq_to_unseq[v as usize];
        if tt.len() >= max_block {
            return Err(err("block too long"));
        }
        counts[b as usize] += 1;
        tt.push(b as u32);
    }
    let n = tt.len();
    if n == 0 {
        return Ok(());
    }
    if orig_ptr >= n {
        return Err(err("bad origPtr"));
    }
    // inverse BWT: tt[i] low 8 bits = byte, high 24 bits = link
    let mut cum = [0u32; 256];
    let mut s = 0u32;
    for (c, &k) in counts.iter().enumerate() {
        cum[c] = s;
        s += k;
    }
    for i in 0..n {
        let b = (tt[i] & 0xff) as usize;
        let j = cum[b] as usize;
        cum[b] += 1;
        tt[j] |= (i as u32) << 8;
    }
    // undo the initial RLE (4 equal bytes + count)
    let mut p = tt[orig_ptr] >> 8;
    let mut last: i32 = -1;
    let mut same = 0;
    for _ in 0..n {
        let e = tt[p as usize];
        let b = (e & 0xff) as u8;
        p = e >> 8;
        if same == 4 {
            if out.len() + b as usize > cap {
                return Err(err("output larger than limit"));
            }
            out.extend(std::iter::repeat_n(last as u8, b as usize));
            same = 0;
            last = -1;
            continue;
        }
        if out.len() >= cap {
            return Err(err("output larger than limit"));
        }
        out.push(b);
        if b as i32 == last {
            same += 1;
        } else {
            same = 1;
            last = b as i32;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::decompress;

    // `printf 'hello hello hello hello aaaaaaaaaaaa' | bzip2 -9`
    const HELLO: &[u8] = &[
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x31, 0x83, 0xff, 0x79, 0x00, 0x00, 0x08, 0x51, 0x00, 0x00, 0x40, 0x40, 0x00,
        0x22, 0x44, 0xa0, 0x00, 0x31, 0x0c, 0x00, 0x55, 0x00, 0x57, 0x13, 0x17, 0xa4, 0xc6, 0x69, 0xc3, 0xc5, 0xdc, 0x91, 0x4e, 0x14, 0x24, 0x0c,
        0x60, 0xff, 0xde, 0x40,
    ];

    #[test]
    fn known_stream_and_garbage() {
        assert_eq!(decompress(HELLO, 1 << 20).unwrap(), b"hello hello hello hello aaaaaaaaaaaa");
        for n in 0..HELLO.len() {
            assert!(decompress(&HELLO[..n], 1 << 20).is_err());
        }
        let mut x = HELLO.to_vec();
        for i in 4..x.len() {
            x[i] ^= 0x10;
            let _ = decompress(&x, 1 << 20);
            x[i] ^= 0x10;
        }
        assert!(decompress(HELLO, 10).is_err());
    }
}
