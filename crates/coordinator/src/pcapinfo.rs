//! Cheap file inspection at registration time: container format, linktype, first packet timestamp,
//! (for uncompressed files) last packet timestamp from a tail scan, and fingerprints.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

pub const QUICK_FP_CHUNK: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FileInfo {
    /// `pcap` or `pcapng`.
    pub format: &'static str,
    /// `none`, `gzip` or `zstd`.
    pub compression: &'static str,
    pub linktype: Option<u32>,
    pub snaplen: Option<u32>,
    /// First packet timestamp (ns since epoch); `None` for a file without packets.
    pub first_ts: Option<i64>,
    /// Last packet timestamp if it could be found cheaply (uncompressed files only).
    pub last_ts: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
struct IfDesc {
    linktype: u32,
    /// timestamp unit: decimal exponent (10^-n) when `binary == false`, else 2^-n
    resol: u8,
    binary: bool,
    offset_s: i64,
}

impl IfDesc {
    fn ns(self, units: u64) -> i64 {
        let ns: i128 = if self.binary {
            ((units as i128) * 1_000_000_000) >> self.resol.min(127)
        } else if self.resol <= 9 {
            (units as i128) * 10i128.pow(9 - self.resol as u32)
        } else {
            (units as i128) / 10i128.pow((self.resol as u32 - 9).min(30))
        };
        (ns + self.offset_s as i128 * 1_000_000_000) as i64
    }
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Read as many bytes as available up to `buf.len()`.
fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn compression_of(path: &Path) -> io::Result<&'static str> {
    let mut f = File::open(path)?;
    let mut m = [0u8; 4];
    let n = read_full(&mut f, &mut m)?;
    Ok(if n >= 2 && m[0] == 0x1f && m[1] == 0x8b {
        "gzip"
    } else if n == 4 && m == [0x28, 0xb5, 0x2f, 0xfd] {
        "zstd"
    } else {
        "none"
    })
}

fn open_decoded(path: &Path, compression: &str) -> io::Result<Box<dyn Read>> {
    let f = BufReader::with_capacity(256 << 10, File::open(path)?);
    Ok(match compression {
        "gzip" => Box::new(flate2::read::MultiGzDecoder::new(f)),
        "zstd" => Box::new(zstd::stream::read::Decoder::with_buffer(f)?),
        _ => Box::new(f),
    })
}

#[derive(Clone, Copy)]
struct Classic {
    le: bool,
    nano: bool,
    snaplen: u32,
    linktype: u32,
}

impl Classic {
    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
    }
    /// Parse a 16-byte record header: (ts_ns, incl_len, orig_len, frac).
    fn rec(&self, h: &[u8]) -> (i64, u32, u32, u32) {
        let sec = self.u32(&h[0..4]) as i64;
        let frac = self.u32(&h[4..8]);
        let ns = sec * 1_000_000_000 + if self.nano { frac as i64 } else { frac as i64 * 1000 };
        (ns, self.u32(&h[8..12]), self.u32(&h[12..16]), frac)
    }
    fn plausible(&self, h: &[u8], around_ns: Option<i64>) -> Option<(i64, u32)> {
        let (ts, incl, orig, frac) = self.rec(h);
        let max_frac = if self.nano { 1_000_000_000 } else { 1_000_000 };
        let max_len = self.snaplen.clamp(65535, 262_144);
        if frac >= max_frac || incl > max_len || incl == 0 || orig < incl {
            return None;
        }
        if let Some(a) = around_ns {
            // within ~400 days of the first packet
            if (ts - a).abs() > 400 * 86_400 * 1_000_000_000 {
                return None;
            }
        }
        Some((ts, incl))
    }
}

fn parse_classic_header(h: &[u8; 24]) -> Option<Classic> {
    let m = [h[0], h[1], h[2], h[3]];
    let (le, nano) = match u32::from_le_bytes(m) {
        0xa1b2c3d4 => (true, false),
        0xa1b23c4d => (true, true),
        _ => match u32::from_be_bytes(m) {
            0xa1b2c3d4 => (false, false),
            0xa1b23c4d => (false, true),
            _ => return None,
        },
    };
    let mut c = Classic { le, nano, snaplen: 0, linktype: 0 };
    c.snaplen = c.u32(&h[16..20]);
    c.linktype = c.u32(&h[20..24]) & 0x0fff_ffff;
    Some(c)
}

/// Inspect a capture file (transparently decompressing `.gz` / `.zst`).
pub fn inspect(path: &Path, tail_scan_bytes: u64) -> io::Result<FileInfo> {
    let compression = compression_of(path)?;
    let mut r = open_decoded(path, compression)?;
    let mut hdr = [0u8; 24];
    let n = read_full(&mut r, &mut hdr)?;
    if n >= 4 && hdr[0..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        return inspect_pcapng(path, compression, hdr, n, r);
    }
    if n < 24 {
        return Err(bad("file too short for a pcap header"));
    }
    let c = parse_classic_header(&hdr).ok_or_else(|| bad("unknown capture file magic"))?;
    let mut rec = [0u8; 16];
    let first_ts = if read_full(&mut r, &mut rec)? == 16 { Some(c.rec(&rec).0) } else { None };
    let last_ts = match (compression, first_ts) {
        ("none", Some(ft)) => classic_tail_scan(path, &c, ft, tail_scan_bytes).unwrap_or(None),
        _ => None,
    };
    Ok(FileInfo {
        format: "pcap",
        compression,
        linktype: Some(c.linktype),
        snaplen: Some(c.snaplen),
        first_ts,
        last_ts,
    })
}

/// Find the last record of an uncompressed classic pcap. Small files are walked from the start;
/// large ones by finding the earliest offset in the tail window from which a chain of plausible
/// records ends exactly at EOF. Returns `None` when no such chain exists (e.g. truncated tail).
fn classic_tail_scan(path: &Path, c: &Classic, first_ts: i64, window: u64) -> io::Result<Option<i64>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len <= 24 + window {
        let mut buf = vec![];
        f.read_to_end(&mut buf)?;
        let mut p = 24usize;
        let mut last = None;
        while p + 16 <= buf.len() {
            let (ts, incl, _, _) = c.rec(&buf[p..p + 16]);
            let next = p + 16 + incl as usize;
            if next > buf.len() {
                break;
            }
            last = Some(ts);
            p = next;
        }
        return Ok(last);
    }
    let start = len - window;
    f.seek(SeekFrom::Start(start))?;
    let mut buf = vec![0u8; window as usize];
    f.read_exact(&mut buf)?;
    let max_start = buf.len().min(c.snaplen.clamp(65535, 262_144) as usize + 16);
    'cand: for o in 0..max_start {
        let mut p = o;
        let mut last = None;
        let mut count = 0;
        while p + 16 <= buf.len() {
            let Some((ts, incl)) = c.plausible(&buf[p..p + 16], Some(first_ts)) else {
                continue 'cand;
            };
            let next = p + 16 + incl as usize;
            if next > buf.len() {
                continue 'cand;
            }
            last = Some(ts);
            count += 1;
            p = next;
        }
        if p == buf.len() && count >= 2 {
            return Ok(last);
        }
    }
    Ok(None)
}

struct NgSection {
    le: bool,
    ifs: Vec<IfDesc>,
}

impl NgSection {
    fn u16(&self, b: &[u8]) -> u16 {
        if self.le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) }
    }
    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
    }
    fn parse_idb(&self, body: &[u8]) -> IfDesc {
        let mut d = IfDesc { linktype: 0, resol: 6, binary: false, offset_s: 0 };
        if body.len() < 8 {
            return d;
        }
        d.linktype = self.u16(&body[0..2]) as u32;
        let mut p = 8;
        while p + 4 <= body.len() {
            let code = self.u16(&body[p..p + 2]);
            let olen = self.u16(&body[p + 2..p + 4]) as usize;
            let v = &body[(p + 4).min(body.len())..(p + 4 + olen).min(body.len())];
            match code {
                0 => break,
                9 if !v.is_empty() => {
                    d.binary = v[0] & 0x80 != 0;
                    d.resol = v[0] & 0x7f;
                }
                14 if v.len() >= 8 => {
                    let a: [u8; 8] = v[0..8].try_into().unwrap();
                    d.offset_s = if self.le { i64::from_le_bytes(a) } else { i64::from_be_bytes(a) };
                }
                _ => {}
            }
            p += 4 + olen.div_ceil(4) * 4;
        }
        d
    }
    fn epb_ts(&self, body: &[u8]) -> Option<(i64, u32)> {
        if body.len() < 12 {
            return None;
        }
        let ifid = self.u32(&body[0..4]) as usize;
        let units = ((self.u32(&body[4..8]) as u64) << 32) | self.u32(&body[8..12]) as u64;
        let d = self.ifs.get(ifid)?;
        Some((d.ns(units), d.linktype))
    }
}

const MAX_NG_BLOCK: u32 = 64 << 20;

fn inspect_pcapng(
    path: &Path,
    compression: &'static str,
    first24: [u8; 24],
    have: usize,
    mut r: Box<dyn Read>,
) -> io::Result<FileInfo> {
    // Re-assemble a stream that starts with the bytes already read.
    let mut stream: Box<dyn Read + '_> = Box::new(io::Cursor::new(first24[..have].to_vec()).chain(r.as_mut()));
    let mut sec: Option<NgSection> = None;
    let mut first_section_ifs: Option<(bool, Vec<IfDesc>)> = None;
    let mut first: Option<(i64, u32)> = None;
    let mut first_linktype = None;
    let mut sections = 0;
    for _ in 0..100_000 {
        let mut bh = [0u8; 8];
        if read_full(stream.as_mut(), &mut bh)? < 8 {
            break;
        }
        let shb = bh[0..4] == [0x0a, 0x0d, 0x0d, 0x0a];
        if shb {
            let mut bom = [0u8; 4];
            if read_full(stream.as_mut(), &mut bom)? < 4 {
                break;
            }
            let le = match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                _ => return Err(bad("pcapng: bad byte-order magic")),
            };
            if let Some(s) = sec.take()
                && first_section_ifs.is_none()
            {
                first_section_ifs = Some((s.le, s.ifs));
            }
            sections += 1;
            let s = NgSection { le, ifs: vec![] };
            let blen = s.u32(&bh[4..8]);
            if !(28..=MAX_NG_BLOCK).contains(&blen) || !blen.is_multiple_of(4) {
                return Err(bad("pcapng: bad SHB length"));
            }
            io::copy(&mut stream.as_mut().take(blen as u64 - 12), &mut io::sink())?;
            sec = Some(s);
            continue;
        }
        let s = sec.as_mut().ok_or_else(|| bad("pcapng: block before SHB"))?;
        let btype = s.u32(&bh[0..4]);
        let blen = s.u32(&bh[4..8]);
        if !(12..=MAX_NG_BLOCK).contains(&blen) || !blen.is_multiple_of(4) {
            return Err(bad("pcapng: bad block length"));
        }
        let mut body = vec![0u8; blen as usize - 12];
        if read_full(stream.as_mut(), &mut body)? < body.len() {
            break; // truncated
        }
        let mut trailer = [0u8; 4];
        if read_full(stream.as_mut(), &mut trailer)? < 4 {
            break;
        }
        match btype {
            1 => {
                let d = s.parse_idb(&body);
                if first_linktype.is_none() {
                    first_linktype = Some(d.linktype);
                }
                s.ifs.push(d);
            }
            6 => {
                if let Some(t) = s.epb_ts(&body) {
                    first = Some(t);
                    break;
                }
            }
            2 => {
                // obsolete packet block: if_id u16, drops u16, ts_high, ts_low
                if body.len() >= 12 {
                    let ifid = s.u16(&body[0..2]) as usize;
                    let units = ((s.u32(&body[4..8]) as u64) << 32) | s.u32(&body[8..12]) as u64;
                    if let Some(d) = s.ifs.get(ifid) {
                        first = Some((d.ns(units), d.linktype));
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    let first_ifs = first_section_ifs.or_else(|| sec.map(|s| (s.le, s.ifs)));
    let last_ts = if compression == "none" && sections <= 1 && first.is_some() {
        first_ifs.as_ref().and_then(|(le, ifs)| pcapng_tail_ts(path, *le, ifs).ok().flatten())
    } else {
        None
    };
    Ok(FileInfo {
        format: "pcapng",
        compression,
        linktype: first.map(|f| f.1).or(first_linktype),
        snaplen: None,
        first_ts: first.map(|f| f.0),
        last_ts,
    })
}

/// Walk pcapng blocks backwards from EOF using the trailing block length to find the last EPB.
fn pcapng_tail_ts(path: &Path, le: bool, ifs: &[IfDesc]) -> io::Result<Option<i64>> {
    let s = NgSection { le, ifs: ifs.to_vec() };
    let mut f = File::open(path)?;
    let mut pos = f.metadata()?.len();
    for _ in 0..4096 {
        if pos < 12 {
            return Ok(None);
        }
        let mut t = [0u8; 4];
        f.seek(SeekFrom::Start(pos - 4))?;
        f.read_exact(&mut t)?;
        let blen = s.u32(&t) as u64;
        if blen < 12 || !blen.is_multiple_of(4) || blen > pos || blen > MAX_NG_BLOCK as u64 {
            return Ok(None);
        }
        let start = pos - blen;
        f.seek(SeekFrom::Start(start))?;
        let mut h = [0u8; 8];
        f.read_exact(&mut h)?;
        if s.u32(&h[4..8]) as u64 != blen {
            return Ok(None);
        }
        match s.u32(&h[0..4]) {
            0x0a0d0d0a => return Ok(None),
            6 => {
                let mut body = [0u8; 12];
                f.read_exact(&mut body)?;
                return Ok(s.epb_ts(&body).map(|x| x.0));
            }
            _ => {}
        }
        pos = start;
    }
    Ok(None)
}

/// `blake3(size_le64 ‖ first 1 MiB ‖ last 1 MiB)`, hex. Returns (size, fingerprint).
pub fn quick_fingerprint(path: &Path) -> io::Result<(u64, String)> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut h = blake3::Hasher::new();
    h.update(&size.to_le_bytes());
    let n = size.min(QUICK_FP_CHUNK) as usize;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)?;
    h.update(&buf);
    f.seek(SeekFrom::Start(size - n as u64))?;
    f.read_exact(&mut buf)?;
    h.update(&buf);
    Ok((size, h.finalize().to_hex().to_string()))
}

/// Streamed BLAKE3 of the whole file, hex.
pub fn full_blake3(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifdesc_units() {
        let us = IfDesc { linktype: 1, resol: 6, binary: false, offset_s: 0 };
        assert_eq!(us.ns(1_500_000), 1_500_000_000);
        let ns = IfDesc { linktype: 1, resol: 9, binary: false, offset_s: 10 };
        assert_eq!(ns.ns(5), 10_000_000_005);
        let b = IfDesc { linktype: 1, resol: 10, binary: true, offset_s: 0 };
        assert_eq!(b.ns(1024), 1_000_000_000);
    }
}
