//! Streaming pcap / pcapng readers with exact per-record file offsets
//! (capture/reader-scheme.c). Inputs may be gzip or zstd compressed.
//!
//! Records never panic on garbage: truncated tails are dropped (and counted),
//! oversized records (> 0xffff) are skipped like Arkime, corrupt pcapng blocks end the file.

use std::fs::File;
use std::io::{self, BufReader, Read};

pub const PACKET_MAX_LEN: u32 = 0xffff;

#[derive(Debug, Clone)]
pub struct Record {
    pub ts_sec: i64,
    pub ts_usec: i64,
    pub data: Vec<u8>,
    /// Byte offset of the record header (pcap) / block (pcapng) in the uncompressed file.
    pub pos: u64,
    /// Data link type for this record (DLT value as Arkime uses it).
    pub dlt: u32,
    /// Original (wire) length from the record header.
    pub orig_len: u32,
    /// caplen was > 0xffff and `data` was cut to 0xffff bytes (only with `keep_oversize`).
    pub oversize: bool,
}

/// Inverse of [`linktype_to_dlt`]: the pcap LINKTYPE to write for a pcapng record's dlt.
pub fn dlt_to_linktype(dlt: u32) -> u32 {
    match dlt {
        11 => 100,
        12 => 101,
        15 => 102,
        16 => 103,
        19 => 106,
        o => o,
    }
}

/// Largest pcapng block read when `keep_oversize` is set (bigger blocks are skipped).
const MAX_BLOCK_OVERSIZE: u64 = 16 << 20;

#[derive(Debug, Default, Clone)]
pub struct ReaderStats {
    pub records: u64,
    pub skipped_oversize: u64,
    pub truncated_tail_bytes: u64,
    pub caplen_lt_len: u64,
    pub error: Option<String>,
}

/// Open a file (plain, .gz or .zst detected by magic) as a byte stream.
pub fn open_input(path: &str) -> io::Result<Box<dyn Read + Send>> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 4];
    let n = read_full(&mut f, &mut magic)?;
    drop(f);
    let f = BufReader::with_capacity(1 << 20, File::open(path)?);
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok(Box::new(BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(f))));
    }
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        return Ok(Box::new(BufReader::with_capacity(1 << 20, zstd::stream::read::Decoder::new(File::open(path)?)?)));
    }
    Ok(Box::new(f))
}

fn read_full<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// linktype -> DLT mapping used for pcapng (packet.c arkime_packet_linktype_to_dlt, Linux values).
pub fn linktype_to_dlt(lt: u32) -> u32 {
    if lt <= 10 {
        return lt;
    }
    match lt {
        100 => 11, // ATM_RFC1483
        101 => 12, // RAW
        102 => 15, // SLIP_BSDOS
        103 => 16, // PPP_BSDOS
        104 => 104,
        106 => 19,
        50 => 50,
        51 => 51,
        246 => 246,
        258 => 258,
        o => o,
    }
}

struct Iface {
    dlt: u32,
    tsresol: u64,
}

enum Kind {
    Unknown,
    Pcap { swap: bool, nano: bool, dlt: u32 },
    PcapNg { swap: bool, ifaces: Vec<Iface> },
    Done,
}

pub struct PcapReader {
    r: Box<dyn Read + Send>,
    pos: u64,
    kind: Kind,
    pub stats: ReaderStats,
    pub read_truncated_packets: bool,
    /// Return records with caplen > 0xffff cut to 0xffff (`Record::oversize`) instead of skipping
    /// them like Arkime. Set in rewrite/auto storage modes (PLAN §4.5).
    pub keep_oversize: bool,
}

impl PcapReader {
    pub fn new(r: Box<dyn Read + Send>) -> Self {
        PcapReader { r, pos: 0, kind: Kind::Unknown, stats: ReaderStats::default(), read_truncated_packets: true, keep_oversize: false }
    }

    pub fn open(path: &str) -> io::Result<Self> {
        Ok(Self::new(open_input(path)?))
    }

    /// Read exactly n bytes; returns the number actually read (short on EOF).
    fn take(&mut self, buf: &mut [u8]) -> usize {
        let n = read_full(&mut self.r, buf).unwrap_or(0);
        self.pos += n as u64;
        n
    }

    fn skip(&mut self, mut n: u64) -> u64 {
        let mut tmp = [0u8; 8192];
        let mut done = 0;
        while n > 0 {
            let k = n.min(tmp.len() as u64) as usize;
            let got = self.take(&mut tmp[..k]);
            done += got as u64;
            if got < k {
                break;
            }
            n -= k as u64;
        }
        done
    }

    fn fail(&mut self, msg: String) -> Option<Record> {
        if self.stats.error.is_none() {
            self.stats.error = Some(msg);
        }
        self.kind = Kind::Done;
        None
    }

    fn start(&mut self) -> Option<()> {
        let mut h = [0u8; 24];
        let n = self.take(&mut h);
        if n >= 4 && h[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
            if n < 12 {
                self.kind = Kind::Done;
                return None;
            }
            let bom = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
            let swap = match bom {
                0x1A2B3C4D => false,
                0x4D3C2B1A => true,
                _ => {
                    self.fail(format!("Invalid pcapNG byte_order_magic 0x{bom:08x}"));
                    return None;
                }
            };
            let tl = rd32(&h[4..8], swap);
            if tl > 0xffff {
                self.fail(format!("pcapNG block_total_length {tl} exceeds maximum"));
                return None;
            }
            if (tl as u64) > n as u64 {
                let rest = tl as u64 - n as u64;
                if self.skip(rest) < rest {
                    self.kind = Kind::Done;
                    return None;
                }
            }
            // A header shorter than 24 bytes is a malformed SHB; Arkime would still read 24.
            self.kind = Kind::PcapNg { swap, ifaces: Vec::new() };
            if tl < 24 {
                return self.fail("pcapNG SHB too short".into()).map(|_| ());
            }
            return Some(());
        }
        if n < 24 {
            self.kind = Kind::Done;
            if n > 0 {
                self.stats.truncated_tail_bytes += n as u64;
            }
            return None;
        }
        let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let (swap, nano) = match magic {
            0xa1b2c3d4 => (false, false),
            0xd4c3b2a1 => (true, false),
            0xa1b23c4d => (false, true),
            0x4d3cb2a1 => (true, true),
            _ => {
                self.fail(format!("Unknown magic {magic:x}"));
                return None;
            }
        };
        let dlt = rd32(&h[20..24], swap);
        self.kind = Kind::Pcap { swap, nano, dlt };
        Some(())
    }

    pub fn next_record(&mut self) -> Option<Record> {
        loop {
            match self.kind {
                Kind::Unknown => {
                    self.start()?;
                }
                Kind::Done => return None,
                Kind::Pcap { swap, nano, dlt } => return self.next_pcap(swap, nano, dlt),
                Kind::PcapNg { .. } => {
                    if let Some(r) = self.next_ng() {
                        return Some(r);
                    }
                    if matches!(self.kind, Kind::Done) {
                        return None;
                    }
                }
            }
        }
    }

    fn next_pcap(&mut self, swap: bool, nano: bool, dlt: u32) -> Option<Record> {
        loop {
            let start = self.pos;
            let mut h = [0u8; 16];
            let n = self.take(&mut h);
            if n < 16 {
                self.stats.truncated_tail_bytes += n as u64;
                self.kind = Kind::Done;
                return None;
            }
            let sec = rd32(&h[0..4], swap) as i64;
            let mut usec = rd32(&h[4..8], swap) as i64;
            let caplen = rd32(&h[8..12], swap);
            let len = rd32(&h[12..16], swap);
            if nano {
                usec /= 1000;
            }
            if caplen != len {
                self.stats.caplen_lt_len += 1;
            }
            if caplen > PACKET_MAX_LEN && self.keep_oversize {
                let mut data = vec![0u8; PACKET_MAX_LEN as usize];
                let got = self.take(&mut data);
                let rest = caplen as u64 - PACKET_MAX_LEN as u64;
                let skipped = if got < data.len() { 0 } else { self.skip(rest) };
                if got < data.len() || skipped < rest {
                    self.stats.truncated_tail_bytes += 16 + got as u64 + skipped;
                    self.kind = Kind::Done;
                    return None;
                }
                self.stats.records += 1;
                return Some(Record { ts_sec: sec, ts_usec: usec, data, pos: start, dlt, orig_len: len, oversize: true });
            }
            if caplen > PACKET_MAX_LEN {
                self.stats.skipped_oversize += 1;
                let got = self.skip(caplen as u64);
                if got < caplen as u64 {
                    self.stats.truncated_tail_bytes += 16 + got;
                    self.kind = Kind::Done;
                    return None;
                }
                continue;
            }
            let mut data = vec![0u8; caplen as usize];
            let got = self.take(&mut data);
            if got < caplen as usize {
                self.stats.truncated_tail_bytes += 16 + got as u64;
                self.kind = Kind::Done;
                return None;
            }
            self.stats.records += 1;
            return Some(Record { ts_sec: sec, ts_usec: usec, data, pos: start, dlt, orig_len: len, oversize: false });
        }
    }

    fn next_ng(&mut self) -> Option<Record> {
        let Kind::PcapNg { swap, .. } = self.kind else { return None };
        let start = self.pos;
        let mut h = [0u8; 8];
        let n = self.take(&mut h);
        if n < 8 {
            self.stats.truncated_tail_bytes += n as u64;
            self.kind = Kind::Done;
            return None;
        }
        let btype = rd32(&h[0..4], swap);
        let tl = rd32(&h[4..8], swap);
        if tl < 12 {
            return self.fail(format!("Invalid block_total_length {tl} in pcapNG file"));
        }
        if tl > i32::MAX as u32 {
            return self.fail(format!("block_total_length {tl} too large in pcapNG file"));
        }
        let block_size = (tl - 8) as u64;
        if block_size > 0xffff && !(self.keep_oversize && btype == 6 && block_size <= MAX_BLOCK_OVERSIZE) {
            if self.skip(block_size) < block_size {
                self.kind = Kind::Done;
            }
            return None;
        }
        let mut body = vec![0u8; block_size as usize];
        let got = self.take(&mut body);
        if got < body.len() {
            self.stats.truncated_tail_bytes += 8 + got as u64;
            self.kind = Kind::Done;
            return None;
        }
        let Kind::PcapNg { ref mut ifaces, .. } = self.kind else { return None };
        match btype {
            6 => {
                if block_size < 24 {
                    return self.fail(format!("Invalid EPB block size {block_size} in pcapNG file"));
                }
                let ifid = rd32(&body[0..4], swap) as usize;
                let tsh = rd32(&body[4..8], swap) as u64;
                let tsl = rd32(&body[8..12], swap) as u64;
                let caplen = rd32(&body[12..16], swap);
                let orig_len = rd32(&body[16..20], swap);
                let oversize = caplen > PACKET_MAX_LEN && self.keep_oversize && caplen as u64 <= block_size - 20 - 4;
                if (caplen > PACKET_MAX_LEN && !oversize) || caplen as u64 > block_size - 20 - 4 {
                    self.stats.skipped_oversize += 1;
                    return None;
                }
                let (dlt, tsresol) = match ifaces.get(ifid).or(ifaces.last()) {
                    Some(i) => (i.dlt, i.tsresol),
                    None => (0, 1_000_000),
                };
                let ts = (tsh << 32) | tsl;
                let sec = (ts / tsresol) as i64;
                let usec = ((ts % tsresol).wrapping_mul(1_000_000) / tsresol) as i64;
                self.stats.records += 1;
                let keep = caplen.min(PACKET_MAX_LEN) as usize;
                Some(Record { ts_sec: sec, ts_usec: usec, data: body[20..20 + keep].to_vec(), pos: start, dlt, orig_len, oversize })
            }
            3 => {
                if block_size < 8 {
                    return None;
                }
                let orig = rd32(&body[0..4], swap);
                let padded = (block_size - 4 - 4) as u32;
                let caplen = orig.min(padded);
                if caplen > PACKET_MAX_LEN {
                    return None;
                }
                let dlt = ifaces.last().map(|i| i.dlt).unwrap_or(0);
                self.stats.records += 1;
                Some(Record { ts_sec: 0, ts_usec: 0, data: body[4..4 + caplen as usize].to_vec(), pos: start, dlt, orig_len: orig, oversize: false })
            }
            1 => {
                if block_size < 8 {
                    return self.fail(format!("Invalid IDB block size {block_size} in pcapNG file"));
                }
                let lt = if swap { u16::from_be_bytes([body[0], body[1]]) } else { u16::from_le_bytes([body[0], body[1]]) } as u32;
                let mut tsresol: u64 = 1_000_000;
                let end = body.len().saturating_sub(4);
                let mut o = 8;
                while o + 4 <= end {
                    let rt = u16::from_le_bytes([body[o], body[o + 1]]);
                    let rl = u16::from_le_bytes([body[o + 2], body[o + 3]]);
                    o += 4;
                    if rt == 0 && rl == 0 {
                        break;
                    }
                    let (ot, ol) = if swap { (rt.swap_bytes(), rl.swap_bytes()) } else { (rt, rl) };
                    let ol = ol as usize;
                    if o + ol > end {
                        break;
                    }
                    if ot == 9 && ol >= 1 {
                        let v = body[o];
                        if v & 0x80 != 0 {
                            tsresol = 1u64 << (v & 0x7f).min(63);
                        } else {
                            tsresol = 10u64.pow((v as u32).min(19));
                        }
                    }
                    o += ol + ((4 - (ol & 3)) & 3);
                }
                ifaces.push(Iface { dlt: linktype_to_dlt(lt), tsresol });
                None
            }
            0x0A0D0D0A => {
                ifaces.clear();
                None
            }
            _ => None,
        }
    }
}

/// One pcapng section as dev7 capture records it (reader-scheme.c: every section's first IDB opens a
/// new fileInfo slot, so a files doc of its own).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NgSection {
    /// File offsets of the section's Interface Description Blocks (files-doc `interfaceOffsets`).
    pub offsets: Vec<u64>,
    /// File offset just past the section's first IDB: from here on records belong to this section.
    pub start: u64,
    /// File offset of the section's Section Header Block.
    pub shb: u64,
}

/// The sections of an uncompressed pcapng file the Arkime 7 viewer can read in place (dev7
/// reader-scheme.c + writer-inplace.c), each with the offsets of its IDBs (incl. IDBs after a packet).
/// Sections without an IDB open no slot and are left out. None for classic pcap, compressed or
/// unreadable files, a packet block before its section's first IDB, or a truncated or malformed block
/// chain (those are rewritten instead).
pub fn pcapng_sections(path: &str) -> Option<Vec<NgSection>> {
    let mut r = BufReader::with_capacity(64 * 1024, File::open(path).ok()?);
    let len = r.get_ref().metadata().ok()?.len();
    let mut h = [0u8; 12];
    if read_full(&mut r, &mut h).ok()? < 12 || h[0..4] != [0x0a, 0x0d, 0x0d, 0x0a] {
        return None;
    }
    let bom = |b: &[u8]| match u32::from_le_bytes([b[0], b[1], b[2], b[3]]) {
        0x1A2B3C4D => Some(false),
        0x4D3C2B1A => Some(true),
        _ => None,
    };
    let mut swap = bom(&h[8..12])?;
    let mut pos = 0u64;
    let mut tl = rd32(&h[4..8], swap) as u64;
    let mut consumed = 12u64;
    let mut secs: Vec<NgSection> = Vec::new();
    // the current section has an IDB (an open slot)
    let mut open = false;
    let mut shb = 0u64;
    let mut nifaces = 0usize;
    let mut buf = [0u8; 12];
    loop {
        if tl < 12 || !tl.is_multiple_of(4) || pos + tl > len {
            return None;
        }
        // skip the rest of the current block
        r.seek_relative((tl - consumed) as i64).ok()?;
        pos += tl;
        if pos == len {
            break;
        }
        if read_full(&mut r, &mut buf[..8]).ok()? < 8 {
            return None;
        }
        consumed = 8;
        let raw_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if raw_type == 0x0A0D0D0A {
            // a new section, possibly of the other byte order
            if read_full(&mut r, &mut buf[8..12]).ok()? < 4 {
                return None;
            }
            consumed = 12;
            swap = bom(&buf[8..12])?;
            tl = rd32(&buf[4..8], swap) as u64;
            shb = pos;
            open = false;
            nifaces = 0;
            continue;
        }
        tl = rd32(&buf[4..8], swap) as u64;
        match rd32(&buf[0..4], swap) {
            1 => {
                if !open {
                    secs.push(NgSection { offsets: Vec::new(), start: pos + tl, shb });
                    open = true;
                }
                nifaces += 1;
                if nifaces > 0xffff {
                    return None;
                }
                secs.last_mut()?.offsets.push(pos);
            }
            2 | 3 | 6 if !open => return None,
            _ => {}
        }
    }
    Some(secs)
}

/// The first record time of each section (the `first`/`firstTimestamp` of its files doc): the
/// section's header blocks followed by its records, read without the rest of the file.
pub fn pcapng_section_first_ts(path: &str, secs: &[NgSection]) -> Vec<Option<(i64, i64)>> {
    use std::io::{Seek, SeekFrom};
    secs.iter()
        .map(|s| {
            let mut head = File::open(path).ok()?;
            head.seek(SeekFrom::Start(s.shb)).ok()?;
            let mut rest = File::open(path).ok()?;
            rest.seek(SeekFrom::Start(s.start)).ok()?;
            let r = head.take(s.start.checked_sub(s.shb)?).chain(BufReader::with_capacity(64 * 1024, rest));
            let mut pr = PcapReader::new(Box::new(r));
            pr.next_record().map(|r| (r.ts_sec, r.ts_usec))
        })
        .collect()
}

/// Arkime 7 files-doc `interfaceOffsets` of an uncompressed single-section pcapng file (see
/// `pcapng_sections`); None for classic pcap, several sections or anything `pcapng_sections` refuses.
pub fn pcapng_interface_offsets(path: &str) -> Option<Vec<u64>> {
    let mut s = pcapng_sections(path)?;
    if s.len() != 1 {
        return None;
    }
    s.pop().map(|s| s.offsets)
}

/// dev7 reader-scheme.c byte accounting of a multi-section pcapng: the file is read in 0xfffff byte
/// chunks and each chunk's bytes are counted for the slot (section) that is current when the chunk
/// starts (the first chunk for the first section). Returns the bytes per section.
pub fn section_bytes(secs: &[NgSection], len: u64) -> Vec<u64> {
    const CHUNK: u64 = 0xfffff;
    let mut out = vec![0u64; secs.len()];
    if secs.is_empty() {
        return out;
    }
    let mut off = 0u64;
    while off < len {
        let n = CHUNK.min(len - off);
        let k = if off == 0 { 0 } else { secs.iter().filter(|s| s.start <= off).count().max(1) - 1 };
        out[k] += n;
        off += n;
    }
    out
}

#[inline]
fn rd32(b: &[u8], swap: bool) -> u32 {
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    if swap { v.swap_bytes() } else { v }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcap(swap: bool, nano: bool, recs: &[(&[u8], u32, u32)]) -> Vec<u8> {
        let w = |v: u32| if swap { v.to_be_bytes() } else { v.to_le_bytes() };
        let mut out = Vec::new();
        out.extend_from_slice(&w(if nano { 0xa1b23c4d } else { 0xa1b2c3d4 }));
        out.extend_from_slice(&[2, 0, 4, 0]);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&w(65535));
        out.extend_from_slice(&w(1));
        for (d, s, u) in recs {
            out.extend_from_slice(&w(*s));
            out.extend_from_slice(&w(*u));
            out.extend_from_slice(&w(d.len() as u32));
            out.extend_from_slice(&w(d.len() as u32));
            out.extend_from_slice(d);
        }
        out
    }

    fn all(bytes: Vec<u8>) -> (Vec<Record>, ReaderStats) {
        let mut r = PcapReader::new(Box::new(std::io::Cursor::new(bytes)));
        let mut v = Vec::new();
        while let Some(x) = r.next_record() {
            v.push(x);
        }
        (v, r.stats)
    }

    #[test]
    fn classic_both_endians_and_offsets() {
        for swap in [false, true] {
            let (v, _) = all(pcap(swap, false, &[(b"abcd", 10, 5), (b"xy", 11, 7)]));
            assert_eq!(v.len(), 2);
            assert_eq!(v[0].pos, 24);
            assert_eq!(v[1].pos, 24 + 16 + 4);
            assert_eq!(v[1].ts_sec, 11);
            assert_eq!(v[1].ts_usec, 7);
            assert_eq!(v[0].dlt, 1);
        }
    }

    #[test]
    fn nanosecond() {
        let (v, _) = all(pcap(false, true, &[(b"abcd", 10, 5000)]));
        assert_eq!(v[0].ts_usec, 5);
    }

    #[test]
    fn truncated_tail() {
        let mut b = pcap(false, false, &[(b"abcd", 1, 0), (b"efgh", 2, 0)]);
        b.truncate(b.len() - 2);
        let (v, st) = all(b);
        assert_eq!(v.len(), 1);
        assert_eq!(st.truncated_tail_bytes, 18);
    }

    #[test]
    fn pcapng_interface_offsets_before_first_packet() {
        let blk = |t: u32, body: &[u8]| {
            let pad = (4 - body.len() % 4) % 4;
            let l = (12 + body.len() + pad) as u32;
            let mut o = t.to_le_bytes().to_vec();
            o.extend_from_slice(&l.to_le_bytes());
            o.extend_from_slice(body);
            o.extend(std::iter::repeat_n(0u8, pad));
            o.extend_from_slice(&l.to_le_bytes());
            o
        };
        let mut shb = 0x1a2b3c4du32.to_le_bytes().to_vec();
        shb.extend_from_slice(&[1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let mut f = blk(0x0a0d0d0a, &shb);
        f.extend(blk(1, &[1, 0, 0, 0, 0, 0, 4, 0]));
        f.extend(blk(1, &[101, 0, 0, 0, 0, 0, 4, 0]));
        f.extend(blk(6, &[0u8; 24]));
        let dir = std::env::temp_dir().join(format!("ark-ifo-{}", std::process::id()));
        std::fs::write(&dir, &f).unwrap();
        let p = dir.to_str().unwrap();
        // dev7 writer-inplace: IDB offsets known at the first packet (SHB is 28 bytes, IDBs 20)
        assert_eq!(pcapng_interface_offsets(p), Some(vec![28, 48]));
        // dev7 also records an IDB after a packet
        let mut g = f.clone();
        g.extend(blk(1, &[1, 0, 0, 0, 0, 0, 4, 0]));
        std::fs::write(&dir, &g).unwrap();
        assert_eq!(pcapng_interface_offsets(p), Some(vec![28, 48, 104]));
        // a second section: one slot per section, starting past each section's first IDB
        let mut g = f.clone();
        g.extend(blk(0x0a0d0d0a, &shb));
        g.extend(blk(6, &[0u8; 24]));
        std::fs::write(&dir, &g).unwrap();
        // a packet before its section's IDB
        assert_eq!(pcapng_sections(p), None);
        let mut g = f.clone();
        g.extend(blk(0x0a0d0d0a, &shb));
        g.extend(blk(1, &[1, 0, 0, 0, 0, 0, 4, 0]));
        g.extend(blk(6, &[0u8; 24]));
        std::fs::write(&dir, &g).unwrap();
        let secs = pcapng_sections(p).unwrap();
        assert_eq!(secs, vec![NgSection { offsets: vec![28, 48], start: 48, shb: 0 }, NgSection { offsets: vec![132], start: 152, shb: 104 }]);
        assert_eq!(pcapng_interface_offsets(p), None);
        assert_eq!(section_bytes(&secs, 3_000_000), vec![0xfffff, 3_000_000 - 0xfffff]);
        // a truncated block: not readable in place
        let mut g = f.clone();
        g.extend(&blk(6, &[0u8; 24])[..20]);
        std::fs::write(&dir, &g).unwrap();
        assert_eq!(pcapng_interface_offsets(p), None);
        std::fs::write(&dir, pcap(false, false, &[(b"abcd", 1, 0)])).unwrap();
        assert_eq!(pcapng_interface_offsets(p), None);
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn pcapng_basic() {
        let mut b = Vec::new();
        // SHB
        b.extend_from_slice(&0x0a0d0d0au32.to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        b.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        b.extend_from_slice(&[1, 0, 0, 0]);
        b.extend_from_slice(&u64::MAX.to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        // IDB with tsresol 10^3
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&9u16.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&[3, 0, 0, 0]);
        b.extend_from_slice(&28u32.to_le_bytes());
        // EPB
        let epb_pos = b.len() as u64;
        b.extend_from_slice(&6u32.to_le_bytes());
        b.extend_from_slice(&36u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&1500u32.to_le_bytes());
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&[1, 2, 3, 0]);
        b.extend_from_slice(&36u32.to_le_bytes());
        let (v, _) = all(b);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].pos, epb_pos);
        assert_eq!(v[0].ts_sec, 1);
        assert_eq!(v[0].ts_usec, 500_000);
        assert_eq!(v[0].data, vec![1, 2, 3]);
        assert_eq!(v[0].dlt, 1);
    }

    #[test]
    fn garbage_never_panics() {
        for len in 0..64 {
            let b: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let _ = all(b.clone());
            let mut ng = vec![0x0a, 0x0d, 0x0d, 0x0a];
            ng.extend_from_slice(&b);
            let _ = all(ng);
        }
    }
}
