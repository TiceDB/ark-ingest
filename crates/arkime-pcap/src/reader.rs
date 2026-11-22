//! Reads packets back by `packetPos` value, following viewer/pcap.js
//! (`readHeader`, `readAndSliceBlock`, `readPacket`). Intended for tests and
//! verification; it loads the whole file into memory.

use crate::crypto;
use crate::writer::FileMeta;
use std::io::{self, Read};

pub struct PcapReader {
    data: Vec<u8>,
    compression: Option<&'static str>,
    bits: u32,
    /// simpleShortHeader base second (`thiszone`), like viewer/pcap.js `shortHeader`.
    short_base: Option<u32>,
}

impl PcapReader {
    /// `data` is the file as on disk; `kek` is required when encrypted.
    pub fn new(mut data: Vec<u8>, meta: &FileMeta, kek: Option<&str>) -> io::Result<Self> {
        if let Some(enc) = &meta.encryption {
            let kek = kek.ok_or_else(|| io::Error::other("encrypted file needs kek"))?;
            let dek = crypto::unwrap_dek(kek, enc)?;
            crypto::decrypt_all(enc.encoding, &dek, &enc.iv, &mut data)?;
        }
        let mut r = PcapReader { data, compression: meta.compression, bits: meta.uncompressed_bits.unwrap_or(0), short_base: None };
        let h = r.header()?;
        if h[0..4] == 0xa1b2c3d5u32.to_le_bytes() {
            r.short_base = Some(u32::from_le_bytes(h[8..12].try_into().unwrap()));
        }
        Ok(r)
    }

    /// Decompress starting at compressed offset `start`, at least `want` bytes.
    fn block(&self, start: usize, want: usize) -> io::Result<Vec<u8>> {
        let src = self.data.get(start..).ok_or_else(|| io::Error::other("block start past EOF"))?;
        let mut out = Vec::new();
        match self.compression {
            Some("zstd") => {
                // One frame per block; the viewer streams across frames, but a
                // record never spans blocks so one frame is enough.
                zstd::stream::read::Decoder::new(src)?.single_frame().read_to_end(&mut out)?;
            }
            Some("gzip") => {
                // Raw inflate from a Z_FULL_FLUSH point (viewer: createInflateRaw).
                let mut d = flate2::Decompress::new(false);
                let mut buf = vec![0u8; want.max(1) + 0x20000];
                let _ = d.decompress(src, &mut buf, flate2::FlushDecompress::Sync).map_err(io::Error::other)?;
                buf.truncate(d.total_out() as usize);
                out = buf;
            }
            _ => return Err(io::Error::other("unknown compression")),
        }
        Ok(out)
    }

    /// The 24 byte pcap file header.
    pub fn header(&self) -> io::Result<Vec<u8>> {
        let mut h = match self.compression {
            None => self.data[..self.data.len().min(24)].to_vec(),
            Some("gzip") => {
                let mut out = Vec::new();
                let _ = flate2::read::GzDecoder::new(&self.data[..]).take(24).read_to_end(&mut out);
                out
            }
            Some(_) => self.block(0, 24)?,
        };
        if h.len() < 24 {
            return Err(io::Error::other("short header"));
        }
        h.truncate(24);
        Ok(h)
    }

    /// Return the 16 byte record header + data stored at `pos` (short header records are
    /// expanded to a normal 16 byte header like viewer/pcap.js `readPacket`).
    pub fn read_packet(&self, pos: u64) -> io::Result<Vec<u8>> {
        let owned;
        let (buf, off): (&[u8], usize) = if self.compression.is_some() {
            let start = (pos >> self.bits) as usize;
            let inside = (pos & ((1u64 << self.bits) - 1)) as usize;
            owned = self.block(start, inside + 16 + 0xffff)?;
            (&owned, inside)
        } else {
            (&self.data, pos as usize)
        };
        let rec = buf.get(off..).ok_or_else(|| io::Error::other("pos past end of block"))?;
        if let Some(base) = self.short_base {
            if rec.len() < 6 {
                return Err(io::Error::other("short record header"));
            }
            let caplen = u16::from_le_bytes(rec[0..2].try_into().unwrap()) as usize;
            if rec.len() < 6 + caplen {
                return Err(io::Error::other("record does not fit in block"));
            }
            let t = u32::from_le_bytes(rec[2..6].try_into().unwrap());
            let mut out = Vec::with_capacity(16 + caplen);
            out.extend_from_slice(&((t >> 20).wrapping_add(base)).to_le_bytes());
            out.extend_from_slice(&(t & 0xfffff).to_le_bytes());
            out.extend_from_slice(&(caplen as u32).to_le_bytes());
            out.extend_from_slice(&(caplen as u32).to_le_bytes());
            out.extend_from_slice(&rec[6..6 + caplen]);
            return Ok(out);
        }
        if rec.len() < 16 {
            return Err(io::Error::other("short record header"));
        }
        let caplen = u32::from_ne_bytes(rec[8..12].try_into().unwrap()) as usize;
        if caplen > 0xffff || rec.len() < 16 + caplen {
            return Err(io::Error::other("record does not fit in block"));
        }
        Ok(rec[..16 + caplen].to_vec())
    }
}
