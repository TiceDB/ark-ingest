//! Byte-for-byte port of the output path of Arkime capture's writer-simple
//! (`capture/writer-simple.c`: writer_simple_write, writer_simple_write_output,
//! writer_simple_{gzip,zstd}_make_new_block, writer_simple_process_buf), including
//! `simpleEncoding=aes-256-ctr|xor-2048` and `simpleShortHeader`.

use crate::crypto::{self, DataCipher, DekEncoding, EncryptionInfo, FileCipher, Kek, KeyMaterial};
use libz_sys as z;
use std::ffi::{c_int, c_void};
use std::io::{self, Write};
use zstd::zstd_safe::zstd_sys::ZSTD_EndDirective;
use zstd::zstd_safe::{CCtx, CParameter, InBuffer, OutBuffer};

/// writer-simple default `simpleCompressionBlockSize`.
pub const DEFAULT_BLOCK_SIZE: u32 = 64000;
/// Largest record the viewer will read (`packetLen > 0xffff` is rejected).
pub const MAX_RECORD_CAPLEN: u32 = 0xffff;

/// Compression mode (`simpleCompression`). Levels are `simpleGzipLevel`
/// (default 3) and `simpleZstdLevel` (default 0 = zstd default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip { level: i32 },
    Zstd { level: i32 },
}

impl Compression {
    pub const GZIP: Compression = Compression::Gzip { level: 3 };
    pub const ZSTD: Compression = Compression::Zstd { level: 0 };
}

/// `simpleEncoding=aes-256-ctr|xor-2048` (DEK wrapped per `simpleDEKEncoding`).
#[derive(Clone, Debug)]
pub struct Encryption {
    pub kek: Kek,
    pub dek_encoding: DekEncoding,
    pub cipher: DataCipher,
    /// Fixed key material (tests); `None` = random like writer-simple.
    pub material: Option<KeyMaterial>,
}

#[derive(Clone, Debug)]
pub struct WriterOptions {
    /// pcap LINKTYPE_* value written at header offset 20.
    pub linktype: u32,
    pub snaplen: u32,
    pub compression: Compression,
    /// `simpleCompressionBlockSize` (8191..=0xfffff). If a power of two it is
    /// decremented, as writer-simple does.
    pub block_size: u32,
    pub encryption: Option<Encryption>,
    /// `simpleShortHeader`: `Some(first packet ts_sec)`. The file gets magic `a1b2c3d5`, `thiszone` =
    /// that second - 60, and 6 byte records (u16 caplen, u32 `(sec - thiszone) << 20 | usec`).
    pub short_header: Option<u32>,
}

impl WriterOptions {
    pub fn new(linktype: u32, snaplen: u32) -> Self {
        WriterOptions { linktype, snaplen, compression: Compression::None, block_size: DEFAULT_BLOCK_SIZE, encryption: None, short_header: None }
    }
}

/// File-level fields the `<prefix>files` doc needs from the writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMeta {
    /// `"gzip"` / `"zstd"` or None.
    pub compression: Option<&'static str>,
    pub uncompressed_bits: Option<u32>,
    pub encryption: Option<EncryptionInfo>,
    /// `simpleShortHeader` layout.
    pub short_header: bool,
}

impl FileMeta {
    /// File name suffix writer-simple uses.
    pub fn extension(&self) -> &'static str {
        match (&self.encryption, self.compression) {
            (Some(_), _) => ".arkime",
            _ if self.short_header => ".arkime",
            (None, Some("gzip")) => ".pcap.gz",
            (None, Some("zstd")) => ".pcap.zst",
            _ => ".pcap",
        }
    }
}

/// Result of [`PcapWriter::write_packet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketWrite {
    /// Value for `packetPos`: file offset of the 16 byte record header, or
    /// `(blockStart << uncompressedBits) + posInBlock` when compressed.
    pub pos: u64,
    /// Bytes of packet data actually written (incl_len).
    pub caplen: u32,
    /// True if the data was cut to [`MAX_RECORD_CAPLEN`].
    pub truncated: bool,
}

/// Totals for the close-time files doc update.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStats {
    /// Bytes on disk (`filesize`).
    pub filesize: u64,
    /// Uncompressed bytes incl. the 24 byte file header and record headers (`packetsSize`).
    pub packets_size: u64,
    pub packets: u32,
    pub first_packet: Option<(u32, u32)>,
    pub last_packet: Option<(u32, u32)>,
}

// ---------------------------------------------------------------------------
/// Resumable state of a writer (mid-file progress checkpoints, see [`PcapWriter::snapshot`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WriterState {
    /// Length of the file prefix that is final: every complete block (compressed) or every byte
    /// (uncompressed). A resume truncates the file to this length.
    pub durable: u64,
    /// Uncompressed bytes of the open block (compressed files), replayed on resume.
    pub block: Vec<u8>,
    /// Totals including the open block.
    pub stats: FileStats,
    /// Encrypted files: the files-doc key fields (the DEK is unwrapped with the KEK on resume).
    pub encryption: Option<EncryptionInfo>,
    /// simpleShortHeader base second.
    pub short_base: Option<u32>,
    /// gzip: CRC-32 of the uncompressed bytes before `block` (the gzip trailer's running CRC; the
    /// uncompressed length is `stats.packets_size`).
    pub gzip_crc: u32,
}

struct Sink<W: Write> {
    out: W,
    cipher: Option<FileCipher>,
    pos: u64,
    tmp: Vec<u8>,
}

impl<W: Write> Sink<W> {
    fn put(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        match &mut self.cipher {
            Some(c) => {
                self.tmp.clear();
                self.tmp.extend_from_slice(data);
                c.apply(self.pos, &mut self.tmp);
                self.out.write_all(&self.tmp)?;
            }
            None => self.out.write_all(data)?,
        }
        self.pos += data.len() as u64;
        Ok(())
    }
}

unsafe extern "C" {
    fn calloc(n: usize, size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
}
unsafe extern "C" fn zalloc(_: z::voidpf, items: z::uInt, size: z::uInt) -> z::voidpf {
    unsafe { calloc(items as usize, size as usize) }
}
unsafe extern "C" fn zfree(_: z::voidpf, p: z::voidpf) {
    unsafe { free(p) }
}

/// zlib deflate stream (boxed: zlib keeps a back pointer to it).
///
/// A new file is one gzip stream (zlib writes header and trailer). A resumed file continues that
/// stream at a `Z_FULL_FLUSH` block boundary with a raw deflater of the same parameters: a full
/// flush byte-aligns the output, clears the hash table and restarts the window at position 0, so the
/// deflate bytes that follow depend only on the data fed after it (identical to a fresh deflater).
/// The raw deflater keeps the gzip CRC-32 itself and [`Gz::finish`] appends the trailer.
struct Gz {
    strm: Box<z::z_stream>,
    out: Vec<u8>,
    /// Raw deflate (resumed): the running CRC-32 of the uncompressed data.
    raw_crc: Option<u32>,
}
// The stream is exclusively owned; raw pointers only point into it/its buffers.
unsafe impl Send for Gz {}

impl Gz {
    fn new(level: i32) -> io::Result<Gz> {
        Gz::init(level, 16 + 15, None)
    }

    /// Continue a gzip stream after a full flush (`crc` = CRC-32 of the data so far).
    fn resume(level: i32, crc: u32) -> io::Result<Gz> {
        Gz::init(level, -15, Some(crc))
    }

    fn init(level: i32, window_bits: c_int, raw_crc: Option<u32>) -> io::Result<Gz> {
        let mut strm = Box::new(z::z_stream {
            next_in: std::ptr::null_mut(),
            avail_in: 0,
            total_in: 0,
            next_out: std::ptr::null_mut(),
            avail_out: 0,
            total_out: 0,
            msg: std::ptr::null_mut(),
            state: std::ptr::null_mut(),
            zalloc,
            zfree,
            opaque: std::ptr::null_mut(),
            data_type: 0,
            adler: 0,
            reserved: 0,
        });
        // deflateInit2(&z_strm, simpleGzipLevel, Z_DEFLATED, 16 + 15, 9, Z_DEFAULT_STRATEGY)
        let rc = unsafe {
            z::deflateInit2_(
                &mut *strm,
                level,
                z::Z_DEFLATED,
                window_bits,
                9,
                z::Z_DEFAULT_STRATEGY,
                z::zlibVersion(),
                std::mem::size_of::<z::z_stream>() as c_int,
            )
        };
        if rc != z::Z_OK {
            return Err(io::Error::other(format!("deflateInit2 failed {rc}")));
        }
        Ok(Gz { strm, out: vec![0; 256 * 1024], raw_crc })
    }

    /// CRC-32 of the uncompressed data fed so far.
    fn crc(&self) -> u32 {
        self.raw_crc.unwrap_or(self.strm.adler as u32)
    }

    /// Z_FINISH, plus the gzip trailer (CRC-32, ISIZE) for a resumed raw stream.
    fn finish<W: Write>(&mut self, sink: &mut Sink<W>, total_in: u64) -> io::Result<()> {
        self.feed(sink, &[], z::Z_FINISH)?;
        if let Some(crc) = self.raw_crc {
            let mut t = [0u8; 8];
            t[0..4].copy_from_slice(&crc.to_le_bytes());
            t[4..8].copy_from_slice(&(total_in as u32).to_le_bytes());
            sink.put(&t)?;
        }
        Ok(())
    }

    fn feed<W: Write>(&mut self, sink: &mut Sink<W>, data: &[u8], flush: c_int) -> io::Result<()> {
        if let Some(crc) = &mut self.raw_crc
            && !data.is_empty()
        {
            *crc = unsafe { z::crc32(*crc as z::uLong, data.as_ptr(), data.len() as z::uInt) } as u32;
        }
        let s = &mut *self.strm;
        s.next_in = data.as_ptr() as *mut u8;
        s.avail_in = data.len() as z::uInt;
        loop {
            s.next_out = self.out.as_mut_ptr();
            s.avail_out = self.out.len() as z::uInt;
            let rc = unsafe { z::deflate(s, flush) };
            if rc != z::Z_OK && rc != z::Z_STREAM_END && rc != z::Z_BUF_ERROR {
                return Err(io::Error::other(format!("deflate failed {rc}")));
            }
            let produced = self.out.len() - s.avail_out as usize;
            sink.put(&self.out[..produced])?;
            if flush == z::Z_FINISH {
                if rc == z::Z_STREAM_END {
                    break;
                }
            } else if s.avail_in == 0 && s.avail_out != 0 {
                break;
            }
        }
        s.next_in = std::ptr::null_mut();
        Ok(())
    }
}

impl Drop for Gz {
    fn drop(&mut self) {
        unsafe { z::deflateEnd(&mut *self.strm) };
    }
}

struct Zs {
    cctx: CCtx<'static>,
    out: Vec<u8>,
}

impl Zs {
    fn new(level: i32) -> io::Result<Zs> {
        let mut cctx = CCtx::create();
        cctx.set_parameter(CParameter::CompressionLevel(level)).map_err(zerr)?;
        Ok(Zs { cctx, out: Vec::with_capacity(256 * 1024) })
    }

    /// Mirrors `while (ZSTD_compressStream2(..., op) != 0) { flush output }`.
    fn feed<W: Write>(&mut self, sink: &mut Sink<W>, data: &[u8], op: ZSTD_EndDirective) -> io::Result<()> {
        let mut inb = InBuffer::around(data);
        loop {
            self.out.clear();
            let mut ob = OutBuffer::around(&mut self.out);
            let rc = self.cctx.compress_stream2(&mut ob, &mut inb, op).map_err(zerr)?;
            let n = ob.pos();
            sink.put(&self.out[..n])?;
            if rc == 0 && inb.pos == data.len() {
                break;
            }
        }
        Ok(())
    }
}

fn zerr(code: usize) -> io::Error {
    io::Error::other(format!("zstd error: {}", zstd::zstd_safe::get_error_name(code)))
}

enum Comp {
    None,
    Gzip(Gz),
    Zstd(Zs),
}

/// Writes one pcap file in writer-simple layout. Wrap `W` in a `BufWriter`
/// for file output; positions are computed internally, not from `W`.
pub struct PcapWriter<W: Write> {
    sink: Sink<W>,
    comp: Comp,
    block_size: u32,
    uncompressed_bits: u32,
    block_start: u64,
    pos_in_block: u32,
    meta: FileMeta,
    stats: FileStats,
    /// simpleShortHeader base second (`thiszone`).
    short_base: Option<u32>,
    /// Keep the uncompressed bytes of the open block (`set_resumable`).
    resumable: bool,
    block_buf: Vec<u8>,
    /// gzip: CRC-32 of the uncompressed bytes before the open block.
    block_crc: u32,
}

impl<W: Write> PcapWriter<W> {
    /// Creates the writer and writes the file header (and, when compressed,
    /// closes the header's own block like writer-simple does).
    pub fn new(out: W, opts: WriterOptions) -> io::Result<Self> {
        let mut block_size = opts.block_size;
        let mut uncompressed_bits = 0;
        let comp = match opts.compression {
            Compression::None => Comp::None,
            Compression::Gzip { level } => Comp::Gzip(Gz::new(level)?),
            Compression::Zstd { level } => Comp::Zstd(Zs::new(level)?),
        };
        if !matches!(comp, Comp::None) {
            if !(8191..=0xfffff).contains(&block_size) {
                return Err(io::Error::other("block_size must be 8191..=1048575"));
            }
            uncompressed_bits = (block_size as f64).log2().ceil() as u32;
            if 1u32 << uncompressed_bits == block_size {
                block_size -= 1;
            }
        }
        let (cipher, enc) = match &opts.encryption {
            Some(e) => {
                let m = match &e.material {
                    Some(m) => m.clone(),
                    None => KeyMaterial::random()?,
                };
                let (c, info) = crypto::setup(&e.kek, &m, e.dek_encoding, e.cipher)?;
                (Some(c), Some(info))
            }
            None => (None, None),
        };
        let meta = FileMeta {
            compression: match opts.compression {
                Compression::None => None,
                Compression::Gzip { .. } => Some("gzip"),
                Compression::Zstd { .. } => Some("zstd"),
            },
            uncompressed_bits: (uncompressed_bits != 0).then_some(uncompressed_bits),
            encryption: enc,
            short_header: opts.short_header.is_some(),
        };
        // writer-simple: firstPacket = packet->ts.tv_sec - 60 ("allow slightly out of sync clocks").
        let short_base = opts.short_header.map(|s| s.wrapping_sub(60));
        let mut w = PcapWriter {
            sink: Sink { out, cipher, pos: 0, tmp: Vec::new() },
            comp,
            block_size,
            uncompressed_bits,
            block_start: 0,
            pos_in_block: 0,
            meta,
            stats: FileStats::default(),
            short_base,
            resumable: false,
            block_buf: Vec::new(),
            block_crc: 0,
        };

        let mut hdr = [0u8; 20];
        hdr[0..4].copy_from_slice(&(if short_base.is_some() { 0xa1b2c3d5u32 } else { 0xa1b2c3d4u32 }).to_ne_bytes());
        hdr[4..6].copy_from_slice(&2u16.to_ne_bytes());
        hdr[6..8].copy_from_slice(&4u16.to_ne_bytes());
        // thiszone = 0 (short header: the base second), sigfigs = 0
        if let Some(b) = short_base {
            hdr[8..12].copy_from_slice(&b.to_ne_bytes());
        }
        hdr[16..20].copy_from_slice(&opts.snaplen.to_ne_bytes());
        w.write_output(&hdr)?;
        w.write_output(&opts.linktype.to_ne_bytes())?;
        if !matches!(w.comp, Comp::None) {
            w.make_new_block()?;
        }
        Ok(w)
    }

    /// Short header files: can a packet at `ts_sec` be stored with its exact time? The viewer
    /// decodes `base + (t >> 20)`, so 12 bits of seconds after the base second are available.
    /// Always true for normal records.
    pub fn short_header_fits(&self, ts_sec: u32) -> bool {
        match self.short_base {
            None => true,
            Some(b) => (ts_sec as i64 - b as i64) >= 0 && (ts_sec as i64 - b as i64) < 4096,
        }
    }

    pub fn meta(&self) -> &FileMeta {
        &self.meta
    }

    /// Keep the uncompressed bytes of the open block so that [`snapshot`](Self::snapshot) can
    /// capture a resumable state (one copy of the data, at most one block of memory).
    pub fn set_resumable(&mut self, on: bool) {
        self.resumable = on;
        if !on {
            self.block_buf = Vec::new();
        }
    }

    /// The output (e.g. to fsync the file after [`snapshot`](Self::snapshot)).
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.sink.out
    }

    /// Can this writer be snapshotted? Compressed files need `set_resumable` (open block kept).
    pub fn resumable(&self) -> bool {
        match self.comp {
            Comp::None => true,
            Comp::Zstd(_) | Comp::Gzip(_) => self.resumable,
        }
    }

    /// Flush `W` and return the state [`resume`](Self::resume) continues from. The bytes after
    /// `durable` that `W` already received are rewritten by the resumed writer.
    pub fn snapshot(&mut self) -> io::Result<WriterState> {
        if !self.resumable() {
            return Err(io::Error::other("writer state is not resumable (not set_resumable)"));
        }
        self.sink.out.flush()?;
        let durable = if matches!(self.comp, Comp::None) { self.sink.pos } else { self.block_start };
        Ok(WriterState {
            durable,
            block: self.block_buf.clone(),
            stats: self.stats,
            encryption: self.meta.encryption.clone(),
            short_base: self.short_base,
            gzip_crc: self.block_crc,
        })
    }

    /// Continue a file from a [`snapshot`](Self::snapshot). `out` must be positioned at
    /// `st.durable` (the caller truncates the file there). The output is byte-identical to a writer
    /// that was never interrupted (same blocks, same positions).
    pub fn resume(out: W, opts: WriterOptions, st: &WriterState) -> io::Result<Self> {
        let mut block_size = opts.block_size;
        let mut uncompressed_bits = 0;
        let comp = match opts.compression {
            Compression::None => Comp::None,
            Compression::Gzip { level } => Comp::Gzip(Gz::resume(level, st.gzip_crc)?),
            Compression::Zstd { level } => Comp::Zstd(Zs::new(level)?),
        };
        if !matches!(comp, Comp::None) {
            if !(8191..=0xfffff).contains(&block_size) {
                return Err(io::Error::other("block_size must be 8191..=1048575"));
            }
            uncompressed_bits = (block_size as f64).log2().ceil() as u32;
            if 1u32 << uncompressed_bits == block_size {
                block_size -= 1;
            }
        }
        let cipher = match (&opts.encryption, &st.encryption) {
            (Some(e), Some(info)) => Some(crypto::resume_cipher(&e.kek.passphrase, info, st.durable)?),
            (None, None) => None,
            _ => return Err(io::Error::other("encryption settings differ from the checkpointed file")),
        };
        let meta = FileMeta {
            compression: match opts.compression {
                Compression::None => None,
                Compression::Gzip { .. } => Some("gzip"),
                Compression::Zstd { .. } => Some("zstd"),
            },
            uncompressed_bits: (uncompressed_bits != 0).then_some(uncompressed_bits),
            encryption: st.encryption.clone(),
            short_header: st.short_base.is_some(),
        };
        let mut w = PcapWriter {
            sink: Sink { out, cipher, pos: st.durable, tmp: Vec::new() },
            comp,
            block_size,
            uncompressed_bits,
            block_start: st.durable,
            pos_in_block: 0,
            meta,
            stats: st.stats,
            short_base: st.short_base,
            resumable: true,
            block_buf: Vec::new(),
            block_crc: st.gzip_crc,
        };
        if !matches!(w.comp, Comp::None) {
            // replay the open block with the same write calls (record header, record data)
            let b = &st.block;
            let hl = if st.short_base.is_some() { 6 } else { 16 };
            let mut i = 0;
            while i < b.len() {
                if i + hl > b.len() {
                    return Err(io::Error::other("corrupt checkpointed block"));
                }
                let caplen = if hl == 6 {
                    u16::from_ne_bytes(b[i..i + 2].try_into().unwrap()) as usize
                } else {
                    u32::from_ne_bytes(b[i + 8..i + 12].try_into().unwrap()) as usize
                };
                let end = i + hl + caplen;
                if end > b.len() {
                    return Err(io::Error::other("corrupt checkpointed block"));
                }
                w.feed_block(&b[i..i + hl])?;
                w.feed_block(&b[i + hl..end])?;
                i = end;
            }
        } else if !st.block.is_empty() {
            return Err(io::Error::other("uncompressed writer state with block data"));
        }
        Ok(w)
    }

    /// `write_output` of already counted bytes (resume).
    fn feed_block(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.comp {
            Comp::Zstd(zs) => zs.feed(&mut self.sink, data, ZSTD_EndDirective::ZSTD_e_continue)?,
            Comp::Gzip(g) => g.feed(&mut self.sink, data, z::Z_NO_FLUSH)?,
            Comp::None => return Err(io::Error::other("not a compressed writer")),
        }
        self.pos_in_block += data.len() as u32;
        self.block_buf.extend_from_slice(data);
        Ok(())
    }

    pub fn stats(&self) -> &FileStats {
        &self.stats
    }

    /// Uncompressed bytes so far (writer-simple compares this with maxFileSizeB).
    pub fn packet_bytes_written(&self) -> u64 {
        self.stats.packets_size
    }

    /// Bytes emitted to `W` so far (compressed/encrypted). Compressed data
    /// still buffered inside zstd/zlib is not counted until it is flushed.
    pub fn bytes_out(&self) -> u64 {
        self.sink.pos
    }

    fn write_output(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.comp {
            Comp::None => self.sink.put(data)?,
            Comp::Gzip(g) => {
                g.feed(&mut self.sink, data, z::Z_NO_FLUSH)?;
                self.pos_in_block += data.len() as u32;
                if self.resumable {
                    self.block_buf.extend_from_slice(data);
                }
            }
            Comp::Zstd(zs) => {
                zs.feed(&mut self.sink, data, ZSTD_EndDirective::ZSTD_e_continue)?;
                self.pos_in_block += data.len() as u32;
                if self.resumable {
                    self.block_buf.extend_from_slice(data);
                }
            }
        }
        self.stats.packets_size += data.len() as u64;
        Ok(())
    }

    fn make_new_block(&mut self) -> io::Result<()> {
        match &mut self.comp {
            Comp::None => {}
            Comp::Gzip(g) => {
                g.feed(&mut self.sink, &[], z::Z_FULL_FLUSH)?;
                self.block_crc = g.crc();
            }
            Comp::Zstd(zs) => zs.feed(&mut self.sink, &[], ZSTD_EndDirective::ZSTD_e_end)?,
        }
        // All compressed output so far has been handed to the sink.
        self.block_start = self.sink.pos;
        self.pos_in_block = 0;
        self.block_buf.clear();
        Ok(())
    }

    /// Append one record. `data` longer than 65535 bytes is truncated.
    /// The record header gets incl_len = written length and
    /// orig_len = max(orig_len, incl_len) (writer-simple writes pktlen in both).
    /// Short header records carry only the length (orig_len is lost, like writer-simple); a
    /// timestamp before the file's base second is stored as `usec` only, as writer-simple does
    /// (callers should rotate instead, see [`PcapWriter::short_header_fits`]).
    pub fn write_packet(&mut self, ts_sec: u32, ts_usec: u32, data: &[u8], orig_len: u32) -> io::Result<PacketWrite> {
        let truncated = data.len() > MAX_RECORD_CAPLEN as usize;
        let data = &data[..data.len().min(MAX_RECORD_CAPLEN as usize)];
        let caplen = data.len() as u32;

        let pos = if matches!(self.comp, Comp::None) {
            self.sink.pos
        } else {
            if self.pos_in_block >= self.block_size {
                self.make_new_block()?;
            }
            (self.block_start << self.uncompressed_bits) + self.pos_in_block as u64
        };

        if self.stats.first_packet.is_none() {
            self.stats.first_packet = Some((ts_sec, ts_usec));
        }
        self.stats.last_packet = Some((ts_sec, ts_usec));
        self.stats.packets += 1;

        if let Some(base) = self.short_base {
            let mut hdr = [0u8; 6];
            hdr[0..2].copy_from_slice(&(caplen as u16).to_ne_bytes());
            let t = if base as i64 > ts_sec as i64 { ts_usec } else { (((ts_sec as i64 - base as i64) << 20) as u32) | ts_usec };
            hdr[2..6].copy_from_slice(&t.to_ne_bytes());
            self.write_output(&hdr)?;
        } else {
            let mut hdr = [0u8; 16];
            hdr[0..4].copy_from_slice(&ts_sec.to_ne_bytes());
            hdr[4..8].copy_from_slice(&ts_usec.to_ne_bytes());
            hdr[8..12].copy_from_slice(&caplen.to_ne_bytes());
            hdr[12..16].copy_from_slice(&orig_len.max(caplen).to_ne_bytes());
            self.write_output(&hdr)?;
        }
        self.write_output(data)?;
        Ok(PacketWrite { pos, caplen, truncated })
    }

    /// Finish the compressed stream (Z_FINISH / ZSTD_endStream), flush, and
    /// return the inner writer plus totals (`filesize` = bytes written).
    pub fn finish(mut self) -> io::Result<(W, FileStats)> {
        match &mut self.comp {
            Comp::None => {}
            Comp::Gzip(g) => g.finish(&mut self.sink, self.stats.packets_size)?,
            Comp::Zstd(zs) => zs.feed(&mut self.sink, &[], ZSTD_EndDirective::ZSTD_e_end)?,
        }
        self.sink.out.flush()?;
        self.stats.filesize = self.sink.pos;
        let stats = self.stats;
        Ok((self.sink.out, stats))
    }
}
