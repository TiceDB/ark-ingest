//! Checkpoint files on the shared filesystem (PLAN §4.6.4, tier T2).
//!
//! Layout: `<checkpointDir>/<stream>/<gen>-<seq>.ckpt` (header: engine + worker state, zstd(postcard))
//! plus one part per exporting shard `<gen>-<seq>.ckpt.p<k>` (zstd stream of length-prefixed postcard
//! session records). Parts are written and fsynced first, then the header goes to a temp name, is
//! fsynced and renamed (the atomic commit), then the directory is fsynced. The reference stored in the
//! coordinator is the path relative to `checkpointDir`.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::engine::EngineState;
use crate::shard::SesRec;

const MAGIC: &[u8; 8] = b"ARKCKPT\x01";
const PART_MAGIC: &[u8; 8] = b"ARKPART\x01";
pub const VERSION: u32 = 3;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum CkKind {
    /// End of a batch: the next lease starts after the files it lists as committed.
    Batch,
    /// During a lease: input positions inside the (not yet completed) leased files.
    Progress,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PartInfo {
    pub name: String,
    pub sessions: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Header<W> {
    pub version: u32,
    /// Software + field registry fingerprint; a checkpoint is only loaded by a compatible worker.
    pub compat: String,
    /// Field expressions by registry position (session records store positions).
    pub fields: Vec<String>,
    pub stream: String,
    pub generation: i64,
    pub created_ms: u64,
    pub kind: CkKind,
    /// Progress checkpoints: the committed checkpoint the lease started from.
    pub base_ref: Option<String>,
    pub engine: EngineState,
    pub worker: W,
    pub parts: Vec<PartInfo>,
}

pub fn compat_string() -> String {
    format!("ark-ingest/{}/ckpt{VERSION}", env!("CARGO_PKG_VERSION"))
}

pub fn field_list() -> Vec<String> {
    crate::field::try_registry().map(|r| r.infos.iter().map(|i| i.expression.clone()).collect()).unwrap_or_default()
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect()
}

/// Checkpoint directory of one stream.
pub struct CkDir {
    pub root: PathBuf,
    pub stream_dir: String,
}

impl CkDir {
    pub fn new(root: &Path, stream: &str) -> CkDir {
        CkDir { root: root.to_path_buf(), stream_dir: sanitize(stream) }
    }

    pub fn path_of(&self, r: &str) -> PathBuf {
        self.root.join(r)
    }

    /// Reference for a new checkpoint of generation `generation`.
    pub fn new_ref(&self, generation: i64, seq: u32) -> String {
        format!("{}/{generation}-{seq}.ckpt", self.stream_dir)
    }

    /// Remove the partition checkpoint directories (`p<i>of<k>`) of a stream that is no longer
    /// partitioned.
    pub fn cleanup_partitions(&self) {
        let dir = self.root.join(&self.stream_dir);
        let Ok(rd) = std::fs::read_dir(&dir) else { return };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let is_part = name.strip_prefix('p').and_then(|r| r.split_once("of")).is_some_and(|(a, b)| {
                !a.is_empty() && !b.is_empty() && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit())
            });
            if is_part && e.path().is_dir() {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }

    /// Delete every checkpoint file of the stream except those belonging to `keep`.
    pub fn cleanup(&self, keep: &[&str]) {
        let dir = self.root.join(&self.stream_dir);
        let Ok(rd) = std::fs::read_dir(&dir) else { return };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = format!("{}/{name}", self.stream_dir);
            if keep.iter().any(|k| rel == *k || rel.starts_with(&format!("{k}.p"))) {
                continue;
            }
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Writer of one part file (used on a shard thread).
pub struct PartWriter {
    enc: Option<zstd::stream::write::Encoder<'static, BufWriter<File>>>,
    pub sessions: u64,
    buf: Vec<u8>,
}

impl PartWriter {
    pub fn create(path: &Path) -> io::Result<PartWriter> {
        let mut f = BufWriter::with_capacity(1 << 20, File::create(path)?);
        f.write_all(PART_MAGIC)?;
        let mut enc = zstd::stream::write::Encoder::new(f, 1)?;
        enc.include_checksum(true)?;
        Ok(PartWriter { enc: Some(enc), sessions: 0, buf: Vec::new() })
    }

    pub fn write(&mut self, r: &SesRec) -> io::Result<()> {
        self.buf.clear();
        postcard::to_io(r, &mut self.buf).map_err(|e| io::Error::other(e.to_string()))?;
        let enc = self.enc.as_mut().ok_or_else(|| io::Error::other("part finished"))?;
        enc.write_all(&(self.buf.len() as u32).to_le_bytes())?;
        enc.write_all(&self.buf)?;
        self.sessions += 1;
        Ok(())
    }

    /// Flush, fsync.
    pub fn finish(&mut self) -> io::Result<u64> {
        if let Some(enc) = self.enc.take() {
            let mut w = enc.finish()?;
            w.flush()?;
            let f = w.into_inner().map_err(|e| io::Error::other(e.to_string()))?;
            f.sync_all()?;
        }
        Ok(self.sessions)
    }
}

pub type SharedPart = Arc<Mutex<Option<Result<PartWriter, String>>>>;

/// Write the header atomically (tmp + fsync + rename + dir fsync).
pub fn write_header<W: Serialize>(path: &Path, h: &Header<W>) -> io::Result<()> {
    let tmp = path.with_extension("ckpt.tmp");
    {
        let mut f = BufWriter::new(OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?);
        f.write_all(MAGIC)?;
        let mut enc = zstd::stream::write::Encoder::new(&mut f, 3)?;
        enc.include_checksum(true)?;
        let b = postcard::to_stdvec(h).map_err(|e| io::Error::other(e.to_string()))?;
        enc.write_all(&b)?;
        enc.finish()?;
        f.flush()?;
        f.get_ref().sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(d) = path.parent() {
        File::open(d)?.sync_all()?;
    }
    Ok(())
}

pub fn read_header<W: serde::de::DeserializeOwned>(path: &Path) -> Result<Header<W>, String> {
    let mut f = BufReader::new(File::open(path).map_err(|e| format!("{}: {e}", path.display()))?);
    let mut m = [0u8; 8];
    f.read_exact(&mut m).map_err(|e| format!("{}: {e}", path.display()))?;
    if &m != MAGIC {
        return Err(format!("{}: not a checkpoint", path.display()));
    }
    let mut b = Vec::new();
    zstd::stream::read::Decoder::new(f).and_then(|mut d| d.read_to_end(&mut b)).map_err(|e| format!("{}: {e}", path.display()))?;
    let h: Header<W> = postcard::from_bytes(&b).map_err(|e| format!("{}: {e}", path.display()))?;
    if h.version != VERSION {
        return Err(format!("{}: checkpoint version {} (want {VERSION})", path.display(), h.version));
    }
    if h.compat != compat_string() {
        return Err(format!("{}: written by {} (this is {})", path.display(), h.compat, compat_string()));
    }
    let cur = field_list();
    if h.fields.len() > cur.len() || h.fields.iter().zip(&cur).any(|(a, b)| a != b) {
        return Err(format!("{}: field registry differs from this worker's (config or WISE fields changed)", path.display()));
    }
    Ok(h)
}

/// Records of one part file.
pub struct PartReader {
    dec: zstd::stream::read::Decoder<'static, BufReader<BufReader<File>>>,
    left: u64,
    name: String,
}

impl PartReader {
    pub fn open(path: &Path, sessions: u64) -> Result<PartReader, String> {
        let mut f = BufReader::with_capacity(1 << 20, File::open(path).map_err(|e| format!("{}: {e}", path.display()))?);
        let mut m = [0u8; 8];
        f.read_exact(&mut m).map_err(|e| format!("{}: {e}", path.display()))?;
        if &m != PART_MAGIC {
            return Err(format!("{}: not a checkpoint part", path.display()));
        }
        let dec = zstd::stream::read::Decoder::new(f).map_err(|e| e.to_string())?;
        Ok(PartReader { dec, left: sessions, name: path.display().to_string() })
    }
}

impl Iterator for PartReader {
    type Item = Result<SesRec, String>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            // the checksum is verified at the end of the frame
            let mut rest = Vec::new();
            return match self.dec.read_to_end(&mut rest) {
                Ok(0) => None,
                Ok(_) => Some(Err(format!("{}: trailing data", self.name))),
                Err(e) => Some(Err(format!("{}: {e}", self.name))),
            };
        }
        self.left -= 1;
        let mut l = [0u8; 4];
        if let Err(e) = self.dec.read_exact(&mut l) {
            return Some(Err(format!("{}: {e}", self.name)));
        }
        let mut b = vec![0u8; u32::from_le_bytes(l) as usize];
        if let Err(e) = self.dec.read_exact(&mut b) {
            return Some(Err(format!("{}: {e}", self.name)));
        }
        Some(postcard::from_bytes(&b).map_err(|e| format!("{}: {e}", self.name)))
    }
}
