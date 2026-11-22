//! Input files of a lease: streaming readers that hash the raw bytes (full BLAKE3 for the ledger) and a
//! k-way merge by packet timestamp for overlap groups (PLAN §4.3), with exact-duplicate detection
//! across inputs and resumable positions (records consumed per input).

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::reader::{PcapReader, Record};

/// Reads a file and feeds every byte to a shared BLAKE3 hasher.
struct HashTee {
    f: File,
    h: Arc<Mutex<(blake3::Hasher, u64)>>,
}

impl Read for HashTee {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.f.read(buf)?;
        let mut g = self.h.lock().unwrap();
        g.0.update(&buf[..n]);
        g.1 += n as u64;
        Ok(n)
    }
}

/// One input file.
pub struct Input {
    pub file_id: i64,
    /// Engine file index (provenance / files table).
    pub idx: u32,
    pub path: String,
    reader: PcapReader,
    hash: Arc<Mutex<(blake3::Hasher, u64)>>,
    next: Option<Record>,
    /// Records taken from this input (fed or dropped as duplicates).
    pub records: u64,
    pub bytes: u64,
    pub last_ts: Option<(i64, i64)>,
    pub dups: u64,
    /// Arkime 7 multi-section pcapng in place: start offset of each section (`reader::NgSection`);
    /// a record at or past start k belongs to file index `idx + k`. Empty otherwise.
    pub section_starts: Vec<u64>,
    /// Per section: records taken and the last record time (the per-section files doc close update).
    pub sections: Vec<(u64, Option<(i64, i64)>)>,
}

impl Input {
    /// Open `path` (plain, gzip or zstd by magic) and skip the first `skip` records (resume).
    pub fn open(
        path: &str,
        file_id: i64,
        idx: u32,
        skip: u64,
        read_truncated: bool,
        keep_oversize: bool,
        section_starts: Vec<u64>,
    ) -> io::Result<Input> {
        let mut f = File::open(path)?;
        let mut magic = [0u8; 4];
        let n = f.read(&mut magic)?;
        f.seek(SeekFrom::Start(0))?;
        let hash = Arc::new(Mutex::new((blake3::Hasher::new(), 0u64)));
        let tee = BufReader::with_capacity(1 << 20, HashTee { f, h: hash.clone() });
        let r: Box<dyn Read + Send> = if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
            Box::new(BufReader::with_capacity(1 << 20, flate2::read::MultiGzDecoder::new(tee)))
        } else if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
            Box::new(BufReader::with_capacity(1 << 20, zstd::stream::read::Decoder::with_buffer(tee)?))
        } else {
            Box::new(tee)
        };
        let mut reader = PcapReader::new(r);
        reader.read_truncated_packets = read_truncated;
        reader.keep_oversize = keep_oversize;
        let sections = vec![(0, None); section_starts.len()];
        let mut inp = Input {
            file_id,
            idx,
            path: path.to_string(),
            reader,
            hash,
            next: None,
            records: 0,
            bytes: 0,
            last_ts: None,
            dups: 0,
            section_starts,
            sections,
        };
        while inp.records < skip {
            match inp.reader.next_record() {
                Some(r) => inp.count(&r),
                None => break,
            }
        }
        inp.next = inp.reader.next_record();
        Ok(inp)
    }

    fn count(&mut self, r: &Record) {
        self.records += 1;
        self.bytes += r.data.len() as u64;
        self.last_ts = Some((r.ts_sec, r.ts_usec));
        if !self.section_starts.is_empty() {
            let k = self.section(r.pos);
            self.sections[k].0 += 1;
            self.sections[k].1 = Some((r.ts_sec, r.ts_usec));
        }
    }

    /// The section of a record at file offset `pos` (0 without sections).
    pub fn section(&self, pos: u64) -> usize {
        self.section_starts.partition_point(|&s| s <= pos).saturating_sub(1)
    }

    /// The engine file index of a record at file offset `pos`.
    pub fn file_idx(&self, pos: u64) -> u32 {
        self.idx + self.section(pos) as u32
    }

    fn take(&mut self) -> Option<Record> {
        let r = self.next.take()?;
        self.count(&r);
        self.next = self.reader.next_record();
        Some(r)
    }

    pub fn reader_stats(&self) -> &crate::reader::ReaderStats {
        &self.reader.stats
    }

    /// Hex BLAKE3 of the whole raw file (reads whatever the decoder left unread). Call at EOF.
    pub fn blake3_full(&self) -> io::Result<String> {
        let (mut h, n) = {
            let g = self.hash.lock().unwrap();
            (g.0.clone(), g.1)
        };
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(n))?;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let k = f.read(&mut buf)?;
            if k == 0 {
                break;
            }
            h.update(&buf[..k]);
        }
        Ok(h.finalize().to_hex().to_string())
    }
}

/// Duplicate-detection state of a merge (persisted in progress checkpoints).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DedupState {
    pub last_ts: (i64, i64),
    /// (input position in the group, 128-bit hash of the packet bytes) emitted at `last_ts`
    pub seen: Vec<(u32, [u8; 16])>,
}

/// k-way merge of the inputs of one overlap group by (timestamp, input order).
pub struct Merge {
    pub inputs: Vec<Input>,
    /// Detect exact duplicates (same timestamp and bytes) across inputs (`dedupOverlap`, default on).
    pub dedup: bool,
    pub state: DedupState,
}

impl Merge {
    pub fn new(inputs: Vec<Input>, dedup: bool, state: DedupState) -> Merge {
        let dedup = dedup && inputs.len() > 1;
        Merge { inputs, dedup, state }
    }

    /// Next packet in merge order: (input position, record). Duplicates are counted and skipped.
    #[allow(clippy::should_implement_trait)] // fallible merge step with side effects, not an Iterator
    pub fn next(&mut self) -> Option<(usize, Record)> {
        loop {
            let mut best: Option<(usize, (i64, i64))> = None;
            for (k, inp) in self.inputs.iter().enumerate() {
                if let Some(r) = &inp.next {
                    let t = (r.ts_sec, r.ts_usec);
                    if best.is_none_or(|(_, bt)| t < bt) {
                        best = Some((k, t));
                    }
                }
            }
            let (k, t) = best?;
            let r = self.inputs[k].take().unwrap();
            if !self.dedup {
                return Some((k, r));
            }
            let mut key = [0u8; 16];
            key.copy_from_slice(&blake3::hash(&r.data).as_bytes()[..16]);
            if t != self.state.last_ts {
                self.state.last_ts = t;
                self.state.seen.clear();
            } else if self.state.seen.iter().any(|&(j, h)| j != k as u32 && h == key) {
                self.inputs[k].dups += 1;
                continue;
            }
            self.state.seen.push((k as u32, key));
            return Some((k, r));
        }
    }
}
