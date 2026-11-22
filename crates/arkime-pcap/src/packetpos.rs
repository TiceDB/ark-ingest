//! Session `packetPos` arrays: capture/db.c encoding and viewer/db.js
//! `fixPacketPos` decoding.
//!
//! Layout: for each run of packets in one file, `-fileNum` followed by the
//! positions. In `gap0` mode each position is the delta from the previous
//! position in the same run, and `0` means "same delta as last time".

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketPosMode {
    /// Positions as-is (files doc has no `packetPosEncoding`).
    Raw,
    /// Gap encoding (files doc `packetPosEncoding: "gap0"`, Arkime default).
    Gap0,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketPosError {
    /// File numbers must be >= 1 (`-0` would not be a marker).
    BadFileNum(u32),
    /// A position was pushed before any file marker.
    NoFile,
    /// Position must be > 0 and fit in i64.
    BadPos(u64),
    /// gap0 needs strictly increasing positions within a run: a delta <= 0
    /// would decode as a file marker or as "repeat last gap".
    NotIncreasing { last: i64, pos: i64 },
}

impl fmt::Display for PacketPosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PacketPosError {}

/// Builds one session's `packetPos` array.
#[derive(Clone, Debug)]
pub struct PacketPosEncoder {
    mode: PacketPosMode,
    out: Vec<i64>,
    cur_file: Option<u32>,
    last: i64,
    lastgap: i64,
}

impl PacketPosEncoder {
    pub fn new(mode: PacketPosMode) -> Self {
        PacketPosEncoder { mode, out: Vec::new(), cur_file: None, last: 0, lastgap: 0 }
    }

    pub fn mode(&self) -> PacketPosMode {
        self.mode
    }

    /// Add a packet at `pos` in file `file_num`; emits a file marker when the
    /// file changes (like capture's `session->lastFileNum` check).
    pub fn push(&mut self, file_num: u32, pos: u64) -> Result<(), PacketPosError> {
        if file_num == 0 {
            return Err(PacketPosError::BadFileNum(0));
        }
        if self.cur_file != Some(file_num) {
            self.start_file(file_num)?;
        }
        self.push_pos(pos)
    }

    /// Emit a `-fileNum` marker explicitly.
    pub fn start_file(&mut self, file_num: u32) -> Result<(), PacketPosError> {
        if file_num == 0 {
            return Err(PacketPosError::BadFileNum(0));
        }
        self.out.push(-(file_num as i64));
        self.cur_file = Some(file_num);
        // capture resets both; the viewer only resets `last`, which is why the
        // first gap after a marker is always emitted literally (see push_pos).
        self.last = 0;
        self.lastgap = 0;
        Ok(())
    }

    /// Add a position in the current file.
    pub fn push_pos(&mut self, pos: u64) -> Result<(), PacketPosError> {
        if self.cur_file.is_none() {
            return Err(PacketPosError::NoFile);
        }
        if pos == 0 || pos > i64::MAX as u64 {
            return Err(PacketPosError::BadPos(pos));
        }
        let fpos = pos as i64;
        match self.mode {
            PacketPosMode::Raw => self.out.push(fpos),
            PacketPosMode::Gap0 => {
                if fpos <= self.last {
                    return Err(PacketPosError::NotIncreasing { last: self.last, pos: fpos });
                }
                let gap = fpos - self.last;
                // last == 0 means first position after a marker: never emit 0
                // there (the viewer would add its stale lastgap). gap > 0 so
                // with lastgap reset to 0 this can't match anyway; be explicit.
                if self.last != 0 && gap == self.lastgap {
                    self.out.push(0);
                } else {
                    self.lastgap = gap;
                    self.out.push(gap);
                }
                self.last = fpos;
            }
        }
        Ok(())
    }

    pub fn as_slice(&self) -> &[i64] {
        &self.out
    }

    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    pub fn finish(self) -> Vec<i64> {
        self.out
    }
}

/// Decode exactly as viewer/db.js `fixPacketPos` does (note: `lastgap` is
/// NOT reset on a file marker). Raw mode returns the input unchanged.
pub fn decode_packet_pos(mode: PacketPosMode, packet_pos: &[i64]) -> Vec<i64> {
    let mut v = packet_pos.to_vec();
    if mode == PacketPosMode::Raw {
        return v;
    }
    let mut last = 0i64;
    let mut lastgap = 0i64;
    for p in v.iter_mut() {
        if *p < 0 {
            last = 0;
        } else {
            if *p == 0 {
                *p = last + lastgap;
            } else {
                lastgap = *p;
                *p += last;
            }
            last = *p;
        }
    }
    v
}

/// Most file runs one session's local index keeps (writer_simple_index truncates after 340).
pub const LOCAL_INDEX_MAX_FILES: usize = 340;

/// `localPcapIndex` (writer-simple.c `writer_simple_index`): split a raw `packetPos` array
/// (`-fileNum` markers followed by absolute positions) into one byte string per file run.
/// Each string is appended to `<pcapDir>/<node>-<fileNum>.index`; the session then stores
/// `[-fileNum, offsetInIndexFile, byteLength]` per run (files doc `packetPosEncoding: "localIndex"`).
///
/// Encoding: gap to the previous position of the run (0 = same gap as last time), as base-128
/// little endian digits where the high bit marks the LAST digit (viewer/db.js `fixPacketPos`).
pub fn local_index_runs(raw: &[i64]) -> Vec<(u32, Vec<u8>)> {
    let mut runs: Vec<(u32, Vec<u8>)> = Vec::new();
    let (mut last, mut lastgap) = (0u64, 0u64);
    for &p in raw {
        if p < 0 {
            if runs.len() >= LOCAL_INDEX_MAX_FILES {
                break;
            }
            last = 0;
            lastgap = 0;
            runs.push(((-p) as u32, Vec::new()));
            continue;
        }
        let Some((_, b)) = runs.last_mut() else { continue };
        let pos = p as u64;
        let mut val = pos.wrapping_sub(last);
        if val == lastgap {
            val = 0;
        } else {
            lastgap = val;
        }
        last = pos;
        push_index_varint(b, val);
    }
    runs
}

fn push_index_varint(b: &mut Vec<u8>, val: u64) {
    // Same byte sequence as the unrolled BSB code: up to 8 digits of 7 bits (max 2^56 - 1).
    let mut v = val;
    for _ in 0..7 {
        if v <= 0x7f {
            b.push(0x80 | v as u8);
            return;
        }
        b.push((v & 0x7f) as u8);
        v >>= 7;
    }
    b.push(0x80 | (v & 0x7f) as u8);
}

/// Decode one run of a local index exactly like viewer/db.js (absolute positions).
pub fn decode_local_index(bytes: &[u8]) -> Vec<u64> {
    let (mut last, mut lastgap, mut num, mut mult) = (0u64, 0u64, 0u64, 1u64);
    let mut out = Vec::new();
    for &x in bytes {
        if x & 0x80 != 0 {
            num += (x & 0x7f) as u64 * mult;
            if num != 0 {
                lastgap = num;
            }
            last += lastgap;
            out.push(last);
            num = 0;
            mult = 1;
        } else {
            num += x as u64 * mult;
            mult = mult.wrapping_mul(128);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap0_roundtrip_multi_file() {
        let mut e = PacketPosEncoder::new(PacketPosMode::Gap0);
        let input = [(5u32, 24u64), (5, 124), (5, 224), (5, 400), (6, 24), (6, 124), (6, 224), (7, 100), (7, 200)];
        for (f, p) in input {
            e.push(f, p).unwrap();
        }
        let enc = e.finish();
        assert_eq!(enc, vec![-5, 24, 100, 0, 176, -6, 24, 100, 0, -7, 100, 0]);
        let dec = decode_packet_pos(PacketPosMode::Gap0, &enc);
        assert_eq!(dec, vec![-5, 24, 124, 224, 400, -6, 24, 124, 224, -7, 100, 200]);
    }

    #[test]
    fn gap0_first_after_marker_equal_to_stale_gap() {
        // gap before the marker (100) equals the first position after it:
        // must not be emitted as 0.
        let mut e = PacketPosEncoder::new(PacketPosMode::Gap0);
        for (f, p) in [(1u32, 100u64), (1, 200), (2, 100), (2, 200)] {
            e.push(f, p).unwrap();
        }
        let enc = e.finish();
        assert_eq!(enc, vec![-1, 100, 0, -2, 100, 0]);
        assert_eq!(decode_packet_pos(PacketPosMode::Gap0, &enc), vec![-1, 100, 200, -2, 100, 200]);
    }

    #[test]
    fn local_index_roundtrip() {
        let raw = [-3i64, 24, 124, 224, 324, 400_000, 0x1234_5678_9abc, -4, 24, 90];
        let runs = local_index_runs(&raw);
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].0, 3);
        // 24 -> 0x98; 100 -> 0xe4; same gap -> 0x80 twice
        assert_eq!(&runs[0].1[..4], &[0x98, 0xe4, 0x80, 0x80]);
        assert_eq!(decode_local_index(&runs[0].1), vec![24, 124, 224, 324, 400_000, 0x1234_5678_9abc]);
        assert_eq!(decode_local_index(&runs[1].1), vec![24, 90]);
    }

    #[test]
    fn gap0_rejects_non_increasing() {
        let mut e = PacketPosEncoder::new(PacketPosMode::Gap0);
        e.push(1, 500).unwrap();
        assert!(e.push(1, 500).is_err());
        assert!(e.push(1, 100).is_err());
        assert!(e.push(0, 100).is_err());
        let mut r = PacketPosEncoder::new(PacketPosMode::Raw);
        r.push(3, 500).unwrap();
        r.push(3, 100).unwrap();
        assert_eq!(r.finish(), vec![-3, 500, 100]);
    }
}
