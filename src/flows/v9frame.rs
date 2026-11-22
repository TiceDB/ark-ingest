//! NetFlow v9 (RFC 3954) export packets in a byte stream (TCP), framed by parsing.
//!
//! RFC 3954 §2 makes v9 transport independent, but the header carries a record *count*, not a byte
//! length, so a TCP byte stream can only be cut into packets by walking it: the 20-byte header, then
//! FlowSets (each with an explicit 16-bit length) until `count` records were consumed. Records are
//! counted as §5.1 defines: one per template record (FlowSet 0), one per options template record
//! (FlowSet 1), and per data FlowSet `(length - 4) / record length` of its (options) template; the
//! packet ends with the FlowSet that reaches `count`.
//!
//! A data FlowSet whose template is not known yet (data sent before its template, or a reserved
//! FlowSet id) cannot be counted. The packet is then *not* decoded (fail safe, [`V9::Skip`]): the
//! FlowSets are walked by their lengths until a FlowSet boundary holds a plausible next v9 header
//! (version 9 — a reserved FlowSet id that never starts a FlowSet —, sane count and first FlowSet,
//! same source id with sequence +1..4096, export time within a day). If the walk does not find one
//! within 64 KiB or meets a broken FlowSet length, the caller re-synchronises by scanning bytes for
//! a plausible header ([`V9::Bad`]). Templates are learned only from framed packets, so framing and
//! decoding always agree on what is known.
//!
//! Shared by `ark-ingest` (`src/flows/stream.rs`) and `ark-spool` (included by path).

use std::collections::HashMap;

/// Largest v9 packet accepted (the UDP limit; exporters write the same packets to TCP).
const MAX_PKT: usize = 65535;

#[derive(Debug, PartialEq, Eq)]
pub enum V9 {
    /// More bytes are needed.
    Need,
    /// One complete export packet of this many bytes.
    Packet(usize),
    /// An export packet that cannot be framed (template unknown): the next plausible header starts
    /// this many bytes on; the bytes before it are discarded.
    Skip(usize),
    /// Not a v9 packet or broken FlowSet structure: re-synchronise by scanning.
    Bad,
}

/// (source id, sequence number, export seconds) of a header.
type Hdr = (u32, u32, u32);

/// Framing state of one transport session.
#[derive(Default)]
pub struct V9Framer {
    /// Data record length per (source id, template id), from templates and options templates.
    reclen: HashMap<(u32, u16), usize>,
    /// The last header framed (or skipped): continuity reference for re-synchronisation.
    last: Option<Hdr>,
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn hdr(b: &[u8]) -> Hdr {
    (be32(b, 16), be32(b, 12), be32(b, 8))
}

/// Plausible v9 header at `b[0..]` following `last`; `None` = more bytes needed to decide.
fn plausible_after(b: &[u8], last: Option<Hdr>) -> Option<bool> {
    if b.len() < 2 {
        return None;
    }
    if be16(b, 0) != 9 {
        return Some(false);
    }
    if b.len() < 24 {
        return None;
    }
    let (count, (src, seq, secs)) = (be16(b, 2), hdr(b));
    let (fid, flen) = (be16(b, 20), be16(b, 22) as usize);
    if count == 0 || !(fid <= 1 || fid >= 256) || flen < 4 || (fid == 0 && flen < 8) {
        return Some(false);
    }
    if let Some((lsrc, lseq, lsecs)) = last
        && (secs.abs_diff(lsecs) > 86400 || (src == lsrc && !(1..=4096).contains(&seq.wrapping_sub(lseq))))
    {
        return Some(false);
    }
    Some(true)
}

/// Template records of a FlowSet 0 / 1 body: (template id, data record length). `None` = malformed.
fn templates(body: &[u8], options: bool) -> Option<Vec<(u16, usize)>> {
    let mut out = Vec::new();
    let mut r = 0;
    loop {
        let rest = &body[r..];
        if rest.len() < if options { 6 } else { 4 } || be16(rest, 0) < 256 {
            return Some(out); // padding
        }
        let (n, h) = if options { ((be16(rest, 2) as usize + be16(rest, 4) as usize) / 4, 6) } else { (be16(rest, 2) as usize, 4) };
        let end = h + n * 4;
        if end > rest.len() {
            return None;
        }
        let len = (0..n).map(|i| be16(rest, h + i * 4 + 2) as usize).sum();
        out.push((be16(rest, 0), len));
        r += end;
    }
}

impl V9Framer {
    /// Plausible next v9 header at `b[0..]` (scanning for a re-synchronisation point).
    pub fn plausible(&self, b: &[u8]) -> Option<bool> {
        plausible_after(b, self.last)
    }

    /// Frame the export packet at the start of `b` (which starts with version 9).
    pub fn frame(&mut self, b: &[u8]) -> V9 {
        if b.len() < 20 {
            return V9::Need;
        }
        if be16(b, 0) != 9 {
            return V9::Bad;
        }
        let h = hdr(b);
        let mut left = be16(b, 2) as usize;
        let mut learned: Vec<((u32, u16), usize)> = Vec::new();
        let mut o = 20;
        while left > 0 {
            if o + 4 > b.len() {
                return V9::Need;
            }
            let (id, len) = (be16(b, o), be16(b, o + 2) as usize);
            if len < 4 || o + len > MAX_PKT {
                return V9::Bad;
            }
            if o + len > b.len() {
                return V9::Need;
            }
            let body = &b[o + 4..o + len];
            let n = match id {
                0 | 1 => match templates(body, id == 1) {
                    Some(t) => {
                        learned.extend(t.iter().map(|&(tid, l)| ((h.0, tid), l)));
                        t.len()
                    }
                    None => return V9::Bad,
                },
                256.. => {
                    let k = (h.0, id);
                    match learned.iter().rev().find(|x| x.0 == k).map(|x| x.1).or_else(|| self.reclen.get(&k).copied()) {
                        Some(r) if r > 0 => body.len() / r,
                        _ => return self.skip(b, h, o),
                    }
                }
                _ => return self.skip(b, h, o),
            };
            left -= n.min(left);
            o += len;
        }
        self.reclen.extend(learned);
        self.last = Some(h);
        V9::Packet(o)
    }

    /// Walk the FlowSets of an unframeable packet from `o` to the next plausible header.
    fn skip(&mut self, b: &[u8], h: Hdr, mut o: usize) -> V9 {
        loop {
            if o > b.len() {
                return V9::Need; // the FlowSet walked over ends beyond the data so far
            }
            if o > 20 {
                match plausible_after(&b[o..], Some(h)) {
                    Some(true) => {
                        self.last = Some(h);
                        return V9::Skip(o);
                    }
                    None => return V9::Need,
                    Some(false) => {}
                }
            }
            if o + 4 > b.len() {
                return V9::Need;
            }
            let len = be16(b, o + 2) as usize;
            if len < 4 || o + len > MAX_PKT {
                return V9::Bad;
            }
            o += len;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(seq: u32, sets: &[(u16, Vec<u8>)], count: u16) -> Vec<u8> {
        let mut m = vec![0, 9];
        m.extend_from_slice(&count.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 100, 0x65, 0, 0, 0]);
        m.extend_from_slice(&seq.to_be_bytes());
        m.extend_from_slice(&5u32.to_be_bytes());
        for (id, body) in sets {
            m.extend_from_slice(&id.to_be_bytes());
            m.extend_from_slice(&(4 + body.len() as u16).to_be_bytes());
            m.extend_from_slice(body);
        }
        m
    }

    #[test]
    fn count_templates_options_data_and_skip() {
        // template 256: two fields of 4 + 2 bytes (record 6); options template 257: scope 4, option 1
        let t = vec![1, 0, 0, 2, 0, 8, 0, 4, 0, 7, 0, 2];
        let ot = vec![1, 1, 0, 4, 0, 4, 0, 1, 0, 4, 0, 34, 0, 1, 0, 0];
        let data = vec![9u8; 6 * 3 + 2]; // three records + padding
        let p1 = pkt(1, &[(0, t.clone()), (1, ot), (256, data.clone()), (257, vec![1, 2, 3, 4, 5, 0, 0, 0])], 6);
        let p2 = pkt(2, &[(256, data.clone())], 3);
        let mut f = V9Framer::default();
        // data before its template: skipped up to the next header
        let p0 = pkt(0, &[(256, data.clone())], 3);
        let mut s: Vec<u8> = [p0.clone(), p1.clone(), p2.clone()].concat();
        assert_eq!(f.frame(&s), V9::Skip(p0.len()));
        s.drain(..p0.len());
        assert_eq!(f.frame(&s[..p1.len() - 1]), V9::Need);
        assert_eq!(f.frame(&s), V9::Packet(p1.len()));
        s.drain(..p1.len());
        assert_eq!(f.frame(&s), V9::Packet(p2.len()));
        // count reached inside the stream: the rest is the next packet
        assert_eq!(f.frame(&pkt(3, &[(256, data.clone()), (256, data)], 3)), V9::Packet(20 + 24));
        assert_eq!(f.frame(&[0, 9, 0, 1, 0, 0]), V9::Need);
        assert_eq!(f.frame(&pkt(4, &[(256, vec![1, 2])], 1)[..23]), V9::Need);
        // an unframeable packet whose FlowSet ends beyond the data so far
        assert_eq!(f.frame(&pkt(4, &[(300, vec![0; 8])], 1)[..26]), V9::Need);
        let mut bad = pkt(4, &[(256, vec![])], 1);
        bad[22..24].copy_from_slice(&[0, 2]);
        assert_eq!(f.frame(&bad), V9::Bad);
        // continuity: a header with a sequence jump back is not a re-synchronisation point
        assert_eq!(f.plausible(&pkt(1, &[(256, vec![0; 6])], 1)), Some(false));
        assert_eq!(f.plausible(&pkt(5, &[(256, vec![0; 6])], 1)), Some(true));
        for n in 0..80 {
            let g: Vec<u8> = (0..n).map(|i| (i * 53 % 251) as u8).collect();
            let mut g9 = vec![0, 9];
            g9.extend_from_slice(&g);
            let _ = (f.frame(&g), f.frame(&g9), f.plausible(&g9));
        }
    }
}
