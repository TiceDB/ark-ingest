//! Native reader for nfdump `nfcapd.*` files, file layout version 2 (nfdump >= 1.7) with V3 records.
//!
//! Supported: uncompressed, LZ4 and ZSTD blocks; record types V3 (11) and ExporterInfo (7).
//! Not supported (error with a hint): layout version 1 (nfdump 1.6; convert with
//! `nfdump -r old -w new`), LZO and BZ2 compression (`nfdump -r f -z=zstd -w g`), encrypted files.
//! nfdump writes host byte order; files from little-endian hosts are assumed (x86, arm64).

use std::collections::HashMap;

use super::{FlowKind, FlowRecord, v4};

pub const MAGIC: [u8; 2] = [0x0c, 0xa5];

pub fn is_nfcapd(head: &[u8]) -> bool {
    head.len() >= 4 && head[..2] == MAGIC
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// LZ4 block format decompression (no frame), bounded by `cap`.
pub fn lz4_block(src: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(cap.min(src.len() * 4));
    let mut i = 0;
    let err = || "lz4: corrupt block".to_string();
    while i < src.len() {
        let tok = src[i];
        i += 1;
        let mut lit = (tok >> 4) as usize;
        if lit == 15 {
            loop {
                let b = *src.get(i).ok_or_else(err)?;
                i += 1;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        let l = src.get(i..i + lit).ok_or_else(err)?;
        if out.len() + lit > cap {
            return Err("lz4: block larger than limit".into());
        }
        out.extend_from_slice(l);
        i += lit;
        if i >= src.len() {
            break; // last sequence has literals only
        }
        let off = le16(src, i) as usize;
        i += 2;
        if off == 0 || off > out.len() {
            return Err(err());
        }
        let mut ml = (tok & 15) as usize + 4;
        if tok & 15 == 15 {
            loop {
                let b = *src.get(i).ok_or_else(err)?;
                i += 1;
                ml += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if out.len() + ml > cap {
            return Err("lz4: block larger than limit".into());
        }
        let start = out.len() - off;
        for k in 0..ml {
            let b = out[start + k];
            out.push(b);
        }
    }
    Ok(out)
}

#[derive(Default, Debug, Clone)]
pub struct NfcapdStats {
    pub blocks: u64,
    pub records: u64,
    pub v3_records: u64,
    pub skipped_records: u64,
}

/// Read a whole nfcapd file; calls `f` once per data block with its flow records.
pub fn read(path: &str, mut f: impl FnMut(Vec<FlowRecord>)) -> Result<NfcapdStats, String> {
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    parse(&data, &mut f).map_err(|e| format!("{path}: {e}"))
}

pub fn parse(data: &[u8], f: &mut dyn FnMut(Vec<FlowRecord>)) -> Result<NfcapdStats, String> {
    if data.len() < 40 || !is_nfcapd(data) {
        return Err("not an nfcapd file".into());
    }
    let layout = le16(data, 2);
    if layout != 2 {
        return Err(format!(
            "nfcapd layout version {layout} not supported (nfdump 1.6 files: convert with `nfdump -r old -w new` using nfdump >= 1.7)"
        ));
    }
    let compression = data[16];
    if data[17] != 0 {
        return Err("encrypted nfcapd files are not supported".into());
    }
    match compression {
        0 | 3 | 4 => {}
        1 => return Err("LZO-compressed nfcapd files are not supported; recompress: nfdump -r F -z=zstd -w G".into()),
        2 => return Err("BZ2-compressed nfcapd files are not supported; recompress: nfdump -r F -z=zstd -w G".into()),
        c => return Err(format!("unknown nfcapd compression {c}")),
    }
    let off_appendix = le64(data, 24) as usize;
    let mut st = NfcapdStats::default();
    let mut exporters: HashMap<u16, [u8; 16]> = HashMap::new();
    let mut o = 40;
    while o + 12 <= data.len() {
        let nrec = le32(data, o) as usize;
        let size = le32(data, o + 4) as usize;
        let btype = le16(data, o + 8);
        let body = data.get(o + 12..o + 12 + size).ok_or("truncated data block")?;
        let in_appendix = off_appendix != 0 && o >= off_appendix;
        o += 12 + size;
        st.blocks += 1;
        if btype != 2 && btype != 3 {
            continue;
        }
        const CAP: usize = 64 << 20;
        let plain: std::borrow::Cow<[u8]> = match compression {
            0 => body.into(),
            3 => lz4_block(body, CAP)?.into(),
            _ => zstd::bulk::decompress(body, CAP).map_err(|e| format!("zstd: {e}"))?.into(),
        };
        let mut recs = Vec::new();
        let b = &plain[..];
        let mut p = 0;
        for _ in 0..nrec {
            if p + 4 > b.len() {
                return Err("truncated record".into());
            }
            let rtype = le16(b, p);
            let rsize = le16(b, p + 2) as usize;
            if rsize < 4 || p + rsize > b.len() {
                return Err("bad record size".into());
            }
            let r = &b[p..p + rsize];
            p += rsize;
            st.records += 1;
            match rtype {
                7 if rsize >= 32 => {
                    let ip = &r[8..24];
                    let fam = le16(r, 24);
                    let sysid = le16(r, 26);
                    let a = if fam == 2 {
                        v4(le32(ip, 8).to_be_bytes())
                    } else {
                        let mut a = [0u8; 16];
                        a[..8].copy_from_slice(&le64(ip, 0).to_be_bytes());
                        a[8..].copy_from_slice(&le64(ip, 8).to_be_bytes());
                        a
                    };
                    exporters.insert(sysid, a);
                }
                11 if !in_appendix => {
                    st.v3_records += 1;
                    match v3(r, &exporters) {
                        Some(x) => recs.push(x),
                        None => st.skipped_records += 1,
                    }
                }
                _ => st.skipped_records += 1,
            }
        }
        if !recs.is_empty() {
            f(recs);
        }
    }
    Ok(st)
}

fn v3(r: &[u8], exporters: &HashMap<u16, [u8; 16]>) -> Option<FlowRecord> {
    if r.len() < 12 {
        return None;
    }
    let nel = r[4] as usize;
    // header: type, size, numElements, (unused), engineType, engineID, exporterID, flags, nfversion
    let engine = ((r[6] as u32) << 8) | r[7] as u32;
    let sysid = le16(r, 8);
    let mut f = FlowRecord { kind: Some(FlowKind::Nfcapd), domain: engine, sampling: 1, ..Default::default() };
    f.exporter = exporters.get(&sysid).copied().unwrap_or([0; 16]);
    let (mut have_ip, mut have_gen) = (false, false);
    let mut o = 12;
    for _ in 0..nel {
        if o + 4 > r.len() {
            break;
        }
        let et = le16(r, o);
        let el = le16(r, o + 2) as usize;
        if el < 4 || o + el > r.len() {
            break;
        }
        let e = &r[o + 4..o + el];
        o += el;
        match et {
            1 if e.len() >= 48 => {
                f.first_ms = le64(e, 0) as i64;
                f.last_ms = le64(e, 8) as i64;
                f.packets = le64(e, 24);
                f.bytes = le64(e, 32);
                f.sport = le16(e, 40);
                f.dport = le16(e, 42);
                f.proto = e[44];
                f.tcp_flags = if f.proto == 6 { e[45] } else { 0 };
                have_gen = true;
            }
            2 if e.len() >= 8 => {
                f.src = v4(le32(e, 0).to_be_bytes());
                f.dst = v4(le32(e, 4).to_be_bytes());
                have_ip = true;
            }
            3 if e.len() >= 32 => {
                for (k, a) in [&mut f.src, &mut f.dst].into_iter().enumerate() {
                    a[..8].copy_from_slice(&le64(e, k * 16).to_be_bytes());
                    a[8..].copy_from_slice(&le64(e, k * 16 + 8).to_be_bytes());
                }
                have_ip = true;
            }
            5 if e.len() >= 24 => {
                let (op, ob) = (le64(e, 8), le64(e, 16));
                if op != 0 || ob != 0 {
                    f.rev_packets = op;
                    f.rev_bytes = ob;
                    f.has_rev = true;
                }
            }
            6 if e.len() >= 4 => {
                let v = le32(e, 0) as u16;
                if v != 0 {
                    f.vlan = Some(v & 0xfff);
                }
            }
            _ => {}
        }
    }
    if have_ip && have_gen { Some(f) } else { None }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lz4_roundtrip_small() {
        // "abcabcabcabc" : literals "abc" + match off 3 len 9
        let blk = [0x35u8, b'a', b'b', b'c', 3, 0, 0x00];
        // last token must be literal-only; use one with 0 literals at end
        let out = super::lz4_block(&blk[..6], 1 << 10).unwrap();
        assert_eq!(&out, b"abcabcabcabc");
    }
}
