//! Native reader for nfdump `nfcapd.*` files.
//!
//! * File layout 1 (nfdump 1.5/1.6: data block type 2, common records (type 10) + extension maps
//!   (type 2)) and layout 2 (nfdump >= 1.7: data block type 3, V3 records (type 11)); exporter info
//!   records (type 7) in both.
//! * Block compression: none, LZO1X, BZ2, LZ4, ZSTD (all pure Rust, bounded).
//! * Byte order: nfdump writes host byte order (the magic tells which); files written on big-endian
//!   hosts are read as well (nfdump itself rejects them with "bad magic").
//! * Encryption: the layout 2 header has an `encryption` byte, but no nfdump version implements
//!   encryption (it only ever writes 0 and refuses anything else); such files are refused here too.

use std::collections::HashMap;

use super::{FlowFields, FlowKind, FlowRecord, ff, v4};

pub const MAGIC: [u8; 2] = [0x0c, 0xa5];

pub fn is_nfcapd(head: &[u8]) -> bool {
    head.len() >= 4 && (head[..2] == MAGIC || head[..2] == [0xa5, 0x0c])
}

/// Host byte order of the writer.
#[derive(Clone, Copy)]
struct E {
    be: bool,
}

impl E {
    fn u16(self, b: &[u8], o: usize) -> u16 {
        let v: [u8; 2] = b.get(o..o + 2).and_then(|s| s.try_into().ok()).unwrap_or([0; 2]);
        if self.be { u16::from_be_bytes(v) } else { u16::from_le_bytes(v) }
    }
    fn u32(self, b: &[u8], o: usize) -> u32 {
        let v: [u8; 4] = b.get(o..o + 4).and_then(|s| s.try_into().ok()).unwrap_or([0; 4]);
        if self.be { u32::from_be_bytes(v) } else { u32::from_le_bytes(v) }
    }
    fn u64(self, b: &[u8], o: usize) -> u64 {
        let v: [u8; 8] = b.get(o..o + 8).and_then(|s| s.try_into().ok()).unwrap_or([0; 8]);
        if self.be { u64::from_be_bytes(v) } else { u64::from_le_bytes(v) }
    }
    /// IPv6 address stored as two host-order u64.
    fn ip6(self, b: &[u8], o: usize) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[..8].copy_from_slice(&self.u64(b, o).to_be_bytes());
        a[8..].copy_from_slice(&self.u64(b, o + 8).to_be_bytes());
        a
    }
    /// IPv4 address stored as a host-order u32.
    fn ip4(self, b: &[u8], o: usize) -> [u8; 16] {
        v4(self.u32(b, o).to_be_bytes())
    }
    /// MAC address stored in the low 48 bits of a host-order u64.
    fn mac(self, b: &[u8], o: usize) -> Option<[u8; 6]> {
        let v = self.u64(b, o);
        if v == 0 {
            return None;
        }
        let x = v.to_be_bytes();
        Some([x[2], x[3], x[4], x[5], x[6], x[7]])
    }
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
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
    pub layout: u16,
    pub compression: &'static str,
    pub big_endian: bool,
    pub blocks: u64,
    pub records: u64,
    /// V3 (layout 2) or common (layout 1) flow records.
    pub v3_records: u64,
    pub skipped_records: u64,
}

/// Read a whole nfcapd file; calls `f` once per data block with its flow records.
pub fn read(path: &str, mut f: impl FnMut(Vec<FlowRecord>)) -> Result<NfcapdStats, String> {
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    parse(&data, &mut f).map_err(|e| format!("{path}: {e}"))
}

/// Upper bound of one decompressed block (nfdump: 1.6 5 MB, 1.7 BUFFSIZE 5 MB / 2 MB blocks).
const CAP: usize = 64 << 20;

const COMPRESSION: [&str; 5] = ["none", "lzo", "bz2", "lz4", "zstd"];

/// Extension maps of layout 1 files: map id -> extension ids.
type Maps = HashMap<u16, Vec<u16>>;

pub fn parse(data: &[u8], f: &mut dyn FnMut(Vec<FlowRecord>)) -> Result<NfcapdStats, String> {
    if data.len() < 40 || !is_nfcapd(data) {
        return Err("not an nfcapd file".into());
    }
    let e = E { be: data[0] == 0xa5 };
    let layout = e.u16(data, 2);
    let mut st = NfcapdStats { layout, big_endian: e.be, ..Default::default() };
    let (compression, first_block, off_appendix) = match layout {
        1 => {
            // magic, version, flags u32, NumBlocks u32, ident[128], stat_record (136 bytes)
            let flags = e.u32(data, 4);
            let c = if flags & 0x1 != 0 {
                1
            } else if flags & 0x8 != 0 {
                2
            } else if flags & 0x10 != 0 {
                3
            } else if flags & 0x20 != 0 {
                4 // ZSTD flag of late 1.6 development builds
            } else {
                0
            };
            (c, 4 + 4 + 4 + 128 + 136, 0usize)
        }
        2 => {
            if data[17] != 0 {
                return Err(format!(
                    "nfcapd file declares encryption {} (no nfdump version implements encryption; refused like nfdump does)",
                    data[17]
                ));
            }
            (data[16], 40, e.u64(data, 24) as usize)
        }
        v => return Err(format!("nfcapd layout version {v} not supported (known: 1 = nfdump 1.6, 2 = nfdump >= 1.7)")),
    };
    st.compression = COMPRESSION.get(compression as usize).copied().ok_or_else(|| format!("unknown nfcapd compression {compression}"))?;
    let mut exporters: HashMap<u16, [u8; 16]> = HashMap::new();
    let mut maps: Maps = HashMap::new();
    let mut o = first_block;
    while o + 12 <= data.len() {
        let nrec = e.u32(data, o) as usize;
        let size = e.u32(data, o + 4) as usize;
        let btype = e.u16(data, o + 8);
        let bflags = e.u16(data, o + 10);
        let body = data.get(o + 12..o + 12 + size).ok_or("truncated data block")?;
        let in_appendix = off_appendix != 0 && o >= off_appendix;
        o += 12 + size;
        st.blocks += 1;
        if btype != 2 && btype != 3 {
            continue;
        }
        // layout 2: bit 0 of the block flags = this block is stored uncompressed
        let c = if layout == 2 && bflags & 1 != 0 { 0 } else { compression };
        let plain: std::borrow::Cow<[u8]> = match c {
            0 => body.into(),
            1 => super::lzo::decompress(body, CAP)?.into(),
            2 => super::bz2::decompress(body, CAP)?.into(),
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
            let rtype = e.u16(b, p);
            let rsize = e.u16(b, p + 2) as usize;
            if rsize < 4 || p + rsize > b.len() {
                return Err("bad record size".into());
            }
            let r = &b[p..p + rsize];
            p += rsize;
            st.records += 1;
            match rtype {
                // extension map (layout 1): type, size, map_id, extension_size, ex_id[] (0-terminated)
                2 if rsize >= 8 => {
                    let id = e.u16(r, 4);
                    let ids: Vec<u16> = (8..rsize).step_by(2).map(|k| e.u16(r, k)).take_while(|&x| x != 0).collect();
                    maps.insert(id, ids);
                }
                7 if rsize >= 32 => {
                    // exporter info: header, version u32, ip_addr_t (16), sa_family u16, sysid u16, id u32
                    let fam = e.u16(r, 24);
                    let sysid = e.u16(r, 26);
                    // ip_addr_t keeps an IPv4 address in the third u32 (LE) / fourth u32 (BE)
                    let a = if fam == 2 { e.ip4(r, if e.be { 20 } else { 16 }) } else { e.ip6(r, 8) };
                    exporters.insert(sysid, a);
                }
                10 if !in_appendix => {
                    st.v3_records += 1;
                    match common_v1(e, r, &maps, &exporters) {
                        Some(x) => recs.push(x),
                        None => st.skipped_records += 1,
                    }
                }
                11 if !in_appendix => {
                    st.v3_records += 1;
                    match v3(e, r, &exporters) {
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
    if o != data.len() {
        return Err("truncated block header".into());
    }
    Ok(st)
}

/// Size in bytes of a layout 1 extension (nfdump 1.6 nfx.c `extension_descriptor`); None = unknown.
fn ext_size(id: u16) -> Option<usize> {
    Some(match id {
        0..=3 => 0,
        4 | 6 | 8 | 9 | 11 | 13 | 14 | 16 | 18 | 23 | 25 | 38 => 4,
        5 | 7 | 15 | 17 | 19 | 26 | 27 | 39 | 48 => 8,
        10 | 12 | 20 | 21 | 24 => 16,
        22 => 40,
        37 => 20,
        40 => 32,
        41 | 42 | 45 => 24,
        43 => 72,
        46 => 12,
        47 => 8,
        _ => return None,
    })
}

/// nfdump 1.6 `common_record_t` (type 10) + extensions per its extension map.
fn common_v1(e: E, r: &[u8], maps: &Maps, exporters: &HashMap<u16, [u8; 16]>) -> Option<FlowRecord> {
    if r.len() < 32 {
        return None;
    }
    let flags = e.u16(r, 4);
    let map = maps.get(&e.u16(r, 6))?;
    let msec_first = e.u16(r, 8) as i64;
    let msec_last = e.u16(r, 10) as i64;
    let first = e.u32(r, 12) as i64;
    let last = e.u32(r, 16) as i64;
    let mut f = FlowRecord {
        kind: Some(FlowKind::Nfcapd),
        sampling: 1,
        first_ms: first * 1000 + msec_first,
        last_ms: last * 1000 + msec_last,
        tcp_flags: r[21],
        proto: r[22],
        sport: e.u16(r, 24),
        dport: e.u16(r, 26),
        ..Default::default()
    };
    if f.proto != 6 {
        f.tcp_flags = 0;
    }
    f.exporter = exporters.get(&e.u16(r, 28)).copied().unwrap_or([0; 16]);
    let mut o = 32;
    if flags & 1 != 0 {
        f.src = e.ip6(r, o);
        f.dst = e.ip6(r, o + 16);
        o += 32;
    } else {
        f.src = e.ip4(r, o);
        f.dst = e.ip4(r, o + 4);
        o += 8;
    }
    if flags & 2 != 0 {
        f.packets = e.u64(r, o);
        o += 8;
    } else {
        f.packets = e.u32(r, o) as u64;
        o += 4;
    }
    if flags & 4 != 0 {
        f.bytes = e.u64(r, o);
        o += 8;
    } else {
        f.bytes = e.u32(r, o) as u64;
        o += 4;
    }
    if o > r.len() {
        return None;
    }
    let (mut op, mut ob) = (0u64, 0u64);
    let mut x = FlowFields::default();
    x.int(ff::TOS, r[23] as u64);
    x.int(ff::END_REASON, r[31] as u64);
    for &id in map {
        let sz = ext_size(id)?;
        if o + sz > r.len() {
            return None;
        }
        match id {
            4 => {
                x.int(ff::IN_IF, e.u16(r, o) as u64);
                x.int(ff::OUT_IF, e.u16(r, o + 2) as u64);
            }
            5 | 7 => {
                let (a, b) = if id == 5 { (ff::IN_IF, ff::OUT_IF) } else { (ff::SRC_AS, ff::DST_AS) };
                x.int(a, e.u32(r, o) as u64);
                x.int(b, e.u32(r, o + 4) as u64);
            }
            6 => {
                x.int(ff::SRC_AS, e.u16(r, o) as u64);
                x.int(ff::DST_AS, e.u16(r, o + 2) as u64);
            }
            8 => {
                // dst_tos, dir, src_mask, dst_mask
                x.int(ff::SRC_MASK, r[o + 2] as u64);
                x.int(ff::DST_MASK, r[o + 3] as u64);
            }
            9 => x.ip(ff::NEXTHOP, e.ip4(r, o)),
            10 => x.ip(ff::NEXTHOP, e.ip6(r, o)),
            11 => x.ip(ff::BGP_NEXTHOP, e.ip4(r, o)),
            12 => x.ip(ff::BGP_NEXTHOP, e.ip6(r, o)),
            13 => {
                let v = e.u16(r, o);
                if v != 0 {
                    f.vlan = Some(v & 0xfff);
                }
                x.int(ff::IN_VLAN, (v & 0xfff) as u64);
                x.int(ff::OUT_VLAN, (e.u16(r, o + 2) & 0xfff) as u64);
            }
            22 => {
                for k in 0..10 {
                    x.int(ff::MPLS, (e.u32(r, o + 4 * k) >> 4) as u64);
                }
            }
            26 => {
                x.int(ff::NEXT_AS, e.u32(r, o) as u64);
                x.int(ff::PREV_AS, e.u32(r, o + 4) as u64);
            }
            38 => {
                x.int(ff::NAT_SRC_PORT, e.u16(r, o) as u64);
                x.int(ff::NAT_DST_PORT, e.u16(r, o + 2) as u64);
            }
            39 => {
                x.ip(ff::NAT_SRC_IP, e.ip4(r, o));
                x.ip(ff::NAT_DST_IP, e.ip4(r, o + 4));
            }
            40 => {
                x.ip(ff::NAT_SRC_IP, e.ip6(r, o));
                x.ip(ff::NAT_DST_IP, e.ip6(r, o + 16));
            }
            46 => x.int(ff::NAT_EVENT, r[o] as u64),
            14 => op = e.u32(r, o) as u64,
            15 => op = e.u64(r, o),
            16 => ob = e.u32(r, o) as u64,
            17 => ob = e.u64(r, o),
            20 => {
                f.src_mac = e.mac(r, o);
                f.dst_mac = e.mac(r, o + 8);
            }
            25 => f.domain = ((r[o + 2] as u32) << 8) | r[o + 3] as u32,
            _ => {}
        }
        o += sz;
    }
    if op != 0 || ob != 0 {
        f.rev_packets = op;
        f.rev_bytes = ob;
        f.has_rev = true;
    }
    if !x.v.is_empty() {
        f.ff = Some(Box::new(x));
    }
    Some(f)
}

fn v3(e: E, r: &[u8], exporters: &HashMap<u16, [u8; 16]>) -> Option<FlowRecord> {
    if r.len() < 12 {
        return None;
    }
    let nel = e.u16(r, 4) as usize;
    // header: type, size, numElements, engineType, engineID, exporterID, flags, nfversion
    let engine = ((r[6] as u32) << 8) | r[7] as u32;
    let sysid = e.u16(r, 8);
    let mut f = FlowRecord { kind: Some(FlowKind::Nfcapd), domain: engine, sampling: 1, ..Default::default() };
    f.exporter = exporters.get(&sysid).copied().unwrap_or([0; 16]);
    let (mut have_ip, mut have_gen) = (false, false);
    let mut ffx = FlowFields::default();
    let mut o = 12;
    for _ in 0..nel {
        if o + 4 > r.len() {
            break;
        }
        let et = e.u16(r, o);
        let el = e.u16(r, o + 2) as usize;
        if el < 4 || o + el > r.len() {
            break;
        }
        let x = &r[o + 4..o + el];
        o += el;
        match et {
            1 if x.len() >= 48 => {
                f.first_ms = e.u64(x, 0) as i64;
                f.last_ms = e.u64(x, 8) as i64;
                f.packets = e.u64(x, 24);
                f.bytes = e.u64(x, 32);
                f.sport = e.u16(x, 40);
                f.dport = e.u16(x, 42);
                f.proto = x[44];
                f.tcp_flags = if f.proto == 6 { x[45] } else { 0 };
                ffx.int(ff::TOS, x[47] as u64);
                have_gen = true;
            }
            4 if x.len() >= 14 => {
                // input, output, srcMask, dstMask, dir, dstTos, biFlowDir, flowEndReason
                ffx.int(ff::IN_IF, e.u32(x, 0) as u64);
                ffx.int(ff::OUT_IF, e.u32(x, 4) as u64);
                ffx.int(ff::SRC_MASK, x[8] as u64);
                ffx.int(ff::DST_MASK, x[9] as u64);
                ffx.int(ff::END_REASON, x[13] as u64);
            }
            7 if x.len() >= 8 => {
                ffx.int(ff::SRC_AS, e.u32(x, 0) as u64);
                ffx.int(ff::DST_AS, e.u32(x, 4) as u64);
            }
            8 if x.len() >= 4 => ffx.ip(ff::BGP_NEXTHOP, e.ip4(x, 0)),
            9 if x.len() >= 16 => ffx.ip(ff::BGP_NEXTHOP, e.ip6(x, 0)),
            10 if x.len() >= 4 => ffx.ip(ff::NEXTHOP, e.ip4(x, 0)),
            11 if x.len() >= 16 => ffx.ip(ff::NEXTHOP, e.ip6(x, 0)),
            14 if x.len() >= 40 => {
                for k in 0..10 {
                    ffx.int(ff::MPLS, (e.u32(x, 4 * k) >> 4) as u64);
                }
            }
            16 if x.len() >= 8 => {
                ffx.int(ff::NEXT_AS, e.u32(x, 0) as u64);
                ffx.int(ff::PREV_AS, e.u32(x, 4) as u64);
            }
            20 if x.len() >= 8 => {
                ffx.ip(ff::NAT_SRC_IP, e.ip4(x, 0));
                ffx.ip(ff::NAT_DST_IP, e.ip4(x, 4));
            }
            21 if x.len() >= 32 => {
                ffx.ip(ff::NAT_SRC_IP, e.ip6(x, 0));
                ffx.ip(ff::NAT_DST_IP, e.ip6(x, 16));
            }
            22 if x.len() >= 4 => {
                ffx.int(ff::NAT_SRC_PORT, e.u16(x, 0) as u64);
                ffx.int(ff::NAT_DST_PORT, e.u16(x, 2) as u64);
            }
            25 if x.len() >= 13 => ffx.int(ff::NAT_EVENT, x[12] as u64),
            2 if x.len() >= 8 => {
                f.src = e.ip4(x, 0);
                f.dst = e.ip4(x, 4);
                have_ip = true;
            }
            3 if x.len() >= 32 => {
                f.src = e.ip6(x, 0);
                f.dst = e.ip6(x, 16);
                have_ip = true;
            }
            5 if x.len() >= 24 => {
                let (op, ob) = (e.u64(x, 8), e.u64(x, 16));
                if op != 0 || ob != 0 {
                    f.rev_packets = op;
                    f.rev_bytes = ob;
                    f.has_rev = true;
                }
            }
            6 if x.len() >= 4 => {
                let v = e.u32(x, 0) as u16;
                if v != 0 {
                    f.vlan = Some(v & 0xfff);
                }
                ffx.int(ff::IN_VLAN, (v & 0xfff) as u64);
                if x.len() >= 8 {
                    ffx.int(ff::OUT_VLAN, (e.u32(x, 4) & 0xfff) as u64);
                }
            }
            15 if x.len() >= 16 => {
                f.src_mac = e.mac(x, 0);
                f.dst_mac = e.mac(x, 8);
            }
            _ => {}
        }
    }
    if !ffx.v.is_empty() {
        f.ff = Some(Box::new(ffx));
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
