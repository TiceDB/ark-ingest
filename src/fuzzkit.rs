//! Fuzzing harness shared by the cargo-fuzz targets in `fuzz/` and the stable regression tests in
//! `tests/fuzz_regress.rs`. Every entry point takes arbitrary bytes and must never panic or hang.
//!
//! Input formats (all lengths big endian, all reads clamp to the remaining input):
//! - [`pcap_file`]: a whole pcap / pcapng file.
//! - [`link`]: `sel:u8` picks a linktype from [`LINKTYPES`], then records `len:u16 bytes`.
//! - [`flow`]: `sel:u8` picks an `(ip protocol, server port)` from the target's list, then segments
//!   `ctl:u8 len:u16 bytes`; `ctl` bit 0 = direction (1 = server to client), bit 1 = skip 1..=255 sequence
//!   numbers before this segment (TCP gap), bit 2 = send the segment twice (retransmission), bit 3 = deliver
//!   this segment after the next one (reordering). TCP flows get a 3-way handshake and FINs, SCTP payloads are
//!   wrapped in DATA chunks (PPID 3 = M3UA), UDP payloads are datagrams.
//! - [`flow_export`]: datagrams `len:u16 bytes` fed to the NetFlow/IPFIX/sFlow collector.
//! - [`wise_reply`]: `n:u8` then a WISE `/get` reply body.

use crate::config::Config;
use crate::engine::{DocSink, Engine};
use crate::packet::Packet;
use crate::reader::PcapReader;
use std::sync::OnceLock;

/// Plugin-free config (oracle/compare.ini without the geo/oui/rir files, so it runs anywhere).
pub const CONFIG: &str = "[default]
pcapDir=/tmp
parseQSValue=true
parseCookieValue=true
icmpTimeout=60
supportSha256=true
maxStreams=1000
sessionIdTracking=vlan
trackESP=true
parseSMTPHeaderAll=true
parseHTTPHeaderRequestAll=true
parseHTTPHeaderResponseAll=true
dnsOutputAnswers=true
enablePacketLen=true
ja3Strings=true
maxReqBody=2000
ja4Raw=true
parseDNSRecordAll=true
saveUnknownPackets=all;corrupt
packetThreads=1
magicMode=basic
prefix=tests
";

/// Linktypes (DLT values) the decoder handles; [`link`] picks one by the first input byte.
pub const LINKTYPES: &[u32] = &[0, 1, 12, 14, 101, 107, 113, 127, 228, 229, 239, 274, 276];

/// Discards documents but renders each one (the document builder is part of the code under test).
struct NullSink;
impl DocSink for NullSink {
    fn doc(&mut self, d: crate::db::Doc) {
        std::hint::black_box(d.body.len());
    }
}

fn config() -> Config {
    static CFG: OnceLock<Config> = OnceLock::new();
    CFG.get_or_init(|| Config::from_text(CONFIG, "fuzz").expect("fuzz config")).clone()
}

fn engine() -> Engine {
    Engine::new(config()).expect("fuzz engine")
}

/// Cursor over fuzz input.
struct In<'a>(&'a [u8]);
impl<'a> In<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }
    fn take(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
}

fn run_packets(pkts: Vec<(u32, Vec<u8>)>) {
    let mut e = engine();
    let mut sink = NullSink;
    for (i, (dlt, buf)) in pkts.into_iter().enumerate() {
        let ts = 1_700_000_000 + i as i64 / 4;
        e.packet(Packet::new(buf, ts, (i as i64 % 4) * 1000, 24 + i as u64 * 100, 0, dlt), &mut sink);
    }
    e.finish(&mut sink);
}

/// A whole pcap/pcapng file through reader, decoder, sessions, parsers and the document builder.
pub fn pcap_file(data: &[u8]) {
    let mut e = engine();
    let mut sink = NullSink;
    let mut r = PcapReader::new(Box::new(std::io::Cursor::new(data.to_vec())));
    e.stream(&mut r, 0, &mut sink);
    e.finish(&mut sink);
}

/// Raw link-layer records of one linktype through the decoder and everything after it.
pub fn link(data: &[u8]) {
    let mut i = In(data);
    let Some(sel) = i.u8() else { return };
    let dlt = LINKTYPES[sel as usize % LINKTYPES.len()];
    let mut pkts = Vec::new();
    while let Some(n) = i.u16() {
        pkts.push((dlt, i.take(n as usize).to_vec()));
    }
    run_packets(pkts);
}

fn csum(d: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in d.chunks(2) {
        s += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];
const CPORT: u16 = 40000;

/// Ethernet + IPv4 + `l4`.
fn ip_frame(proto: u8, dir: usize, l4: &[u8]) -> Vec<u8> {
    let (src, dst) = if dir == 0 { (CLIENT, SERVER) } else { (SERVER, CLIENT) };
    let mut f = Vec::with_capacity(34 + l4.len());
    f.extend_from_slice(&[0, 0x11, 0x22, 0x33, 0x44, dir as u8 + 1, 0, 0x11, 0x22, 0x33, 0x44, 2 - dir as u8, 8, 0]);
    let tot = (20 + l4.len()).min(0xffff) as u16;
    let mut ip = [0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, proto, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ip[2..4].copy_from_slice(&tot.to_be_bytes());
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let c = csum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(l4);
    f
}

fn ports(dir: usize, port: u16) -> (u16, u16) {
    if dir == 0 { (CPORT, port) } else { (port, CPORT) }
}

fn tcp_seg(dir: usize, port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let (sp, dp) = ports(dir, port);
    let mut t = Vec::with_capacity(20 + payload.len());
    t.extend_from_slice(&sp.to_be_bytes());
    t.extend_from_slice(&dp.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend_from_slice(payload);
    ip_frame(6, dir, &t)
}

fn udp_dgram(dir: usize, port: u16, payload: &[u8]) -> Vec<u8> {
    let (sp, dp) = ports(dir, port);
    let mut u = Vec::with_capacity(8 + payload.len());
    u.extend_from_slice(&sp.to_be_bytes());
    u.extend_from_slice(&dp.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()).min(0xffff) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    ip_frame(17, dir, &u)
}

fn sctp_data(dir: usize, port: u16, tsn: u32, payload: &[u8]) -> Vec<u8> {
    let (sp, dp) = ports(dir, port);
    let mut s = Vec::with_capacity(28 + payload.len());
    s.extend_from_slice(&sp.to_be_bytes());
    s.extend_from_slice(&dp.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
    let clen = (16 + payload.len()).min(0xffff) as u16;
    s.extend_from_slice(&[0, 0x03]);
    s.extend_from_slice(&clen.to_be_bytes());
    s.extend_from_slice(&tsn.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 3]);
    s.extend_from_slice(payload);
    while s.len() % 4 != 0 {
        s.push(0);
    }
    ip_frame(132, dir, &s)
}

/// A synthetic conversation on one of `targets` (ip protocol 6/17/132, server port), see the module docs.
pub fn flow(targets: &[(u8, u16)], data: &[u8]) {
    let mut i = In(data);
    let Some(sel) = i.u8() else { return };
    let (proto, port) = targets[sel as usize % targets.len()];
    let mut segs: Vec<(u8, &[u8])> = Vec::new();
    while let Some(ctl) = i.u8() {
        let n = i.u16().unwrap_or(0) as usize;
        segs.push((ctl, i.take(n.min(8000))));
    }
    // reordering: a segment with bit 3 swaps places with its successor
    let mut k = 0;
    while k + 1 < segs.len() {
        if segs[k].0 & 8 != 0 {
            segs.swap(k, k + 1);
            k += 2;
        } else {
            k += 1;
        }
    }
    let mut pkts = Vec::new();
    let dlt = crate::decode::DLT_EN10MB;
    match proto {
        6 => {
            let mut seq = [1000u32, 5000u32];
            pkts.push(tcp_seg(0, port, seq[0], 0, 0x02, &[]));
            pkts.push(tcp_seg(1, port, seq[1], seq[0] + 1, 0x12, &[]));
            seq[0] += 1;
            seq[1] += 1;
            pkts.push(tcp_seg(0, port, seq[0], seq[1], 0x10, &[]));
            for (ctl, p) in segs {
                let d = (ctl & 1) as usize;
                if ctl & 2 != 0 {
                    seq[d] = seq[d].wrapping_add(1 + u32::from(ctl >> 4) * 17);
                }
                let f = tcp_seg(d, port, seq[d], seq[1 - d], 0x18, p);
                if ctl & 4 != 0 {
                    pkts.push(f.clone());
                }
                pkts.push(f);
                seq[d] = seq[d].wrapping_add(p.len() as u32);
            }
            pkts.push(tcp_seg(0, port, seq[0], seq[1], 0x11, &[]));
            pkts.push(tcp_seg(1, port, seq[1], seq[0] + 1, 0x11, &[]));
        }
        132 => {
            let mut tsn = [1u32, 1u32];
            for (ctl, p) in segs {
                let d = (ctl & 1) as usize;
                pkts.push(sctp_data(d, port, tsn[d], p));
                if ctl & 4 == 0 {
                    tsn[d] = tsn[d].wrapping_add(1);
                }
            }
        }
        _ => {
            for (ctl, p) in segs {
                let d = (ctl & 1) as usize;
                let f = udp_dgram(d, port, p);
                if ctl & 4 != 0 {
                    pkts.push(f.clone());
                }
                pkts.push(f);
            }
        }
    }
    run_packets(pkts.into_iter().map(|p| (dlt, p)).collect());
}

/// Target lists for [`flow`], one per parser group.
pub mod targets {
    pub const TCP_ANY: &[(u8, u16)] = &[(6, 80), (6, 443), (6, 25), (6, 445), (6, 1234), (17, 53), (17, 1234), (132, 2905)];
    pub const DNS: &[(u8, u16)] = &[(17, 53), (6, 53), (17, 5353), (17, 5355)];
    pub const HTTP: &[(u8, u16)] = &[(6, 80), (6, 8080), (6, 3128), (6, 1080)];
    pub const TLS: &[(u8, u16)] = &[(6, 443), (17, 443), (17, 4433), (6, 993), (6, 1194), (6, 22)];
    pub const SMB: &[(u8, u16)] = &[(6, 445), (6, 139), (6, 135), (6, 80)];
    pub const SMTP: &[(u8, u16)] = &[(6, 25), (6, 587), (6, 143), (6, 110)];
    pub const ASN1: &[(u8, u16)] = &[(17, 161), (17, 162), (17, 88), (6, 88), (6, 389), (6, 3268), (132, 2905)];
}

/// Flow exports from one exporter: a sequence of `len:u16` items, then the collector's finish.
/// `len < 0x8000`: a UDP datagram (NetFlow v1/v5/v7/v9, IPFIX, sFlow). `len >= 0x8000`: a transport
/// packet of `len & 0x7fff` bytes whose first byte selects TCP (odd) or SCTP (even) and the rest is the
/// TCP / SCTP header + payload (IPFIX over TCP/SCTP reassembly and framing).
/// Input starting with the nfcapd magic is parsed as an nfcapd file instead (all layouts/compressions).
pub fn flow_export(data: &[u8]) {
    static CFG: OnceLock<std::sync::Arc<Config>> = OnceLock::new();
    let cfg = CFG.get_or_init(|| {
        let c = config();
        crate::engine::init_globals(&c).expect("globals");
        std::sync::Arc::new(c)
    });
    let mut col = crate::flows::Collector::new(cfg.clone());
    let mut sink = NullSink;
    if crate::flows::nfcapd::is_nfcapd(data) {
        let _ = crate::flows::nfcapd::parse(data, &mut |recs| col.records(recs, 0, &mut sink));
        col.finish(&mut sink);
        return;
    }
    let mut i = In(data);
    let mut ms = 1_700_000_000_000i64;
    let (exporter, collector) = (crate::flows::v4([192, 0, 2, 1]), crate::flows::v4([192, 0, 2, 100]));
    while let Some(n) = i.u16() {
        if n & 0x8000 != 0 {
            let d = i.take((n & 0x7fff) as usize);
            if let Some((&sel, l4)) = d.split_first() {
                col.transport(exporter, collector, if sel & 1 == 1 { 6 } else { 132 }, l4, ms, &mut sink);
            }
        } else {
            let d = i.take(n as usize);
            col.datagram(exporter, d, ms, &mut sink);
        }
        ms += 1000;
    }
    col.finish(&mut sink);
}

/// The WISE reply decoder: `n:u8` items, then the reply body.
pub fn wise_reply(data: &[u8]) {
    let mut i = In(data);
    let Some(n) = i.u8() else { return };
    crate::engine::init_globals(&config()).expect("globals");
    let _ = crate::wise::decode_reply_standalone(n as usize, i.0);
}

/// Encode `(ctl, payload)` segments in the [`flow`] format (used by seed tools and tests).
pub fn encode_flow(sel: u8, segs: &[(u8, &[u8])]) -> Vec<u8> {
    let mut v = vec![sel];
    for (ctl, p) in segs {
        let p = &p[..p.len().min(0xffff)];
        v.push(*ctl);
        v.extend_from_slice(&(p.len() as u16).to_be_bytes());
        v.extend_from_slice(p);
    }
    v
}
