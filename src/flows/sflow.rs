//! sFlow v5: flow samples (raw packet header records decoded with the regular packet [`Decoder`],
//! sampled Ethernet/IPv4/IPv6 records, extended records) aggregated into flows per agent and 5-tuple
//! and scaled by the sampling rate. Counter samples (standard and host-sflow) are counted and ignored.
//!
//! Extended flow records (sFlow v5 spec + sflow.org extensions): switch (VLAN), user (`user`),
//! url (`http.host`/`http.uri`), VNI egress/ingress (`vni`) are used; router, gateway, MPLS and NAT (+ port)
//! records and the sample's input/output interfaces become `flow.*` fields; MPLS tunnel/VC/FEC/LVP FEC,
//! VLAN tunnel, 802.11, L2/IPv4/IPv6 tunnel, decapsulation, queue, ACL, function, transit, host-sflow
//! socket/application records are validated and skipped (no Arkime field). Records of other formats
//! (any non-zero enterprise) are skipped and counted.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::{FlowExtra, FlowFields, FlowKind, FlowOptions, FlowRecord, FlowStats, ff, v4};
use crate::config::Config;
use crate::decode::{DLT_EN10MB, DLT_IPV4, DLT_IPV6, Decoder};
use crate::packet::{MProto, Packet};

/// Agent + sub-agent + direction-independent 5-tuple (+ vlan).
type Key = ([u8; 16], u32, u8, [u8; 16], u16, [u8; 16], u16, u16);

struct Entry {
    rec: FlowRecord,
    created_ms: i64,
    seen_ms: i64,
    seq: u64,
}

pub struct SflowDecoder {
    opt: FlowOptions,
    dec: Decoder,
    cache: HashMap<Key, Entry>,
    /// (last seen, seq) -> key, for idle expiry in a deterministic order.
    idle: BTreeMap<(i64, u64), Key>,
    seq: u64,
}

struct Rd<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Rd<'a> {
    fn u32(&mut self) -> Option<u32> {
        let v = self.b.get(self.o..self.o + 4)?;
        self.o += 4;
        Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    }
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(self.o..self.o + n)?;
        self.o += n;
        Some(v)
    }
    /// XDR opaque/string: length, bytes, padding to 4.
    fn string(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > max {
            return None;
        }
        let v = self.bytes(n)?;
        self.bytes((4 - n % 4) % 4)?;
        Some(v)
    }
    fn u32s(&mut self, max: usize) -> Option<Vec<u32>> {
        let n = self.u32()? as usize;
        if n > max {
            return None;
        }
        let b = self.bytes(n.checked_mul(4)?)?;
        Some(b.chunks(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect())
    }
    fn done(&self) -> bool {
        self.o == self.b.len()
    }
    fn addr(&mut self) -> Option<[u8; 16]> {
        match self.u32()? {
            1 => Some(v4(self.bytes(4)?.try_into().ok()?)),
            2 => self.bytes(16)?.try_into().ok(),
            _ => None,
        }
    }
}

/// What one sampled packet contributed.
struct Sample {
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    proto: u8,
    flags: u8,
    icmp: Option<(u8, u8)>,
    vlan: u16,
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
    bytes: u64,
    extra: Option<Box<FlowExtra>>,
    ff: Option<Box<FlowFields>>,
}

/// What an extended flow record contributes.
enum Ext {
    /// Extended switch: source VLAN, destination VLAN.
    Vlan(u16, u16),
    /// Router / gateway / MPLS / NAT data (`flow.*` fields).
    Ff(FlowFields),
    Macs([u8; 6], [u8; 6]),
    Extra(FlowExtra),
    /// Known format, nothing to use.
    Skip,
    /// Known format but malformed.
    Bad,
    Unknown,
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Decode one standard (enterprise 0) flow record body other than the sampled-packet ones.
fn ext_record(fmt: u32, d: &[u8]) -> Ext {
    let mut x = Rd { b: d, o: 0 };
    let r = (|| -> Option<Ext> {
        let e = match fmt {
            // sampled Ethernet frame: length, src mac (6 + 2 pad), dst mac (6 + 2 pad), type
            2 => {
                x.u32()?;
                let s: [u8; 6] = x.bytes(8)?[..6].try_into().ok()?;
                let t: [u8; 6] = x.bytes(8)?[..6].try_into().ok()?;
                x.u32()?;
                Ext::Macs(s, t)
            }
            // extended switch: src vlan, src priority, dst vlan, dst priority
            1001 => {
                let v = x.u32()?;
                x.u32()?;
                let d = x.u32()?;
                x.u32()?;
                Ext::Vlan((v & 0xfff) as u16, (d & 0xfff) as u16)
            }
            // extended router: next hop, src/dst mask
            1002 => {
                let mut f = FlowFields::default();
                f.ip(ff::NEXTHOP, x.addr()?);
                f.int(ff::SRC_MASK, x.u32()? as u64);
                f.int(ff::DST_MASK, x.u32()? as u64);
                Ext::Ff(f)
            }
            // extended gateway: next hop, as, src as, src peer as, as path segments, communities, localpref
            1003 => {
                let mut f = FlowFields::default();
                f.ip(ff::BGP_NEXTHOP, x.addr()?);
                x.u32()?; // the router's own AS
                f.int(ff::SRC_AS, x.u32()? as u64);
                f.int(ff::PREV_AS, x.u32()? as u64);
                let n = x.u32()?;
                if n > 1024 {
                    return None;
                }
                let mut path = Vec::new();
                let (mut first, mut last) = (0u32, 0u32);
                for _ in 0..n {
                    let t = x.u32()?; // segment type: 1 AS_SET, 2 AS_SEQUENCE
                    let a = x.u32s(1024)?;
                    if let (Some(&a0), Some(&a1)) = (a.first(), a.last()) {
                        if first == 0 {
                            first = a0;
                        }
                        last = a1;
                    }
                    let j: Vec<String> = a.iter().map(|v| v.to_string()).collect();
                    path.push(if t == 1 { format!("{{{}}}", j.join(",")) } else { j.join(" ") });
                }
                f.str(ff::AS_PATH, path.join(" "));
                f.int(ff::NEXT_AS, first as u64);
                f.int(ff::DST_AS, last as u64);
                for c in x.u32s(1024)? {
                    f.str(ff::COMMUNITY, format!("{}:{}", c >> 16, c & 0xffff));
                }
                f.int(ff::LOCAL_PREF, x.u32()? as u64);
                Ext::Ff(f)
            }
            // extended user: src charset, src user, dst charset, dst user
            1004 => {
                x.u32()?;
                let su = x.string(255)?;
                x.u32()?;
                let du = x.string(255)?;
                let mut e = FlowExtra::default();
                for u in [su, du] {
                    if !u.is_empty() && !e.users.contains(&lossy(u)) {
                        e.users.push(lossy(u));
                    }
                }
                Ext::Extra(e)
            }
            // extended url: direction, url, host
            1005 => {
                x.u32()?;
                let url = lossy(x.string(255)?);
                let host = lossy(x.string(255)?).to_ascii_lowercase();
                let mut e = FlowExtra::default();
                if !host.is_empty() {
                    e.hosts.push(host.clone());
                }
                let uri = if url.starts_with('/') {
                    format!("{host}{url}")
                } else {
                    url.trim_start_matches("http://").trim_start_matches("https://").to_string()
                };
                if !uri.is_empty() {
                    e.uris.push(uri);
                }
                Ext::Extra(e)
            }
            // extended mpls: next hop, in label stack, out label stack
            1006 => {
                let mut f = FlowFields::default();
                f.ip(ff::NEXTHOP, x.addr()?);
                for l in x.u32s(256)?.into_iter().chain(x.u32s(256)?) {
                    // label stack entries (label << 12 | exp | bos | ttl); a bare 20-bit label is kept as is
                    f.int(ff::MPLS, if l > 0xf_ffff { (l >> 12) as u64 } else { l as u64 });
                }
                Ext::Ff(f)
            }
            // extended nat: src, dst address
            1007 => {
                let mut f = FlowFields::default();
                f.ip(ff::NAT_SRC_IP, x.addr()?);
                f.ip(ff::NAT_DST_IP, x.addr()?);
                Ext::Ff(f)
            }
            // mpls tunnel / vc: name, id, cos
            1008 | 1009 => {
                x.string(255)?;
                x.bytes(8)?;
                Ext::Skip
            }
            // mpls fec: description, prefix len
            1010 => {
                x.string(255)?;
                x.u32()?;
                Ext::Skip
            }
            // mpls lvp fec: prefix len
            1011 => {
                x.u32()?;
                Ext::Skip
            }
            // vlan tunnel: stack
            1012 => {
                x.u32s(256)?;
                Ext::Skip
            }
            // nat port: src, dst port
            1020 => {
                let mut f = FlowFields::default();
                f.int(ff::NAT_SRC_PORT, x.u32()? as u64);
                f.int(ff::NAT_DST_PORT, x.u32()? as u64);
                Ext::Ff(f)
            }
            // L2 tunnel egress/ingress: sampled ethernet
            1021 | 1022 => {
                x.bytes(24)?;
                Ext::Skip
            }
            // IPv4 / IPv6 tunnel egress/ingress: sampled ipv4 / ipv6
            1023 | 1024 => {
                x.bytes(32)?;
                Ext::Skip
            }
            1025 | 1026 => {
                x.bytes(56)?;
                Ext::Skip
            }
            // decapsulate egress/ingress: inner header offset
            1027 | 1028 => {
                x.u32()?;
                Ext::Skip
            }
            // VNI egress / ingress
            1029 | 1030 => {
                let v = x.u32()?;
                Ext::Extra(FlowExtra { vni: vec![v & 0xff_ffff], ..Default::default() })
            }
            // 802.11 payload/rx/tx/aggregation, openflow, fcs, queue length, infiniband, egress queue,
            // ACL, function, transit delay, queue depth; host-sflow sockets/application records:
            // sizes vary or are opaque to us -- skip the body (its length is in the record header)
            1013..=1019 | 1031..=1042 | 2100..=2103 | 2200..=2210 => {
                x.o = d.len();
                Ext::Skip
            }
            _ => return Some(Ext::Unknown),
        };
        Some(e)
    })();
    match r {
        Some(e) if x.done() || matches!(e, Ext::Unknown) => e,
        _ => Ext::Bad,
    }
}

impl SflowDecoder {
    pub fn new(cfg: Arc<Config>, opt: FlowOptions) -> SflowDecoder {
        // sampled headers are single packets: never hold them for reassembly
        let mut c = (*cfg).clone();
        c.disable_ip4_defrag = true;
        c.corrupt_save_pcap = false;
        SflowDecoder { opt, dec: Decoder::new(Arc::new(c)), cache: HashMap::new(), idle: BTreeMap::new(), seq: 0 }
    }

    pub fn datagram(&mut self, p: &[u8], recv_ms: i64, out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        let mut r = Rd { b: p, o: 4 };
        let Some(agent) = r.addr() else { return false };
        let (Some(sub), Some(_seq), Some(_uptime), Some(n)) = (r.u32(), r.u32(), r.u32(), r.u32()) else { return false };
        for _ in 0..n {
            let (Some(fmt), Some(len)) = (r.u32(), r.u32()) else { return false };
            let Some(body) = r.bytes(len as usize) else { return false };
            match fmt {
                1 | 3 => {
                    st.sflow_samples += 1;
                    if !self.flow_sample(agent, sub, body, fmt == 3, recv_ms, out, st) {
                        st.sflow_undecodable += 1;
                    }
                }
                2 | 4 => st.sflow_counter_samples += 1,
                // enterprise (e.g. discarded-packet, vendor) samples: skipped
                _ => st.sflow_unknown_samples += 1,
            }
        }
        r.o == p.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn flow_sample(&mut self, agent: [u8; 16], sub: u32, b: &[u8], expanded: bool, now: i64, out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        let mut r = Rd { b, o: 0 };
        let _seq = r.u32();
        if expanded {
            r.o += 8;
        } else {
            r.o += 4;
        }
        let Some(rate) = r.u32() else { return false };
        r.o += 8; // pool, drops
        // input/output interface: compact = format (2 bits) + value (30 bits); expanded = format, value
        let (inp, outp) = if expanded {
            let (Some(fi), Some(vi), Some(fo), Some(vo)) = (r.u32(), r.u32(), r.u32(), r.u32()) else { return false };
            ((fi == 0).then_some(vi), (fo == 0).then_some(vo))
        } else {
            let (Some(i), Some(o)) = (r.u32(), r.u32()) else { return false };
            ((i >> 30 == 0).then_some(i & 0x3fff_ffff), (o >> 30 == 0).then_some(o & 0x3fff_ffff))
        };
        let Some(nrec) = r.u32() else { return false };
        let mut sample: Option<Sample> = None;
        let mut vlan = None;
        let mut macs = None;
        let mut extra: Option<Box<FlowExtra>> = None;
        let mut fx = FlowFields::default();
        if self.opt.extra_fields {
            fx.int(ff::IN_IF, inp.unwrap_or(0) as u64);
            fx.int(ff::OUT_IF, outp.unwrap_or(0) as u64);
            fx.int(ff::SAMPLING, rate as u64);
        }
        for _ in 0..nrec {
            let (Some(fmt), Some(len)) = (r.u32(), r.u32()) else { return false };
            let Some(d) = r.bytes(len as usize) else { return false };
            match fmt {
                1 => sample = self.raw_header(d).or(sample),
                3 if sample.is_none() && d.len() >= 32 => {
                    let mut x = Rd { b: d, o: 0 };
                    let l = x.u32().unwrap() as u64;
                    let proto = x.u32().unwrap() as u8;
                    let src = v4(x.bytes(4).unwrap().try_into().unwrap());
                    let dst = v4(x.bytes(4).unwrap().try_into().unwrap());
                    let (sp, dp, fl) = (x.u32().unwrap(), x.u32().unwrap(), x.u32().unwrap());
                    sample = Some(simple(src, dst, sp, dp, proto, fl, l));
                }
                4 if sample.is_none() && d.len() >= 56 => {
                    let mut x = Rd { b: d, o: 0 };
                    let l = x.u32().unwrap() as u64;
                    let proto = x.u32().unwrap() as u8;
                    let src: [u8; 16] = x.bytes(16).unwrap().try_into().unwrap();
                    let dst: [u8; 16] = x.bytes(16).unwrap().try_into().unwrap();
                    let (sp, dp, fl) = (x.u32().unwrap(), x.u32().unwrap(), x.u32().unwrap());
                    sample = Some(simple(src, dst, sp, dp, proto, fl, l));
                }
                3 | 4 => {}
                _ => match ext_record(fmt, d) {
                    Ext::Vlan(v, d) => {
                        vlan = Some(v);
                        if self.opt.extra_fields {
                            fx.int(ff::IN_VLAN, v as u64);
                            fx.int(ff::OUT_VLAN, d as u64);
                        }
                    }
                    Ext::Ff(f) if self.opt.extra_fields => fx.merge(&f, false),
                    Ext::Ff(_) => {}
                    Ext::Macs(a, b) => macs = Some((a, b)),
                    Ext::Extra(e) => super::merge_extra(&mut extra, &Some(Box::new(e))),
                    Ext::Skip => {}
                    Ext::Bad => st.sflow_undecodable += 1,
                    Ext::Unknown => st.sflow_unknown_records += 1,
                },
            }
        }
        let Some(mut s) = sample else {
            st.records_no_ip += 1;
            return true;
        };
        if s.vlan == 0 {
            s.vlan = vlan.unwrap_or(0);
        }
        if s.src_mac.is_none()
            && let Some((a, b)) = macs
        {
            s.src_mac = Some(a);
            s.dst_mac = Some(b);
        }
        s.extra = extra;
        if !fx.v.is_empty() {
            s.ff = Some(Box::new(fx));
        }
        let rate = rate.max(1) as u64;
        self.add(agent, sub, s, rate, now, out);
        true
    }

    fn raw_header(&mut self, d: &[u8]) -> Option<Sample> {
        let mut x = Rd { b: d, o: 0 };
        let proto = x.u32()?;
        let frame_len = x.u32()? as usize;
        let stripped = x.u32()? as usize;
        let hlen = x.u32()? as usize;
        let hdr = x.bytes(hlen)?;
        let dlt = match proto {
            1 => DLT_EN10MB,
            11 => DLT_IPV4,
            12 => DLT_IPV6,
            _ => return None,
        };
        // Pad the truncated header to the original length so the decoder's length checks pass.
        let orig = frame_len.saturating_sub(stripped).max(hlen).min(65535);
        let mut buf = hdr.to_vec();
        buf.resize(orig, 0);
        let mut outp: Vec<Packet> = Vec::new();
        self.dec.batch(Packet::new(buf, 0, 0, 0, 0, dlt), &mut outp);
        let fallback = || outer_ip(hdr, dlt, frame_len.saturating_sub(stripped) as u64);
        let Some(p) = outp.pop() else { return fallback() };
        if p.m.ip_protocol == 0 && !matches!(p.m.mprotocol, MProto::Tcp | MProto::Udp | MProto::Icmp | MProto::Icmpv6 | MProto::Sctp | MProto::Esp) {
            // e.g. a tunnel (GRE, ...) whose truncated inner packet does not decode: use the outer header
            return fallback();
        }
        let ipo = p.m.ip_offset as usize;
        let (src, dst) = if p.m.v6 {
            (p.bytes(ipo + 8, 16).try_into().ok()?, p.bytes(ipo + 24, 16).try_into().ok()?)
        } else {
            (v4(p.bytes(ipo + 12, 4).try_into().ok()?), v4(p.bytes(ipo + 16, 4).try_into().ok()?))
        };
        let o = p.m.payload_offset as usize;
        let mut s = Sample {
            src,
            dst,
            sport: 0,
            dport: 0,
            proto: p.m.ip_protocol,
            flags: 0,
            icmp: None,
            vlan: p.m.vlan,
            src_mac: None,
            dst_mac: None,
            bytes: frame_len.saturating_sub(stripped) as u64,
            extra: None,
            ff: None,
        };
        match p.m.ip_protocol {
            6 | 17 | 132 => {
                s.sport = p.be16(o);
                s.dport = p.be16(o + 2);
                if s.proto == 6 {
                    s.flags = p.at(o + 13);
                }
            }
            1 | 58 => s.icmp = Some((p.at(o), p.at(o + 1))),
            _ => {}
        }
        if dlt == DLT_EN10MB && hdr.len() >= 12 && p.m.outer_ether_offset == 0 {
            s.dst_mac = hdr[0..6].try_into().ok();
            s.src_mac = hdr[6..12].try_into().ok();
        }
        Some(s)
    }

    fn add(&mut self, agent: [u8; 16], sub: u32, s: Sample, rate: u64, now: i64, out: &mut Vec<FlowRecord>) {
        let a = (s.src, s.sport);
        let b = (s.dst, s.dport);
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let k: Key = (agent, sub, s.proto, lo.0, lo.1, hi.0, hi.1, s.vlan);
        if let Some(e) = self.cache.get(&k)
            && now.saturating_sub(e.created_ms) > self.opt.sflow_active_ms
        {
            let e = self.cache.remove(&k).unwrap();
            self.idle.remove(&(e.seen_ms, e.seq));
            out.push(e.rec);
        }
        self.seq += 1;
        let seq = self.seq;
        let e = self.cache.entry(k).or_insert_with(|| Entry {
            rec: FlowRecord {
                kind: Some(FlowKind::Sflow),
                exporter: agent,
                domain: sub,
                src: s.src,
                dst: s.dst,
                sport: s.sport,
                dport: s.dport,
                proto: s.proto,
                first_ms: now,
                last_ms: now,
                icmp: s.icmp,
                vlan: if s.vlan != 0 { Some(s.vlan) } else { None },
                src_mac: s.src_mac,
                dst_mac: s.dst_mac,
                sampling: rate as u32,
                ..Default::default()
            },
            created_ms: now,
            seen_ms: now,
            seq,
        });
        self.idle.remove(&(e.seen_ms, e.seq));
        e.seen_ms = now;
        e.seq = seq;
        self.idle.insert((now, seq), k);
        let r = &mut e.rec;
        super::merge_extra(&mut r.extra, &s.extra);
        let reverse = !(r.src == s.src && r.sport == s.sport);
        super::merge_ff(&mut r.ff, &s.ff, reverse);
        r.last_ms = r.last_ms.max(now);
        r.first_ms = r.first_ms.min(now);
        r.sampling = r.sampling.max(rate as u32);
        if r.src == s.src && r.sport == s.sport {
            r.packets += rate;
            r.bytes += s.bytes * rate;
            r.tcp_flags |= s.flags;
        } else {
            r.has_rev = true;
            r.rev_packets += rate;
            r.rev_bytes += s.bytes * rate;
            r.rev_tcp_flags |= s.flags;
        }
    }

    /// Emit flows idle for longer than `sflowIdleTimeout`.
    pub fn expire(&mut self, now: i64, out: &mut Vec<FlowRecord>) {
        if now == i64::MIN {
            return;
        }
        while let Some((&(seen, seq), _)) = self.idle.first_key_value() {
            if now.saturating_sub(seen) <= self.opt.sflow_idle_ms {
                break;
            }
            let k = self.idle.remove(&(seen, seq)).unwrap();
            out.push(self.cache.remove(&k).unwrap().rec);
        }
    }

    pub fn flush(&mut self, out: &mut Vec<FlowRecord>) {
        while let Some((_, k)) = self.idle.pop_first() {
            out.push(self.cache.remove(&k).unwrap().rec);
        }
    }
}

/// Outer IPv4/IPv6 header of a sampled frame (Ethernet with up to two VLAN tags, or raw IP).
fn outer_ip(h: &[u8], dlt: u32, bytes: u64) -> Option<Sample> {
    let mut o = 0;
    let mut vlan = 0u16;
    if dlt == DLT_EN10MB {
        o = 12;
        let mut et = u16::from_be_bytes([*h.get(o)?, *h.get(o + 1)?]);
        for _ in 0..2 {
            if et == 0x8100 || et == 0x88a8 {
                if vlan == 0 {
                    vlan = u16::from_be_bytes([*h.get(o + 2)?, *h.get(o + 3)?]) & 0xfff;
                }
                o += 4;
                et = u16::from_be_bytes([*h.get(o)?, *h.get(o + 1)?]);
            }
        }
        if et != 0x0800 && et != 0x86dd {
            return None;
        }
        o += 2;
    }
    let ver = h.get(o)? >> 4;
    let (src, dst, proto, l4) = match ver {
        4 => (v4(h.get(o + 12..o + 16)?.try_into().ok()?), v4(h.get(o + 16..o + 20)?.try_into().ok()?), *h.get(o + 9)?, o + (h[o] & 15) as usize * 4),
        6 => (h.get(o + 8..o + 24)?.try_into().ok()?, h.get(o + 24..o + 40)?.try_into().ok()?, *h.get(o + 6)?, o + 40),
        _ => return None,
    };
    let mut s = simple(src, dst, 0, 0, proto, 0, bytes);
    s.icmp = None;
    if matches!(proto, 6 | 17 | 132) && h.len() >= l4 + 4 {
        s.sport = u16::from_be_bytes([h[l4], h[l4 + 1]]);
        s.dport = u16::from_be_bytes([h[l4 + 2], h[l4 + 3]]);
        if proto == 6 && h.len() > l4 + 13 {
            s.flags = h[l4 + 13];
        }
    } else if matches!(proto, 1 | 58) && h.len() >= l4 + 2 {
        s.icmp = Some((h[l4], h[l4 + 1]));
    }
    s.vlan = vlan;
    if dlt == DLT_EN10MB && h.len() >= 12 {
        s.dst_mac = h[0..6].try_into().ok();
        s.src_mac = h[6..12].try_into().ok();
    }
    Some(s)
}

fn simple(src: [u8; 16], dst: [u8; 16], sp: u32, dp: u32, proto: u8, fl: u32, len: u64) -> Sample {
    let icmp = if proto == 1 || proto == 58 { Some((sp as u8, dp as u8)) } else { None };
    Sample {
        src,
        dst,
        sport: sp as u16,
        dport: dp as u16,
        proto,
        flags: fl as u8,
        icmp,
        vlan: 0,
        src_mac: None,
        dst_mac: None,
        bytes: len,
        extra: None,
        ff: None,
    }
}
