//! sFlow v5: flow samples (raw packet header records decoded with the regular packet [`Decoder`],
//! sampled IPv4/IPv6 records, extended switch data) aggregated into flows per agent and 5-tuple and
//! scaled by the sampling rate. Counter samples are counted and ignored.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::{FlowKind, FlowOptions, FlowRecord, FlowStats, v4};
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
                _ => {} // enterprise samples: skipped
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
        r.o += if expanded { 16 } else { 8 }; // input/output
        let Some(nrec) = r.u32() else { return false };
        let mut sample: Option<Sample> = None;
        let mut vlan = None;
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
                1001 if d.len() >= 4 => vlan = Some(u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as u16 & 0xfff),
                _ => {}
            }
        }
        let Some(mut s) = sample else {
            st.records_no_ip += 1;
            return true;
        };
        if s.vlan == 0 {
            s.vlan = vlan.unwrap_or(0);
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
        let p = outp.pop()?;
        if p.m.ip_protocol == 0 && !matches!(p.m.mprotocol, MProto::Tcp | MProto::Udp | MProto::Icmp | MProto::Icmpv6 | MProto::Sctp | MProto::Esp) {
            return None;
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

fn simple(src: [u8; 16], dst: [u8; 16], sp: u32, dp: u32, proto: u8, fl: u32, len: u64) -> Sample {
    let icmp = if proto == 1 || proto == 58 { Some((sp as u8, dp as u8)) } else { None };
    Sample { src, dst, sport: sp as u16, dport: dp as u16, proto, flags: fl as u8, icmp, vlan: 0, src_mac: None, dst_mac: None, bytes: len }
}
