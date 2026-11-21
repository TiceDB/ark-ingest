//! Flow sources (PLAN §4.2, Phase 10): NetFlow v5/v9, IPFIX, sFlow v5 and nfdump `nfcapd` files turned
//! into packet-less Arkime `sessions3` documents (the shape `contrib/netflow2arkime.pl` writes:
//! `fileId:[]`, `packetPos:[]`, tag `netflow`/`ipfix`/`sflow`), see docs/INPUTS.md.
//!
//! Pipeline: export datagram (from a pcap of export traffic, a spooled UDP capture or a live tap)
//! -> [`netflow`]/[`sflow`] decoder -> [`FlowRecord`] -> [`merge::Merger`] (bidirectional combine,
//! optional dedup) -> [`doc::build`] -> `DocSink`.

pub mod cli;
pub mod doc;
pub mod merge;
pub mod netflow;
pub mod nfcapd;
pub mod sflow;
pub mod tap;

use crate::config::Config;
use crate::engine::DocSink;

/// Which exporter protocol produced a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowKind {
    NetflowV5,
    NetflowV9,
    Ipfix,
    Sflow,
    Nfcapd,
}

impl FlowKind {
    pub fn tags(self) -> &'static [&'static str] {
        match self {
            FlowKind::NetflowV5 | FlowKind::NetflowV9 => &["netflow"],
            FlowKind::Ipfix => &["netflow", "ipfix"],
            FlowKind::Sflow => &["sflow"],
            FlowKind::Nfcapd => &["netflow", "nfcapd"],
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            FlowKind::NetflowV5 => "netflow-v5",
            FlowKind::NetflowV9 => "netflow-v9",
            FlowKind::Ipfix => "ipfix",
            FlowKind::Sflow => "sflow",
            FlowKind::Nfcapd => "nfcapd",
        }
    }
}

/// One unidirectional (or RFC 5103 bidirectional) flow observation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlowRecord {
    pub kind: Option<FlowKind>,
    /// Exporter address (v4-mapped for IPv4) and observation domain / source id / sub-agent.
    pub exporter: [u8; 16],
    pub domain: u32,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub sport: u16,
    pub dport: u16,
    pub proto: u8,
    /// Milliseconds since the epoch.
    pub first_ms: i64,
    pub last_ms: i64,
    pub packets: u64,
    pub bytes: u64,
    /// Reverse direction counters (biflow / merged reverse record).
    pub rev_packets: u64,
    pub rev_bytes: u64,
    /// The reverse direction is known (biflow record or merged), even if its counters are 0.
    pub has_rev: bool,
    /// OR of the TCP flags seen per direction.
    pub tcp_flags: u8,
    pub rev_tcp_flags: u8,
    /// ICMP type/code (from dport encoding or dedicated IEs), ports are then 0 like Arkime's icmp sessions.
    pub icmp: Option<(u8, u8)>,
    pub vlan: Option<u16>,
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    /// Sampling rate applied to the counters (1 = unsampled).
    pub sampling: u32,
}

pub fn v4(a: [u8; 4]) -> [u8; 16] {
    let mut r = [0u8; 16];
    r[10] = 0xff;
    r[11] = 0xff;
    r[12..].copy_from_slice(&a);
    r
}

pub fn is_v4(a: &[u8; 16]) -> bool {
    a[..10] == [0; 10] && a[10] == 0xff && a[11] == 0xff
}

impl FlowRecord {
    /// Normalise ICMP: NetFlow puts type*256+code in the destination port.
    pub fn fix_icmp(&mut self) {
        if self.proto == 1 || self.proto == 58 {
            if self.icmp.is_none() {
                let tc = self.dport;
                self.icmp = Some(((tc >> 8) as u8, tc as u8));
            }
            self.sport = 0;
            self.dport = 0;
        }
        if self.last_ms < self.first_ms {
            std::mem::swap(&mut self.first_ms, &mut self.last_ms);
        }
    }
}

/// Collector-wide settings (config keys, see docs/INPUTS.md).
#[derive(Clone, Debug)]
pub struct FlowOptions {
    /// Accepted formats ("netflow" = v5+v9, "ipfix", "sflow"); empty = all.
    pub formats: Vec<String>,
    /// UDP destination ports carrying export traffic in pcaps; empty = any UDP datagram that decodes.
    pub ports: Vec<u16>,
    pub combine: bool,
    pub combine_timeout_ms: i64,
    pub dedup: bool,
    pub max_pending: usize,
    pub scale_sampling: bool,
    pub sflow_idle_ms: i64,
    pub sflow_active_ms: i64,
    /// Data sets buffered while their template is unknown (bytes, per collector).
    pub max_orphan_bytes: usize,
    pub extra_tags: Vec<String>,
    pub exporter_tag: bool,
}

pub const DEFAULT_PORTS: &str = "2055;2056;4739;6343;9995;9996";

impl FlowOptions {
    pub fn from_config(cfg: &Config) -> FlowOptions {
        let r = &cfg.raw;
        let ports_s = r.str_list("flowCollectorPorts", Some(DEFAULT_PORTS)).unwrap_or_default();
        let ports = if ports_s.iter().any(|p| p == "any" || p == "*") {
            Vec::new()
        } else {
            ports_s.iter().filter_map(|p| p.parse::<u16>().ok()).collect()
        };
        FlowOptions {
            formats: r.str_list("flowFormats", Some("")).unwrap_or_default(),
            ports,
            combine: r.boolean("flowCombine", true),
            combine_timeout_ms: r.int("flowCombineTimeout", 30, 0, 86400) as i64 * 1000,
            dedup: r.boolean("flowDedup", false),
            max_pending: r.int("flowMaxPending", 1_000_000, 1, u32::MAX) as usize,
            scale_sampling: r.boolean("flowScaleSampling", true),
            sflow_idle_ms: r.int("sflowIdleTimeout", 60, 1, 86400) as i64 * 1000,
            sflow_active_ms: r.int("sflowActiveTimeout", 300, 1, 86400) as i64 * 1000,
            max_orphan_bytes: r.int("flowMaxOrphanBytes", 16 << 20, 0, u32::MAX) as usize,
            extra_tags: r.str_list("flowTags", Some("")).unwrap_or_default(),
            exporter_tag: r.boolean("flowExporterTag", true),
        }
    }

    pub fn accepts(&self, k: FlowKind) -> bool {
        if self.formats.is_empty() || self.formats.iter().any(|f| f == "auto" || f == "all") {
            return true;
        }
        let n = match k {
            FlowKind::NetflowV5 | FlowKind::NetflowV9 => "netflow",
            FlowKind::Ipfix => "ipfix",
            FlowKind::Sflow => "sflow",
            FlowKind::Nfcapd => "nfcapd",
        };
        self.formats.iter().any(|f| f == n || (n == "netflow" && (f == "v5" || f == "v9")))
    }
}

/// Counters (all exact; nothing is dropped silently).
#[derive(Clone, Debug, Default)]
pub struct FlowStats {
    pub datagrams: u64,
    pub datagrams_unknown: u64,
    pub datagrams_malformed: u64,
    pub records: u64,
    /// Records skipped because they carry no addresses (e.g. options data, L2-only flows).
    pub records_no_ip: u64,
    pub options_records: u64,
    pub templates: u64,
    /// Data records whose template never arrived (counted at finish).
    pub records_no_template: u64,
    pub orphan_bytes_dropped: u64,
    pub sflow_samples: u64,
    pub sflow_counter_samples: u64,
    pub sflow_undecodable: u64,
    pub merged: u64,
    pub dedup_dropped: u64,
    pub docs: u64,
    pub doc_bytes: u64,
}

impl FlowStats {
    pub fn line(&self) -> String {
        format!(
            "datagrams={} unknown={} malformed={} records={} no_ip={} options={} templates={} no_template={} orphan_bytes_dropped={} sflow_samples={} sflow_counters={} sflow_undecodable={} merged={} dedup_dropped={} docs={}",
            self.datagrams,
            self.datagrams_unknown,
            self.datagrams_malformed,
            self.records,
            self.records_no_ip,
            self.options_records,
            self.templates,
            self.records_no_template,
            self.orphan_bytes_dropped,
            self.sflow_samples,
            self.sflow_counter_samples,
            self.sflow_undecodable,
            self.merged,
            self.dedup_dropped,
            self.docs
        )
    }
}

/// Export-datagram collector: decoders + merger + document builder.
pub struct Collector {
    pub opt: FlowOptions,
    pub nf: netflow::NetflowDecoder,
    pub sf: sflow::SflowDecoder,
    pub merger: merge::Merger,
    pub docs: doc::DocBuilder,
    pub stats: FlowStats,
    recs: Vec<FlowRecord>,
}

impl Collector {
    pub fn new(cfg: std::sync::Arc<Config>) -> Collector {
        let opt = FlowOptions::from_config(&cfg);
        Collector {
            nf: netflow::NetflowDecoder::new(opt.clone()),
            sf: sflow::SflowDecoder::new(cfg.clone(), opt.clone()),
            merger: merge::Merger::new(opt.clone()),
            docs: doc::DocBuilder::new(cfg, opt.clone()),
            opt,
            stats: FlowStats::default(),
            recs: Vec::new(),
        }
    }

    /// Is this UDP destination port a collector port?
    pub fn wants_port(&self, port: u16) -> bool {
        self.opt.ports.is_empty() || self.opt.ports.contains(&port)
    }

    /// One export datagram (UDP payload) from `exporter`, received at `recv_ms`.
    /// Returns false when the payload is not a flow export of an accepted format.
    pub fn datagram(&mut self, exporter: [u8; 16], payload: &[u8], recv_ms: i64, sink: &mut dyn DocSink) -> bool {
        self.stats.datagrams += 1;
        let ok = match detect(payload) {
            Some(k @ (FlowKind::NetflowV5 | FlowKind::NetflowV9 | FlowKind::Ipfix)) if self.opt.accepts(k) => {
                self.nf.datagram(exporter, payload, recv_ms, &mut self.recs, &mut self.stats)
            }
            Some(FlowKind::Sflow) if self.opt.accepts(FlowKind::Sflow) => {
                self.sf.datagram(payload, recv_ms, &mut self.recs, &mut self.stats)
            }
            _ => {
                self.stats.datagrams_unknown += 1;
                return false;
            }
        };
        if !ok {
            self.stats.datagrams_malformed += 1;
        }
        self.drain(recv_ms, sink);
        true
    }

    /// Records decoded elsewhere (nfcapd files).
    pub fn records(&mut self, recs: Vec<FlowRecord>, clock_ms: i64, sink: &mut dyn DocSink) {
        self.recs.extend(recs);
        self.drain(clock_ms, sink);
    }

    fn drain(&mut self, clock_ms: i64, sink: &mut dyn DocSink) {
        self.sf.expire(clock_ms, &mut self.recs);
        let mut out = Vec::new();
        for mut r in self.recs.drain(..) {
            r.fix_icmp();
            self.stats.records += 1;
            self.merger.add(r, clock_ms, &mut out, &mut self.stats);
        }
        self.merger.expire(clock_ms, &mut out);
        self.emit(out, sink);
    }

    fn emit(&mut self, out: Vec<FlowRecord>, sink: &mut dyn DocSink) {
        for r in out {
            let d = self.docs.build(&r);
            self.stats.docs += 1;
            self.stats.doc_bytes += d.body.len() as u64;
            sink.doc(d);
        }
    }

    /// End of input: flush sFlow caches and pending unidirectional flows.
    pub fn finish(&mut self, sink: &mut dyn DocSink) {
        self.sf.flush(&mut self.recs);
        self.drain(i64::MIN, sink);
        let mut out = Vec::new();
        self.merger.flush(&mut out);
        self.emit(out, sink);
        self.stats.records_no_template += self.nf.orphan_records();
    }
}

/// Identify an export datagram by its version header.
pub fn detect(p: &[u8]) -> Option<FlowKind> {
    if p.len() < 4 {
        return None;
    }
    let v16 = u16::from_be_bytes([p[0], p[1]]);
    let v32 = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    if v32 == 5 && p.len() >= 28 {
        return Some(FlowKind::Sflow);
    }
    match v16 {
        5 if p.len() >= 24 => Some(FlowKind::NetflowV5),
        9 if p.len() >= 20 => Some(FlowKind::NetflowV9),
        10 if p.len() >= 16 => Some(FlowKind::Ipfix),
        _ => None,
    }
}

/// UDP payload of a decoded packet: (src addr, src port, dst port, payload).
pub fn udp_of(p: &crate::packet::Packet) -> Option<([u8; 16], u16, u16, &[u8])> {
    use crate::packet::MProto;
    if p.m.ip_protocol != 17 || !matches!(p.m.mprotocol, MProto::Udp | MProto::Dhcp | MProto::Dhcpv6) {
        return None;
    }
    let ipo = p.m.ip_offset as usize;
    let src = if p.m.v6 {
        let mut a = [0u8; 16];
        a.copy_from_slice(p.buf.get(ipo + 8..ipo + 24)?);
        a
    } else {
        v4(p.buf.get(ipo + 12..ipo + 16)?.try_into().ok()?)
    };
    let o = p.m.payload_offset as usize;
    let h = p.buf.get(o..o + 8)?;
    let sport = u16::from_be_bytes([h[0], h[1]]);
    let dport = u16::from_be_bytes([h[2], h[3]]);
    let ulen = u16::from_be_bytes([h[4], h[5]]) as usize;
    let end = (o + ulen.max(8)).min(o + p.m.payload_len as usize).min(p.buf.len());
    Some((src, sport, dport, p.buf.get(o + 8..end.max(o + 8))?))
}
