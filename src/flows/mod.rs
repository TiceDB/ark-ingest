//! Flow sources (PLAN §4.2, Phase 10): NetFlow v5/v9, IPFIX, sFlow v5 and nfdump `nfcapd` files turned
//! into packet-less Arkime `sessions3` documents (the shape `contrib/netflow2arkime.pl` writes:
//! `fileId:[]`, `packetPos:[]`, tag `netflow`/`ipfix`/`sflow`), see docs/INPUTS.md.
//!
//! Pipeline: export datagram (from a pcap of export traffic, a spooled UDP capture or a live tap)
//! -> [`netflow`]/[`sflow`] decoder -> [`FlowRecord`] -> [`merge::Merger`] (bidirectional combine,
//! optional dedup) -> [`doc::build`] -> `DocSink`.

pub mod bz2;
pub mod cli;
pub mod doc;
pub mod lzo;
pub mod merge;
pub mod netflow;
pub mod nfcapd;
pub mod sflow;
pub mod stream;
pub mod tap;
pub mod v9frame;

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
    // appended: `kind as u8` feeds the document id
    NetflowV1,
    NetflowV7,
}

impl FlowKind {
    pub fn tags(self) -> &'static [&'static str] {
        match self {
            FlowKind::NetflowV1 | FlowKind::NetflowV5 | FlowKind::NetflowV7 | FlowKind::NetflowV9 => &["netflow"],
            FlowKind::Ipfix => &["netflow", "ipfix"],
            FlowKind::Sflow => &["sflow"],
            FlowKind::Nfcapd => &["netflow", "nfcapd"],
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            FlowKind::NetflowV1 => "netflow-v1",
            FlowKind::NetflowV5 => "netflow-v5",
            FlowKind::NetflowV7 => "netflow-v7",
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
    /// Optional per-flow values with an Arkime field (sFlow extended user/url/VNI records).
    pub extra: Option<Box<FlowExtra>>,
    /// Exporter-only values written as the `flow.*` fields (`flowExtraFields`, see [`FF`]).
    pub ff: Option<Box<FlowFields>>,
}

/// Kind of a `flow.*` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FfKind {
    Ip,
    Int,
    Str,
}

/// One `flow.*` field: expression, db field (IPs end in `Ip` so the sessions3 dynamic template maps them
/// as `ip`), kind, friendly name, help, and the field a reverse-direction record's value goes to.
pub struct FfDef {
    pub exp: &'static str,
    pub db: &'static str,
    pub kind: FfKind,
    pub friendly: &'static str,
    pub help: &'static str,
    pub swap: usize,
}

/// Indexes into [`FF`].
pub mod ff {
    pub const EXPORTER: usize = 0;
    pub const DOMAIN: usize = 1;
    pub const SAMPLING: usize = 2;
    pub const NEXTHOP: usize = 3;
    pub const BGP_NEXTHOP: usize = 4;
    pub const SRC_AS: usize = 5;
    pub const DST_AS: usize = 6;
    pub const PREV_AS: usize = 7;
    pub const NEXT_AS: usize = 8;
    pub const IN_IF: usize = 9;
    pub const OUT_IF: usize = 10;
    pub const SRC_MASK: usize = 11;
    pub const DST_MASK: usize = 12;
    pub const TOS: usize = 13;
    pub const END_REASON: usize = 14;
    pub const NAT_SRC_IP: usize = 15;
    pub const NAT_DST_IP: usize = 16;
    pub const NAT_SRC_PORT: usize = 17;
    pub const NAT_DST_PORT: usize = 18;
    pub const NAT_EVENT: usize = 19;
    pub const IN_VLAN: usize = 20;
    pub const OUT_VLAN: usize = 21;
    pub const MPLS: usize = 22;
    pub const AS_PATH: usize = 23;
    pub const COMMUNITY: usize = 24;
    pub const LOCAL_PREF: usize = 25;
}

macro_rules! ffdef {
    ($exp:literal, $db:literal, $k:ident, $fr:literal, $help:literal, $swap:expr) => {
        FfDef { exp: $exp, db: $db, kind: FfKind::$k, friendly: $fr, help: $help, swap: $swap }
    };
}

/// The `flow.*` field group (docs/INPUTS.md "Flow fields").
pub const FF: &[FfDef] = &[
    ffdef!("flow.exporter", "flow.exporterIp", Ip, "Flow Exporter", "Flow exporter / sFlow agent address", ff::EXPORTER),
    ffdef!(
        "flow.domainId",
        "flow.domainId",
        Int,
        "Flow Domain Id",
        "IPFIX observation domain, NetFlow v9 source id, v5 engine type/id, sFlow sub-agent",
        ff::DOMAIN
    ),
    ffdef!("flow.samplingRate", "flow.samplingRate", Int, "Flow Sampling Rate", "Packet sampling interval reported by the exporter", ff::SAMPLING),
    ffdef!("flow.nexthop", "flow.nexthopIp", Ip, "Flow Next Hop", "IP next hop of the flow", ff::NEXTHOP),
    ffdef!("flow.bgpNexthop", "flow.bgpNexthopIp", Ip, "Flow BGP Next Hop", "BGP next hop of the flow", ff::BGP_NEXTHOP),
    ffdef!("flow.srcAs", "flow.srcAs", Int, "Flow Src AS", "Source BGP AS number reported by the exporter", ff::DST_AS),
    ffdef!("flow.dstAs", "flow.dstAs", Int, "Flow Dst AS", "Destination BGP AS number reported by the exporter", ff::SRC_AS),
    ffdef!("flow.prevAs", "flow.prevAs", Int, "Flow Prev AS", "Previous adjacent (source peer) BGP AS", ff::NEXT_AS),
    ffdef!("flow.nextAs", "flow.nextAs", Int, "Flow Next AS", "Next adjacent (destination peer) BGP AS", ff::PREV_AS),
    ffdef!("flow.inIf", "flow.inIf", Int, "Flow Input If", "Input interface (SNMP ifIndex)", ff::OUT_IF),
    ffdef!("flow.outIf", "flow.outIf", Int, "Flow Output If", "Output interface (SNMP ifIndex)", ff::IN_IF),
    ffdef!("flow.srcMask", "flow.srcMask", Int, "Flow Src Mask", "Source prefix length", ff::DST_MASK),
    ffdef!("flow.dstMask", "flow.dstMask", Int, "Flow Dst Mask", "Destination prefix length", ff::SRC_MASK),
    ffdef!("flow.tos", "flow.tos", Int, "Flow ToS", "IP type of service byte (DSCP = tos >> 2)", ff::TOS),
    ffdef!(
        "flow.endReason",
        "flow.endReason",
        Int,
        "Flow End Reason",
        "IPFIX flowEndReason (1 idle, 2 active, 3 end detected, 4 forced, 5 lack of resources)",
        ff::END_REASON
    ),
    ffdef!("flow.natSrcIp", "flow.natSrcIp", Ip, "Flow NAT Src IP", "Post-NAT source address", ff::NAT_DST_IP),
    ffdef!("flow.natDstIp", "flow.natDstIp", Ip, "Flow NAT Dst IP", "Post-NAT destination address", ff::NAT_SRC_IP),
    ffdef!("flow.natSrcPort", "flow.natSrcPort", Int, "Flow NAT Src Port", "Post-NAPT source port", ff::NAT_DST_PORT),
    ffdef!("flow.natDstPort", "flow.natDstPort", Int, "Flow NAT Dst Port", "Post-NAPT destination port", ff::NAT_SRC_PORT),
    ffdef!("flow.natEvent", "flow.natEvent", Int, "Flow NAT Event", "IPFIX natEvent", ff::NAT_EVENT),
    ffdef!("flow.inVlan", "flow.inVlan", Int, "Flow Input VLAN", "Ingress VLAN id", ff::OUT_VLAN),
    ffdef!("flow.outVlan", "flow.outVlan", Int, "Flow Output VLAN", "Egress (post) VLAN id", ff::IN_VLAN),
    ffdef!("flow.mplsLabel", "flow.mplsLabel", Int, "Flow MPLS Label", "MPLS label (20-bit label value)", ff::MPLS),
    ffdef!("flow.asPath", "flow.asPath", Str, "Flow AS Path", "BGP AS path to the destination (sFlow extended gateway)", ff::AS_PATH),
    ffdef!("flow.community", "flow.community", Str, "Flow BGP Community", "BGP community as high:low (sFlow extended gateway)", ff::COMMUNITY),
    ffdef!("flow.localPref", "flow.localPref", Int, "Flow Local Pref", "BGP local preference (sFlow extended gateway)", ff::LOCAL_PREF),
];

#[derive(Clone, Debug, PartialEq)]
pub enum FfVal {
    Ip([u8; 16]),
    Int(u64),
    Str(String),
}

/// Distinct `flow.*` values (at most 16 per field), in arrival order. Zero values (0, 0.0.0.0, ::)
/// mean "not reported" in every flow format and are not stored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlowFields {
    pub v: Vec<(u8, FfVal)>,
}

impl FlowFields {
    fn push(&mut self, i: usize, x: FfVal) {
        if self.v.iter().filter(|(j, _)| *j as usize == i).count() < 16 && !self.v.iter().any(|(j, y)| *j as usize == i && *y == x) {
            self.v.push((i as u8, x));
        }
    }
    pub fn ip(&mut self, i: usize, a: [u8; 16]) {
        if a != [0; 16] && a != v4([0; 4]) {
            self.push(i, FfVal::Ip(a));
        }
    }
    pub fn int(&mut self, i: usize, n: u64) {
        if n != 0 {
            self.push(i, FfVal::Int(n));
        }
    }
    pub fn str(&mut self, i: usize, s: String) {
        if !s.is_empty() {
            self.push(i, FfVal::Str(s));
        }
    }
    /// Add `o`'s values; `reverse`: `o` describes the opposite direction (src/dst, in/out swapped).
    pub fn merge(&mut self, o: &FlowFields, reverse: bool) {
        for (i, x) in &o.v {
            let i = *i as usize;
            self.push(if reverse { FF[i].swap } else { i }, x.clone());
        }
    }
    pub fn get(&self, i: usize) -> impl Iterator<Item = &FfVal> {
        self.v.iter().filter(move |(j, _)| *j as usize == i).map(|(_, x)| x)
    }
}

/// Merge optional `flow.*` values.
pub fn merge_ff(dst: &mut Option<Box<FlowFields>>, src: &Option<Box<FlowFields>>, reverse: bool) {
    if let Some(s) = src
        && !s.v.is_empty()
    {
        dst.get_or_insert_with(Default::default).merge(s, reverse);
    }
}

/// Register the `flow.*` fields (field docs in `<prefix>fields`) unless `flowExtraFields=false`.
/// Runs after the registry is installed; existing fields are left alone.
pub fn define_fields(cfg: &Config) {
    if !cfg.raw.boolean("flowExtraFields", true) {
        return;
    }
    use crate::field::{FieldType, define_runtime, flags};
    for d in FF {
        let (kind, ft) = match d.kind {
            FfKind::Ip => ("ip", FieldType::IpGHash),
            FfKind::Int => ("integer", FieldType::IntGHash),
            FfKind::Str => ("termfield", FieldType::StrHash),
        };
        define_runtime(|r| r.define("flow", kind, d.exp, d.friendly, d.db, d.help, ft, flags::CNT));
    }
}

/// Values only some exporters carry; written as the Arkime fields `user`, `http.host`, `http.uri`, `vni`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlowExtra {
    pub users: Vec<String>,
    pub hosts: Vec<String>,
    pub uris: Vec<String>,
    pub vni: Vec<u32>,
}

impl FlowExtra {
    /// Distinct values, at most 16 per field.
    pub fn merge(&mut self, o: &FlowExtra) {
        fn add<T: PartialEq + Clone>(v: &mut Vec<T>, x: &[T]) {
            for i in x {
                if v.len() < 16 && !v.contains(i) {
                    v.push(i.clone());
                }
            }
        }
        add(&mut self.users, &o.users);
        add(&mut self.hosts, &o.hosts);
        add(&mut self.uris, &o.uris);
        add(&mut self.vni, &o.vni);
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty() && self.hosts.is_empty() && self.uris.is_empty() && self.vni.is_empty()
    }
}

/// Merge optional extras (`None` stays `None` when both are empty).
pub fn merge_extra(dst: &mut Option<Box<FlowExtra>>, src: &Option<Box<FlowExtra>>) {
    if let Some(s) = src
        && !s.is_empty()
    {
        dst.get_or_insert_with(Default::default).merge(s);
    }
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
    /// Write the `flow.*` fields (`flowExtraFields`, default true).
    pub extra_fields: bool,
}

pub const DEFAULT_PORTS: &str = "2055;2056;4739;6343;9995;9996";

impl FlowOptions {
    pub fn from_config(cfg: &Config) -> FlowOptions {
        let r = &cfg.raw;
        let ports_s = r.str_list("flowCollectorPorts", Some(DEFAULT_PORTS)).unwrap_or_default();
        let ports =
            if ports_s.iter().any(|p| p == "any" || p == "*") { Vec::new() } else { ports_s.iter().filter_map(|p| p.parse::<u16>().ok()).collect() };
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
            extra_fields: r.boolean("flowExtraFields", true),
        }
    }

    pub fn accepts(&self, k: FlowKind) -> bool {
        if self.formats.is_empty() || self.formats.iter().any(|f| f == "auto" || f == "all") {
            return true;
        }
        let n = match k {
            FlowKind::NetflowV1 | FlowKind::NetflowV5 | FlowKind::NetflowV7 | FlowKind::NetflowV9 => "netflow",
            FlowKind::Ipfix => "ipfix",
            FlowKind::Sflow => "sflow",
            FlowKind::Nfcapd => "nfcapd",
        };
        self.formats.iter().any(|f| f == n || (n == "netflow" && matches!(f.as_str(), "v1" | "v5" | "v7" | "v9")))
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
    /// sFlow flow records / samples of unknown (enterprise or undocumented) formats, skipped.
    pub sflow_unknown_records: u64,
    pub sflow_unknown_samples: u64,
    /// Export over TCP / SCTP (see [`stream`]).
    pub tcp_sessions: u64,
    pub sctp_associations: u64,
    pub stream_messages: u64,
    pub stream_resyncs: u64,
    pub stream_skipped_bytes: u64,
    /// NetFlow v9 packets in a TCP stream that could not be framed (template unknown), skipped.
    pub stream_unframed: u64,
    pub merged: u64,
    pub dedup_dropped: u64,
    pub docs: u64,
    pub doc_bytes: u64,
}

impl FlowStats {
    pub fn line(&self) -> String {
        format!(
            "datagrams={} unknown={} malformed={} records={} no_ip={} options={} templates={} no_template={} orphan_bytes_dropped={} sflow_samples={} sflow_counters={} sflow_undecodable={} sflow_unknown_records={} sflow_unknown_samples={} tcp_sessions={} sctp_associations={} stream_messages={} stream_resyncs={} stream_skipped_bytes={} stream_unframed={} merged={} dedup_dropped={} docs={}",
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
            self.sflow_unknown_records,
            self.sflow_unknown_samples,
            self.tcp_sessions,
            self.sctp_associations,
            self.stream_messages,
            self.stream_resyncs,
            self.stream_skipped_bytes,
            self.stream_unframed,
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
    pub streams: stream::Streams,
    recs: Vec<FlowRecord>,
}

impl Collector {
    pub fn new(cfg: std::sync::Arc<Config>) -> Collector {
        let opt = FlowOptions::from_config(&cfg);
        define_fields(&cfg);
        Collector {
            nf: netflow::NetflowDecoder::new(opt.clone()),
            sf: sflow::SflowDecoder::new(cfg.clone(), opt.clone()),
            merger: merge::Merger::new(opt.clone()),
            docs: doc::DocBuilder::new(cfg, opt.clone()),
            opt,
            stats: FlowStats::default(),
            streams: stream::Streams::default(),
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
        self.message(exporter, 0, payload, recv_ms, sink)
    }

    /// One TCP segment (`proto` 6) or SCTP packet (132) of export traffic from `src` to the collector
    /// address `dst` (`l4` = transport header + payload): reassembled, framed and decoded.
    pub fn transport(&mut self, src: [u8; 16], dst: [u8; 16], proto: u8, l4: &[u8], recv_ms: i64, sink: &mut dyn DocSink) {
        let mut evs = Vec::new();
        match proto {
            6 => self.streams.tcp(src, dst, l4, &mut evs, &mut self.stats),
            132 => self.streams.sctp(src, dst, l4, &mut evs, &mut self.stats),
            _ => return,
        }
        for e in evs {
            match e {
                stream::Ev::Msg { exporter, session, data } => {
                    self.message(exporter, session, &data, recv_ms, sink);
                }
                stream::Ev::End { exporter, session } => self.nf.end_session(exporter, session, &mut self.stats),
            }
        }
    }

    /// One export message of transport `session` (0 = UDP datagram).
    pub fn message(&mut self, exporter: [u8; 16], session: u64, payload: &[u8], recv_ms: i64, sink: &mut dyn DocSink) -> bool {
        self.stats.datagrams += 1;
        let ok = match detect(payload) {
            Some(k @ (FlowKind::NetflowV1 | FlowKind::NetflowV5 | FlowKind::NetflowV7 | FlowKind::NetflowV9 | FlowKind::Ipfix))
                if self.opt.accepts(k) =>
            {
                self.nf.message(exporter, session, payload, recv_ms, &mut self.recs, &mut self.stats)
            }
            Some(FlowKind::Sflow) if self.opt.accepts(FlowKind::Sflow) => self.sf.datagram(payload, recv_ms, &mut self.recs, &mut self.stats),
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
        1 if p.len() >= 16 => Some(FlowKind::NetflowV1),
        5 if p.len() >= 24 => Some(FlowKind::NetflowV5),
        7 if p.len() >= 24 => Some(FlowKind::NetflowV7),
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

/// TCP or SCTP part of a decoded packet: (src addr, dst addr, protocol, dst port, transport header + payload).
pub fn transport_of(p: &crate::packet::Packet) -> Option<([u8; 16], [u8; 16], u8, u16, &[u8])> {
    use crate::packet::MProto;
    let proto = p.m.ip_protocol;
    if !matches!((proto, p.m.mprotocol), (6, MProto::Tcp) | (132, MProto::Sctp)) {
        return None;
    }
    let ipo = p.m.ip_offset as usize;
    let (src, dst) = if p.m.v6 {
        (p.buf.get(ipo + 8..ipo + 24)?.try_into().ok()?, p.buf.get(ipo + 24..ipo + 40)?.try_into().ok()?)
    } else {
        (v4(p.buf.get(ipo + 12..ipo + 16)?.try_into().ok()?), v4(p.buf.get(ipo + 16..ipo + 20)?.try_into().ok()?))
    };
    let o = p.m.payload_offset as usize;
    let l4 = p.buf.get(o..(o + p.m.payload_len as usize).min(p.buf.len()))?;
    if l4.len() < 4 {
        return None;
    }
    Some((src, dst, proto, u16::from_be_bytes([l4[2], l4[3]]), l4))
}
