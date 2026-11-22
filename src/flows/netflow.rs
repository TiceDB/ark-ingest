//! NetFlow v5, NetFlow v9 (RFC 3954) and IPFIX (RFC 7011) decoding, incl. templates, options templates,
//! variable-length fields, enterprise fields (skipped, except RFC 5103 reverse elements) and data sets
//! that arrive before their template (buffered, bounded, decoded when the template shows up).

use std::collections::{BTreeMap, HashMap};

use super::{FlowFields, FlowKind, FlowOptions, FlowRecord, FlowStats, ff, v4};

/// RFC 5103 reverse information elements enterprise number.
const PEN_REVERSE: u32 = 29305;

#[derive(Clone, Debug)]
struct TField {
    id: u16,
    len: u16, // 65535 = variable (IPFIX)
    pen: u32,
}

#[derive(Clone, Debug)]
struct Template {
    fields: Vec<TField>,
    /// Number of leading scope fields (options templates).
    scope: usize,
    options: bool,
}

impl Template {
    fn min_len(&self) -> usize {
        self.fields.iter().map(|f| if f.len == 65535 { 1 } else { f.len as usize }).sum()
    }
}

/// Template stream: exporter + observation domain (IPFIX) / source id (v9) + version + transport
/// session (0 = UDP; TCP connection / SCTP association otherwise, see [`super::stream`]).
type StreamKey = ([u8; 16], u32, u16, u64);

#[derive(Default)]
struct StreamState {
    templates: HashMap<u16, Template>,
    /// From options data: sampling interval and IPFIX systemInitTimeMilliseconds.
    sampling: u32,
    sys_init_ms: Option<i64>,
    /// Data sets seen before their template: (template id) -> [(set body, header ctx)].
    orphans: BTreeMap<u16, Vec<(Vec<u8>, Hdr)>>,
}

#[derive(Clone, Copy, Debug)]
struct Hdr {
    kind: FlowKind,
    /// Export time in ms.
    export_ms: i64,
    /// v9 sysUptime ms (None for IPFIX).
    uptime_ms: Option<u32>,
    domain: u32,
    session: u64,
}

pub struct NetflowDecoder {
    opt: FlowOptions,
    streams: HashMap<StreamKey, StreamState>,
    orphan_bytes: usize,
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, &x| (a << 8) | x as u64)
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// NTP 64-bit timestamp -> ms since the Unix epoch.
fn ntp_ms(v: u64) -> i64 {
    let secs = (v >> 32) as i64 - 2_208_988_800;
    let frac = (v & 0xffff_ffff) as i64;
    secs * 1000 + ((frac * 1000) >> 32)
}

impl NetflowDecoder {
    pub fn new(opt: FlowOptions) -> NetflowDecoder {
        NetflowDecoder { opt, streams: HashMap::new(), orphan_bytes: 0 }
    }

    /// Data records still waiting for a template.
    pub fn orphan_records(&self) -> u64 {
        let mut n = 0u64;
        for st in self.streams.values() {
            for v in st.orphans.values() {
                // record count unknown without the template: count sets (>= 1 record each)
                n += v.len() as u64;
            }
        }
        n
    }

    pub fn datagram(&mut self, exporter: [u8; 16], p: &[u8], recv_ms: i64, out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        self.message(exporter, 0, p, recv_ms, out, st)
    }

    /// One export message of transport `session` (0 = UDP datagram).
    pub fn message(&mut self, exporter: [u8; 16], session: u64, p: &[u8], _recv_ms: i64, out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        match be16(p, 0) {
            1 | 5 | 7 => self.v1_5_7(exporter, p, out),
            9 => self.v9(exporter, session, p, out, st),
            10 => self.ipfix(exporter, session, p, out, st),
            _ => false,
        }
    }

    /// A TCP connection / SCTP association ended: its templates (and data sets still waiting for a
    /// template, counted as `no_template`) are dropped.
    pub fn end_session(&mut self, exporter: [u8; 16], session: u64, st: &mut FlowStats) {
        let gone: Vec<StreamKey> = self.streams.keys().filter(|k| k.0 == exporter && k.3 == session).copied().collect();
        for k in gone {
            let s = self.streams.remove(&k).unwrap();
            for v in s.orphans.values() {
                st.records_no_template += v.len() as u64;
                self.orphan_bytes -= v.iter().map(|(b, _)| b.len()).sum::<usize>();
            }
        }
    }

    /// NetFlow v1 (16-byte header, 48-byte records), v5 (24/48) and v7 (24/52, Catalyst): fixed records
    /// with times relative to `SysUptime`. Only v5 carries a sampling interval and engine type/id.
    fn v1_5_7(&mut self, exporter: [u8; 16], p: &[u8], out: &mut Vec<FlowRecord>) -> bool {
        let ver = be16(p, 0);
        let (kind, hlen, rlen, flags_at) = match ver {
            1 => (FlowKind::NetflowV1, 16, 48, 40),
            5 => (FlowKind::NetflowV5, 24, 48, 37),
            _ => (FlowKind::NetflowV7, 24, 52, 37),
        };
        if p.len() < hlen {
            return false;
        }
        let count = be16(p, 2) as usize;
        let uptime = be32(p, 4);
        let export_ms = be32(p, 8) as i64 * 1000 + be32(p, 12) as i64 / 1_000_000;
        let (engine, samp, raw_samp) = if ver == 5 {
            let samp = (be16(p, 22) & 0x3fff) as u32;
            (((p[20] as u32) << 8) | p[21] as u32, if self.opt.scale_sampling && samp > 1 { samp } else { 1 }, samp)
        } else {
            (0, 1, 0)
        };
        let mut ok = true;
        for i in 0..count {
            let o = hlen + i * rlen;
            if o + rlen > p.len() {
                ok = false;
                break;
            }
            let r = &p[o..o + rlen];
            let first = be32(r, 24);
            let last = be32(r, 28);
            let mut f = FlowRecord {
                kind: Some(kind),
                exporter,
                domain: engine,
                src: v4(r[0..4].try_into().unwrap()),
                dst: v4(r[4..8].try_into().unwrap()),
                packets: be32(r, 16) as u64 * samp as u64,
                bytes: be32(r, 20) as u64 * samp as u64,
                first_ms: export_ms - uptime.wrapping_sub(first) as i32 as i64,
                last_ms: export_ms - uptime.wrapping_sub(last) as i32 as i64,
                sport: be16(r, 32),
                dport: be16(r, 34),
                tcp_flags: r[flags_at],
                proto: r[38],
                sampling: samp,
                ..Default::default()
            };
            if f.proto != 6 {
                f.tcp_flags = 0;
            }
            if self.opt.extra_fields {
                // v1/v5/v7 common: nexthop 8, input 12, output 14, tos 39; v5/v7: src/dst AS 40/42, masks 44/45
                let mut x = FlowFields::default();
                x.ip(ff::NEXTHOP, v4(r[8..12].try_into().unwrap()));
                x.int(ff::IN_IF, be16(r, 12) as u64);
                x.int(ff::OUT_IF, be16(r, 14) as u64);
                x.int(ff::TOS, r[39] as u64);
                if ver != 1 {
                    x.int(ff::SRC_AS, be16(r, 40) as u64);
                    x.int(ff::DST_AS, be16(r, 42) as u64);
                    x.int(ff::SRC_MASK, r[44] as u64);
                    x.int(ff::DST_MASK, r[45] as u64);
                }
                if raw_samp > 1 {
                    x.int(ff::SAMPLING, raw_samp as u64);
                }
                f.ff = Some(Box::new(x));
            }
            out.push(f);
        }
        ok
    }

    fn v9(&mut self, exporter: [u8; 16], session: u64, p: &[u8], out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        let uptime = be32(p, 4);
        let export_ms = be32(p, 8) as i64 * 1000;
        let domain = be32(p, 16);
        let hdr = Hdr { kind: FlowKind::NetflowV9, export_ms, uptime_ms: Some(uptime), domain, session };
        self.sets(exporter, &p[20..], hdr, 9, out, st)
    }

    fn ipfix(&mut self, exporter: [u8; 16], session: u64, p: &[u8], out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        let len = (be16(p, 2) as usize).min(p.len());
        if len < 16 {
            return false;
        }
        let export_ms = be32(p, 4) as i64 * 1000;
        let domain = be32(p, 12);
        let hdr = Hdr { kind: FlowKind::Ipfix, export_ms, uptime_ms: None, domain, session };
        let ok = self.sets(exporter, &p[16..len], hdr, 10, out, st);
        ok && len == p.len()
    }

    /// Walk the FlowSets / Sets of a v9 or IPFIX message.
    fn sets(&mut self, exporter: [u8; 16], mut b: &[u8], hdr: Hdr, ver: u16, out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        let key: StreamKey = (exporter, hdr.domain, ver, hdr.session);
        let (tpl_id, opt_id) = if ver == 9 { (0u16, 1u16) } else { (2, 3) };
        let mut ok = true;
        while b.len() >= 4 {
            let id = be16(b, 0);
            let len = be16(b, 2) as usize;
            if len < 4 || len > b.len() {
                ok = false;
                break;
            }
            let body = &b[4..len];
            b = &b[len..];
            if id == tpl_id || id == opt_id {
                if !self.templates(key, body, id == opt_id, ver, st) {
                    ok = false;
                }
                // a template may release buffered data sets
                self.replay_orphans(exporter, key, out, st);
            } else if id >= 256 {
                let has = self.streams.entry(key).or_default().templates.contains_key(&id);
                if has {
                    if !self.data(exporter, key, id, body, hdr, out, st) {
                        ok = false;
                    }
                } else if self.orphan_bytes + body.len() <= self.opt.max_orphan_bytes {
                    self.orphan_bytes += body.len();
                    let stream = self.streams.get_mut(&key).unwrap();
                    stream.orphans.entry(id).or_default().push((body.to_vec(), hdr));
                } else {
                    st.orphan_bytes_dropped += body.len() as u64;
                    st.records_no_template += 1;
                }
            }
            // ids 4..255 are reserved: skipped
        }
        ok && b.is_empty()
    }

    fn templates(&mut self, key: StreamKey, mut b: &[u8], options: bool, ver: u16, st: &mut FlowStats) -> bool {
        let stream = self.streams.entry(key).or_default();
        loop {
            if b.len() < 4 {
                return true; // padding
            }
            let tid = be16(b, 0);
            if tid < 256 {
                return b.iter().all(|&x| x == 0); // padding
            }
            let mut fields = Vec::new();
            let scope;
            let mut o;
            let count;
            if !options {
                count = be16(b, 2) as usize;
                scope = 0;
                o = 4;
            } else if ver == 9 {
                if b.len() < 6 {
                    return false;
                }
                let scope_len = be16(b, 2) as usize;
                let opt_len = be16(b, 4) as usize;
                scope = scope_len / 4;
                count = scope + opt_len / 4;
                o = 6;
            } else {
                if b.len() < 6 {
                    // withdrawal of an options template has field count 0 and no scope count
                    return be16(b, 2) == 0;
                }
                count = be16(b, 2) as usize;
                scope = be16(b, 4) as usize;
                o = 6;
            }
            for _ in 0..count {
                if o + 4 > b.len() {
                    return false;
                }
                let mut id = be16(b, o);
                let len = be16(b, o + 2);
                o += 4;
                let mut pen = 0;
                if ver == 10 && id & 0x8000 != 0 {
                    if o + 4 > b.len() {
                        return false;
                    }
                    id &= 0x7fff;
                    pen = be32(b, o);
                    o += 4;
                }
                fields.push(TField { id, len, pen });
            }
            if count == 0 {
                stream.templates.remove(&tid); // IPFIX template withdrawal
            } else {
                st.templates += 1;
                stream.templates.insert(tid, Template { fields, scope, options });
            }
            b = &b[o..];
        }
    }

    fn replay_orphans(&mut self, exporter: [u8; 16], key: StreamKey, out: &mut Vec<FlowRecord>, st: &mut FlowStats) {
        let Some(stream) = self.streams.get_mut(&key) else { return };
        let ready: Vec<u16> = stream.orphans.keys().copied().filter(|id| stream.templates.contains_key(id)).collect();
        for id in ready {
            let sets = stream_take(&mut self.streams, key, id);
            for (body, hdr) in sets {
                self.orphan_bytes -= body.len();
                self.data(exporter, key, id, &body, hdr, out, st);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn data(&mut self, exporter: [u8; 16], key: StreamKey, tid: u16, b: &[u8], hdr: Hdr, out: &mut Vec<FlowRecord>, st: &mut FlowStats) -> bool {
        let stream = self.streams.get_mut(&key).unwrap();
        let t = stream.templates[&tid].clone();
        let min = t.min_len().max(1);
        let mut o = 0;
        let mut ok = true;
        while b.len() - o >= min {
            let start = o;
            let mut vals: Vec<(&TField, &[u8])> = Vec::with_capacity(t.fields.len());
            let mut bad = false;
            for f in &t.fields {
                let mut l = f.len as usize;
                if f.len == 65535 {
                    if o >= b.len() {
                        bad = true;
                        break;
                    }
                    l = b[o] as usize;
                    o += 1;
                    if l == 255 {
                        if o + 2 > b.len() {
                            bad = true;
                            break;
                        }
                        l = be16(b, o) as usize;
                        o += 2;
                    }
                }
                if o + l > b.len() {
                    bad = true;
                    break;
                }
                vals.push((f, &b[o..o + l]));
                o += l;
            }
            if bad {
                ok = false;
                break;
            }
            if o == start {
                // A template whose fields are all zero length (or variable length, all empty) describes
                // records of no size: decoding them would never advance. Treat the rest as malformed.
                ok = false;
                break;
            }
            if t.options {
                st.options_records += 1;
                for (f, v) in vals.iter().skip(t.scope) {
                    if f.pen != 0 {
                        continue;
                    }
                    match f.id {
                        34 | 50 | 305 if !v.is_empty() => {
                            let s = be(v) as u32;
                            if s > 0 {
                                stream.sampling = s;
                            }
                        }
                        160 if v.len() == 8 => stream.sys_init_ms = Some(be(v) as i64),
                        _ => {}
                    }
                }
                continue;
            }
            match record(exporter, &vals, hdr, stream, self.opt.scale_sampling, self.opt.extra_fields) {
                Some(r) => out.push(r),
                None => st.records_no_ip += 1,
            }
        }
        // anything left must be padding (< one record, conventionally zeros)
        ok
    }
}

fn stream_take(streams: &mut HashMap<StreamKey, StreamState>, key: StreamKey, id: u16) -> Vec<(Vec<u8>, Hdr)> {
    streams.get_mut(&key).and_then(|s| s.orphans.remove(&id)).unwrap_or_default()
}

/// Build a flow record from the decoded fields of one data record.
fn record(exporter: [u8; 16], vals: &[(&TField, &[u8])], hdr: Hdr, stream: &StreamState, scale: bool, extra: bool) -> Option<FlowRecord> {
    let mut x = FlowFields::default();
    let ip4 = |v: &[u8]| v4(v.try_into().unwrap());
    let ip6 = |v: &[u8]| -> [u8; 16] { v.try_into().unwrap() };
    let mut r = FlowRecord { kind: Some(hdr.kind), exporter, domain: hdr.domain, sampling: 1, ..Default::default() };
    let (mut src, mut dst) = (None, None);
    let (mut first, mut last): (Option<i64>, Option<i64>) = (None, None);
    let (mut first_up, mut last_up): (Option<u32>, Option<u32>) = (None, None);
    let (mut post_bytes, mut post_pkts, mut tot_bytes, mut tot_pkts) = (None, None, None, None);
    let (mut have_bytes, mut have_pkts) = (false, false);
    let mut sampling = stream.sampling;
    let mut sys_init = stream.sys_init_ms;
    let (mut icmp_t, mut icmp_c) = (None, None);
    for (f, v) in vals {
        if v.is_empty() {
            continue;
        }
        if f.pen == PEN_REVERSE {
            match f.id {
                1 | 85 => {
                    r.rev_bytes = be(v);
                    r.has_rev = true;
                }
                2 | 86 => {
                    r.rev_packets = be(v);
                    r.has_rev = true;
                }
                6 => r.rev_tcp_flags = *v.last().unwrap(),
                _ => {}
            }
            continue;
        }
        if f.pen != 0 {
            continue; // other enterprise elements: skipped safely
        }
        match f.id {
            1 => {
                r.bytes = be(v);
                have_bytes = true;
            }
            2 => {
                r.packets = be(v);
                have_pkts = true;
            }
            23 => post_bytes = Some(be(v)),
            24 => post_pkts = Some(be(v)),
            85 => tot_bytes = Some(be(v)),
            86 => tot_pkts = Some(be(v)),
            // NSEL / IPFIX initiator/responder counters (bidirectional)
            231 => {
                r.bytes = be(v);
                have_bytes = true;
            }
            298 => {
                r.packets = be(v);
                have_pkts = true;
            }
            232 => {
                r.rev_bytes = be(v);
                r.has_rev = true;
            }
            299 => {
                r.rev_packets = be(v);
                r.has_rev = true;
            }
            4 => r.proto = v[v.len() - 1],
            6 => r.tcp_flags = *v.last().unwrap(), // 1 byte in v9, 2 bytes in IPFIX (flags in the low byte)
            7 => r.sport = be(v) as u16,
            11 => r.dport = be(v) as u16,
            8 if v.len() == 4 => src = Some(v4((*v).try_into().unwrap())),
            12 if v.len() == 4 => dst = Some(v4((*v).try_into().unwrap())),
            27 if v.len() == 16 => src = Some((*v).try_into().unwrap()),
            28 if v.len() == 16 => dst = Some((*v).try_into().unwrap()),
            32 | 139 => {
                let tc = be(v) as u16;
                r.icmp = Some(((tc >> 8) as u8, tc as u8));
            }
            176 | 178 => icmp_t = Some(v[0]),
            177 | 179 => icmp_c = Some(v[0]),
            56 if v.len() == 6 => r.src_mac = Some((*v).try_into().unwrap()),
            80 if v.len() == 6 => r.dst_mac = Some((*v).try_into().unwrap()),
            57 if v.len() == 6 && r.dst_mac.is_none() && hdr.kind == FlowKind::NetflowV9 => r.dst_mac = Some((*v).try_into().unwrap()),
            58 | 243 => {
                r.vlan = Some(be(v) as u16 & 0x0fff);
                x.int(ff::IN_VLAN, be(v) & 0x0fff);
            }
            59 | 254 => x.int(ff::OUT_VLAN, be(v) & 0x0fff),
            5 => x.int(ff::TOS, *v.last().unwrap() as u64),
            195 => x.int(ff::TOS, (*v.last().unwrap() as u64 & 0x3f) << 2),
            9 | 29 => x.int(ff::SRC_MASK, be(v)),
            13 | 30 => x.int(ff::DST_MASK, be(v)),
            10 => x.int(ff::IN_IF, be(v)),
            14 => x.int(ff::OUT_IF, be(v)),
            15 if v.len() == 4 => x.ip(ff::NEXTHOP, ip4(v)),
            62 if v.len() == 16 => x.ip(ff::NEXTHOP, ip6(v)),
            18 if v.len() == 4 => x.ip(ff::BGP_NEXTHOP, ip4(v)),
            63 if v.len() == 16 => x.ip(ff::BGP_NEXTHOP, ip6(v)),
            16 => x.int(ff::SRC_AS, be(v)),
            17 => x.int(ff::DST_AS, be(v)),
            128 => x.int(ff::NEXT_AS, be(v)),
            129 => x.int(ff::PREV_AS, be(v)),
            136 => x.int(ff::END_REASON, be(v)),
            225 if v.len() == 4 => x.ip(ff::NAT_SRC_IP, ip4(v)),
            226 if v.len() == 4 => x.ip(ff::NAT_DST_IP, ip4(v)),
            281 if v.len() == 16 => x.ip(ff::NAT_SRC_IP, ip6(v)),
            282 if v.len() == 16 => x.ip(ff::NAT_DST_IP, ip6(v)),
            227 => x.int(ff::NAT_SRC_PORT, be(v)),
            228 => x.int(ff::NAT_DST_PORT, be(v)),
            230 => x.int(ff::NAT_EVENT, be(v)),
            // Cisco ASA (NSEL) NetFlow v9 translation elements
            40001 if v.len() == 4 && hdr.kind == FlowKind::NetflowV9 => x.ip(ff::NAT_SRC_IP, ip4(v)),
            40002 if v.len() == 4 && hdr.kind == FlowKind::NetflowV9 => x.ip(ff::NAT_DST_IP, ip4(v)),
            40003 if hdr.kind == FlowKind::NetflowV9 => x.int(ff::NAT_SRC_PORT, be(v)),
            40004 if hdr.kind == FlowKind::NetflowV9 => x.int(ff::NAT_DST_PORT, be(v)),
            // mplsTopLabelStackSection .. mplsLabelStackSection10: label(20) exp(3) bos(1)
            70..=79 => x.int(ff::MPLS, be(v) >> 4),
            34 | 50 | 305 => {
                let s = be(v) as u32;
                if s > 0 {
                    sampling = s;
                }
            }
            160 if v.len() == 8 => sys_init = Some(be(v) as i64),
            22 => first_up = Some(be(v) as u32),
            21 => last_up = Some(be(v) as u32),
            150 => first = Some(be(v) as i64 * 1000),
            151 => last = Some(be(v) as i64 * 1000),
            152 => first = Some(be(v) as i64),
            153 => last = Some(be(v) as i64),
            154 | 156 => first = Some(ntp_ms(be(v))),
            155 | 157 => last = Some(ntp_ms(be(v))),
            158 => first = Some(hdr.export_ms - be(v) as i64 / 1000),
            159 => last = Some(hdr.export_ms - be(v) as i64 / 1000),
            _ => {}
        }
    }
    if !have_bytes && let Some(b) = tot_bytes.or(post_bytes) {
        r.bytes = b;
    }
    if !have_pkts && let Some(p) = tot_pkts.or(post_pkts) {
        r.packets = p;
    }
    if let (Some(t), c) = (icmp_t, icmp_c) {
        r.icmp = Some((t, c.unwrap_or(0)));
    }
    r.src = src?;
    r.dst = dst?;
    // sysUptime-relative times
    let up_ms = |u: u32| -> i64 {
        match (hdr.uptime_ms, sys_init) {
            (Some(up), _) => hdr.export_ms - up.wrapping_sub(u) as i32 as i64,
            (None, Some(init)) => init + u as i64,
            (None, None) => hdr.export_ms,
        }
    };
    if first.is_none() {
        first = first_up.map(up_ms);
    }
    if last.is_none() {
        last = last_up.map(up_ms);
    }
    r.first_ms = first.or(last).unwrap_or(hdr.export_ms);
    r.last_ms = last.unwrap_or(r.first_ms);
    if scale && sampling > 1 {
        r.sampling = sampling;
        r.packets *= sampling as u64;
        r.bytes *= sampling as u64;
        r.rev_packets *= sampling as u64;
        r.rev_bytes *= sampling as u64;
    }
    if r.proto != 6 {
        r.tcp_flags = 0;
        r.rev_tcp_flags = 0;
    }
    if extra {
        if sampling > 1 {
            x.int(ff::SAMPLING, sampling as u64);
        }
        if !x.v.is_empty() {
            r.ff = Some(Box::new(x));
        }
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opt() -> FlowOptions {
        let cfg = crate::config::Config::from_text("[default]\n", "t").unwrap();
        FlowOptions::from_config(&cfg)
    }

    #[test]
    fn v5_times_and_counts() {
        let mut p = vec![0u8; 24 + 48];
        p[1] = 5;
        p[3] = 1;
        p[4..8].copy_from_slice(&100_000u32.to_be_bytes()); // uptime
        p[8..12].copy_from_slice(&1_700_000_000u32.to_be_bytes());
        let r = &mut p[24..];
        r[0..4].copy_from_slice(&[10, 0, 0, 1]);
        r[4..8].copy_from_slice(&[10, 0, 0, 2]);
        r[16..20].copy_from_slice(&7u32.to_be_bytes());
        r[20..24].copy_from_slice(&700u32.to_be_bytes());
        r[24..28].copy_from_slice(&90_000u32.to_be_bytes());
        r[28..32].copy_from_slice(&99_500u32.to_be_bytes());
        r[32..34].copy_from_slice(&1234u16.to_be_bytes());
        r[34..36].copy_from_slice(&80u16.to_be_bytes());
        r[37] = 0x12;
        r[38] = 6;
        r[8..12].copy_from_slice(&[10, 9, 9, 9]); // nexthop
        r[12..16].copy_from_slice(&[0, 3, 0, 4]); // input, output
        r[39] = 0x28; // tos
        r[40..44].copy_from_slice(&[0xfc, 0, 0xfc, 1]); // src/dst AS 64512/64513
        r[44] = 24;
        r[45] = 0; // dst mask 0: not reported
        let mut d = NetflowDecoder::new(opt());
        let mut out = Vec::new();
        assert!(d.datagram([0; 16], &p, 0, &mut out, &mut FlowStats::default()));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].first_ms, 1_700_000_000_000 - 10_000);
        assert_eq!(out[0].last_ms, 1_700_000_000_000 - 500);
        assert_eq!((out[0].packets, out[0].bytes, out[0].sport, out[0].dport, out[0].tcp_flags), (7, 700, 1234, 80, 0x12));
        let x = out[0].ff.as_ref().unwrap();
        let ints = |i| x.get(i).cloned().collect::<Vec<_>>();
        assert_eq!(ints(ff::NEXTHOP), vec![super::super::FfVal::Ip(v4([10, 9, 9, 9]))]);
        for (i, n) in [(ff::IN_IF, 3), (ff::OUT_IF, 4), (ff::TOS, 0x28), (ff::SRC_AS, 64512), (ff::DST_AS, 64513), (ff::SRC_MASK, 24)] {
            assert_eq!(ints(i), vec![super::super::FfVal::Int(n)]);
        }
        assert!(ints(ff::DST_MASK).is_empty());
    }

    #[test]
    fn v1_and_v7_layouts() {
        // v1: 16-byte header, flags at 40; v7: 24-byte header, 52-byte records, flags at 37
        for (ver, hlen, rlen, fl) in [(1u8, 16usize, 48usize, 40usize), (7, 24, 52, 37)] {
            let mut p = vec![0u8; hlen + 2 * rlen];
            p[1] = ver;
            p[3] = 2;
            p[4..8].copy_from_slice(&100_000u32.to_be_bytes());
            p[8..12].copy_from_slice(&1_700_000_000u32.to_be_bytes());
            p[12..16].copy_from_slice(&250_000_000u32.to_be_bytes());
            for k in 0..2 {
                let r = &mut p[hlen + k * rlen..];
                r[0..4].copy_from_slice(&[10, 0, 0, 1 + k as u8]);
                r[4..8].copy_from_slice(&[10, 0, 0, 9]);
                r[16..20].copy_from_slice(&3u32.to_be_bytes());
                r[20..24].copy_from_slice(&300u32.to_be_bytes());
                r[24..28].copy_from_slice(&99_000u32.to_be_bytes());
                r[28..32].copy_from_slice(&100_000u32.to_be_bytes());
                r[32..34].copy_from_slice(&5000u16.to_be_bytes());
                r[34..36].copy_from_slice(&443u16.to_be_bytes());
                r[fl] = 0x1b;
                r[38] = 6;
            }
            let mut d = NetflowDecoder::new(opt());
            let mut out = Vec::new();
            assert!(d.datagram([0; 16], &p, 0, &mut out, &mut FlowStats::default()));
            assert_eq!(out.len(), 2);
            assert_eq!(out[1].src, v4([10, 0, 0, 2]));
            assert_eq!((out[1].first_ms, out[1].last_ms), (1_700_000_000_250 - 1000, 1_700_000_000_250));
            assert_eq!((out[1].packets, out[1].bytes, out[1].dport, out[1].tcp_flags), (3, 300, 443, 0x1b));
            // truncated: the complete first record is kept, the datagram counts as malformed
            out.clear();
            assert!(!d.datagram([0; 16], &p[..hlen + rlen + 10], 0, &mut out, &mut FlowStats::default()));
            assert_eq!(out.len(), 1);
        }
    }

    fn ipfix_msg(sets: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0, 10, 0, 0];
        b.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&7u32.to_be_bytes());
        for (id, body) in sets {
            b.extend_from_slice(&id.to_be_bytes());
            b.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
            b.extend_from_slice(body);
        }
        let l = b.len() as u16;
        b[2..4].copy_from_slice(&l.to_be_bytes());
        b
    }

    #[test]
    fn ipfix_varlen_enterprise_and_orphans() {
        // template 300: src4, dst4, proto, enterprise field (pen 9, varlen), octets(8), reverse octets, flowStartMs, flowEndMs
        let mut t = vec![1, 44, 0, 8];
        for (id, len) in [(8u16, 4u16), (12, 4), (4, 1)] {
            t.extend_from_slice(&id.to_be_bytes());
            t.extend_from_slice(&len.to_be_bytes());
        }
        t.extend_from_slice(&(0x8000u16 | 5).to_be_bytes());
        t.extend_from_slice(&65535u16.to_be_bytes());
        t.extend_from_slice(&9u32.to_be_bytes());
        t.extend_from_slice(&1u16.to_be_bytes());
        t.extend_from_slice(&8u16.to_be_bytes());
        t.extend_from_slice(&(0x8000u16 | 1).to_be_bytes());
        t.extend_from_slice(&8u16.to_be_bytes());
        t.extend_from_slice(&PEN_REVERSE.to_be_bytes());
        for (id, len) in [(152u16, 8u16), (153, 8)] {
            t.extend_from_slice(&id.to_be_bytes());
            t.extend_from_slice(&len.to_be_bytes());
        }
        let mut d = vec![192, 168, 0, 1, 192, 168, 0, 2, 17, 3, b'a', b'b', b'c'];
        d.extend_from_slice(&1000u64.to_be_bytes());
        d.extend_from_slice(&2000u64.to_be_bytes());
        d.extend_from_slice(&1_699_999_999_000u64.to_be_bytes());
        d.extend_from_slice(&1_699_999_999_500u64.to_be_bytes());
        let mut dec = NetflowDecoder::new(opt());
        let mut out = Vec::new();
        let mut st = FlowStats::default();
        // data first (no template yet) -> buffered
        assert!(dec.datagram([1; 16], &ipfix_msg(&[(300, d.clone())]), 0, &mut out, &mut st));
        assert!(out.is_empty());
        assert_eq!(dec.orphan_records(), 1);
        assert!(dec.datagram([1; 16], &ipfix_msg(&[(2, t)]), 0, &mut out, &mut st));
        assert_eq!(out.len(), 1);
        assert_eq!(dec.orphan_records(), 0);
        let r = &out[0];
        assert_eq!((r.bytes, r.rev_bytes, r.has_rev, r.proto), (1000, 2000, true, 17));
        assert_eq!((r.first_ms, r.last_ms), (1_699_999_999_000, 1_699_999_999_500));
    }
}
