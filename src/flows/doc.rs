//! Packet-less session document for one flow (field names as the current viewer reads them, i.e.
//! the ECS-style sessions3 names that `db.rs` writes; see docs/INPUTS.md for the differences to
//! contrib/netflow2arkime.pl).

use std::sync::Arc;

use base64::Engine as _;
use sha1::{Digest, Sha1};

use super::{FF, FfKind, FfVal, FlowFields, FlowOptions, FlowRecord, ff, is_v4};
use crate::config::Config;
use crate::db::{Doc, index_suffix, ip_str};
use crate::geo::{GeoInfo, geo};
use crate::json::js0n_str_unquoted;

pub struct DocBuilder {
    cfg: Arc<Config>,
    opt: FlowOptions,
    /// Fixed `@timestamp` (tests); None = now.
    pub fixed_timestamp: Option<u64>,
}

fn proto_name(p: u8) -> String {
    match p {
        1 | 58 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        47 => "gre".into(),
        50 => "esp".into(),
        132 => "sctp".into(),
        n => format!("proto{n}"),
    }
}

fn geo_obj(out: &mut String, g: &GeoInfo) {
    let mut b = Vec::new();
    if g.country.is_some() || g.region.is_some() || g.city.is_some() {
        let mut parts = Vec::new();
        if let Some(c) = &g.country {
            parts.push(format!("\"country_iso_code\":\"{c}\""));
        }
        if let Some(r) = &g.region {
            parts.push(format!("\"region_iso_code\":\"{r}\""));
        }
        if let Some(c) = &g.city {
            let mut v = Vec::new();
            js0n_str_unquoted(&mut v, c.as_bytes(), true);
            parts.push(format!("\"city_name\":\"{}\"", String::from_utf8_lossy(&v)));
        }
        out.push_str(&format!(",\"geo\":{{{}}}", parts.join(",")));
    }
    if let Some(a) = &g.asn {
        js0n_str_unquoted(&mut b, a.as_bytes(), true);
        let a = String::from_utf8_lossy(&b);
        out.push_str(&format!(",\"as\":{{\"number\":{},\"full\":\"AS{} {a}\",\"organization\":{{\"name\":\"{a}\"}}}}", g.as_num, g.as_num));
    }
}

fn str_array(v: &[String]) -> String {
    v.iter().map(|s| serde_json::to_string(s).unwrap()).collect::<Vec<_>>().join(",")
}

/// `user`, `http.host`/`http.uri` and `vni` as `db.rs` writes them (CNT fields: `<name>Cnt`).
fn extra_fields(o: &mut String, x: &super::FlowExtra) {
    if !x.users.is_empty() {
        o.push_str(&format!("\"userCnt\":{},\"user\":[{}],", x.users.len(), str_array(&x.users)));
    }
    if !x.vni.is_empty() {
        let v: Vec<String> = x.vni.iter().map(|v| v.to_string()).collect();
        o.push_str(&format!("\"vniCnt\":{},\"vni\":[{}],", v.len(), v.join(",")));
    }
    if !x.hosts.is_empty() || !x.uris.is_empty() {
        let mut h = Vec::new();
        if !x.hosts.is_empty() {
            h.push(format!("\"hostCnt\":{},\"host\":[{}]", x.hosts.len(), str_array(&x.hosts)));
        }
        if !x.uris.is_empty() {
            h.push(format!("\"uriCnt\":{},\"uri\":[{}]", x.uris.len(), str_array(&x.uris)));
        }
        o.push_str(&format!("\"http\":{{{}}},", h.join(",")));
    }
}

/// The `flow.*` fields (`flowExtraFields`): exporter, domain and the decoders' values, CNT arrays like
/// `db.rs` writes IpGHash/IntGHash/StrHash fields (IPs with `<base>GEO`/`ASN`/`RIR` when known).
fn flow_fields(o: &mut String, r: &FlowRecord) {
    let mut x = FlowFields::default();
    x.ip(ff::EXPORTER, r.exporter);
    x.int(ff::DOMAIN, r.domain as u64);
    if let Some(f) = &r.ff {
        x.merge(f, false);
    }
    let g = geo();
    let mut parts = Vec::new();
    for (i, d) in FF.iter().enumerate() {
        let vals: Vec<&FfVal> = x.get(i).collect();
        if vals.is_empty() {
            continue;
        }
        let leaf = &d.db["flow.".len()..];
        let items: Vec<String> = vals
            .iter()
            .map(|v| match v {
                FfVal::Ip(a) => format!("\"{}\"", ip_str(a)),
                FfVal::Int(n) => n.to_string(),
                FfVal::Str(s) => serde_json::to_string(s).unwrap(),
            })
            .collect();
        parts.push(format!("\"{leaf}Cnt\":{},\"{leaf}\":[{}]", items.len(), items.join(",")));
        if d.kind == FfKind::Ip {
            let geos: Vec<GeoInfo> = vals.iter().map(|v| if let FfVal::Ip(a) = v { g.lookup(a) } else { GeoInfo::default() }).collect();
            let base = &leaf[..leaf.len() - 2];
            let arr = |f: &dyn Fn(&GeoInfo) -> Option<String>| -> Option<String> {
                let v: Vec<Option<String>> = geos.iter().map(f).collect();
                if v.iter().all(|x| x.is_none()) {
                    return None;
                }
                Some(v.into_iter().map(|x| serde_json::to_string(&x.unwrap_or_else(|| "---".into())).unwrap()).collect::<Vec<_>>().join(","))
            };
            if let Some(a) = arr(&|g| g.country.clone()) {
                parts.push(format!("\"{base}GEO\":[{a}]"));
            }
            if let Some(a) = arr(&|g| g.asn.as_ref().map(|n| format!("AS{} {n}", g.as_num))) {
                parts.push(format!("\"{base}ASN\":[{a}]"));
            }
            if let Some(a) = arr(&|g| g.rir.clone()) {
                parts.push(format!("\"{base}RIR\":[{a}]"));
            }
        }
    }
    if !parts.is_empty() {
        o.push_str(&format!("\"flow\":{{{}}},", parts.join(",")));
    }
}

fn mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// community_id v1 for a flow (TCP/UDP/SCTP and ICMP like `arkime_db_community_id*`).
pub fn community_id(r: &FlowRecord) -> Option<String> {
    let v6 = !is_v4(&r.src);
    let addr = |a: &[u8; 16]| -> Vec<u8> { if v6 { a.to_vec() } else { a[12..].to_vec() } };
    let (a1, a2) = (addr(&r.src), addr(&r.dst));
    let (mut p1, mut p2) = (r.sport, r.dport);
    match r.proto {
        6 | 17 | 132 => {}
        1 | 58 => {
            let (t, c) = r.icmp?;
            p1 = t as u16;
            p2 = c as u16;
            // one-way ICMP types map to their counterpart (as in the spec / Arkime)
            if r.proto == 1 {
                const MAP: [u8; 19] = [8, 255, 255, 255, 255, 255, 255, 255, 0, 10, 9, 255, 255, 14, 13, 16, 15, 18, 17];
                if (p1 as usize) < MAP.len() && MAP[p1 as usize] != 255 {
                    p2 = MAP[p1 as usize] as u16;
                }
            } else {
                const MAP: [u8; 19] = [129, 128, 131, 130, 255, 134, 133, 136, 135, 255, 255, 140, 139, 255, 255, 255, 145, 144, 255];
                if p1 >= 128 && ((p1 - 128) as usize) < MAP.len() && MAP[(p1 - 128) as usize] != 255 {
                    p2 = MAP[(p1 - 128) as usize] as u16;
                }
            }
        }
        _ => return None,
    }
    let fwd = (a1.as_slice(), p1) <= (a2.as_slice(), p2);
    let mut h = Sha1::new();
    h.update([0u8, 0]);
    if fwd {
        h.update(&a1);
        h.update(&a2);
        h.update([r.proto, 0]);
        h.update(p1.to_be_bytes());
        h.update(p2.to_be_bytes());
    } else {
        h.update(&a2);
        h.update(&a1);
        h.update([r.proto, 0]);
        h.update(p2.to_be_bytes());
        h.update(p1.to_be_bytes());
    }
    Some(format!("1:{}", base64::engine::general_purpose::STANDARD.encode(h.finalize())))
}

impl DocBuilder {
    pub fn new(cfg: Arc<Config>, opt: FlowOptions) -> DocBuilder {
        DocBuilder { cfg, opt, fixed_timestamp: None }
    }

    pub fn tags(&self, r: &FlowRecord) -> Vec<String> {
        let mut t: Vec<String> = r.kind.map(|k| k.tags().iter().map(|s| s.to_string()).collect()).unwrap_or_default();
        if self.opt.exporter_tag && r.exporter != [0; 16] {
            t.push(format!("exporter-{}", ip_str(&r.exporter)));
        }
        if r.sampling > 1 {
            t.push("sampled".into());
        }
        for x in &self.opt.extra_tags {
            if !t.contains(x) {
                t.push(x.clone());
            }
        }
        t
    }

    /// Deterministic document id: same flow record (exporter, 5-tuple, times) => same id, so
    /// re-ingesting a file or a duplicated export datagram yields an ES `create` conflict, not a copy.
    pub fn id(&self, suffix: &str, r: &FlowRecord) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"ark-ingest/flow/v1");
        h.update(&(self.cfg.node_name.len() as u32).to_le_bytes());
        h.update(self.cfg.node_name.as_bytes());
        h.update(&[r.kind.map(|k| k as u8).unwrap_or(255)]);
        h.update(&r.exporter);
        h.update(&r.domain.to_le_bytes());
        h.update(&r.src);
        h.update(&r.dst);
        h.update(&r.sport.to_le_bytes());
        h.update(&r.dport.to_le_bytes());
        h.update(&[r.proto]);
        h.update(&r.first_ms.to_le_bytes());
        h.update(&r.last_ms.to_le_bytes());
        h.update(&r.packets.to_le_bytes());
        h.update(&r.bytes.to_le_bytes());
        let e = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h.finalize().as_bytes());
        format!("{suffix}-{}", &e[..24])
    }

    pub fn build(&self, r: &FlowRecord) -> Doc {
        let first = r.first_ms.max(0) as u64;
        let last = (r.last_ms.max(0) as u64).max(first);
        let suffix = index_suffix(&self.cfg, (last / 1000) as i64);
        let mut o = String::with_capacity(1024);
        o.push('{');
        o.push_str(&format!(
            "\"packetRange\":{{\"gte\":{first},\"lte\":{last}}},\"firstPacket\":{first},\"lastPacket\":{last},\"length\":{},\"ipProtocol\":{},",
            last - first,
            r.proto
        ));
        if r.proto == 6 {
            let f0 = r.tcp_flags;
            let f1 = r.rev_tcp_flags;
            let b = |f: u8, m: u8| (f & m != 0) as u32;
            // NetFlow carries the OR of the flags per direction: 1 = seen in that direction, 0 = not seen.
            // A SYN from the initiator counts as syn, a SYN from the responder as syn-ack.
            let syn = b(f0, 0x02);
            let synack = b(f1, 0x02);
            o.push_str(&format!(
                "\"tcpflags\":{{\"syn\":{syn},\"syn-ack\":{synack},\"ack\":{},\"psh\":{},\"fin\":{},\"rst\":{},\"urg\":{},\"ece\":{},\"cwr\":{},\"ae\":0,\"srcZero\":0,\"dstZero\":0}},",
                b(f0, 0x10) + b(f1, 0x10),
                b(f0, 0x08) + b(f1, 0x08),
                b(f0, 0x01) + b(f1, 0x01),
                b(f0, 0x04) + b(f1, 0x04),
                b(f0, 0x20) + b(f1, 0x20),
                b(f0, 0x40) + b(f1, 0x40),
                b(f0, 0x80) + b(f1, 0x80),
            ));
        }
        let now = self
            .fixed_timestamp
            .unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0));
        o.push_str(&format!("\"@timestamp\":{now},"));
        let g = geo();
        for (name, ip, port, bytes, pkts, m) in
            [("source", &r.src, r.sport, r.bytes, r.packets, r.src_mac), ("destination", &r.dst, r.dport, r.rev_bytes, r.rev_packets, r.dst_mac)]
        {
            o.push_str(&format!("\"{name}\":{{\"ip\":\"{}\",\"port\":{port},\"bytes\":{bytes},\"packets\":{pkts}", ip_str(ip)));
            geo_obj(&mut o, &g.lookup(ip));
            if let Some(m) = m {
                o.push_str(&format!(",\"mac-cnt\":1,\"mac\":[\"{}\"]", mac(&m)));
            }
            o.push_str("},");
        }
        for (name, ip) in [("srcRIR", &r.src), ("dstRIR", &r.dst)] {
            if let Some(rir) = g.lookup(ip).rir {
                o.push_str(&format!("\"{name}\":\"{rir}\","));
            }
        }
        o.push_str(&format!("\"network\":{{\"packets\":{},\"bytes\":{}", r.packets + r.rev_packets, r.bytes + r.rev_bytes));
        if let Some(c) = community_id(r) {
            o.push_str(&format!(",\"community_id\":\"{c}\""));
        }
        if let Some(v) = r.vlan {
            o.push_str(&format!(",\"vlan\":{{\"id-cnt\":1,\"id\":[{v}]}}"));
        }
        o.push_str("},");
        o.push_str(&format!("\"segmentCnt\":1,\"node\":\"{}\",\"packetPos\":[],", self.cfg.node_name));
        if self.cfg.enable_packet_len {
            o.push_str("\"packetLen\":[],");
        }
        o.push_str("\"fileId\":[],");
        if let Some((t, c)) = r.icmp {
            o.push_str(&format!("\"icmp\":{{\"type\":[{t}],\"code\":[{c}]}},"));
        }
        o.push_str(&format!("\"protocolCnt\":1,\"protocol\":[\"{}\"],", proto_name(r.proto)));
        if let Some(x) = &r.extra {
            extra_fields(&mut o, x);
        }
        if self.opt.extra_fields {
            flow_fields(&mut o, r);
        }
        let tags = self.tags(r);
        let tj: Vec<String> = tags.iter().map(|t| serde_json::to_string(t).unwrap()).collect();
        o.push_str(&format!("\"tagsCnt\":{},\"tags\":[{}]", tags.len(), tj.join(",")));
        o.push('}');
        Doc { index: format!("{}{}", self.cfg.sessions_index, suffix), id: Some(self.id(&suffix, r)), body: o.into_bytes() }
    }
}
