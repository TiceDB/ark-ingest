//! `[override-ips]` / `overrideIpsFiles` (config.c + db.c `arkime_db_geo_lookup6`) and `[packet-drop-ips]` /
//! `packetDropIpsFiles` (config.c + packet.c `ipTree4/6`), plus the global extraOps (`--op`).

use std::sync::OnceLock;

use crate::config::{Config, KeyFile};
use crate::fieldops::{self, FieldOps};
use crate::geo::{geo, GeoInfo};
use crate::iptrie::IpTrie;
use crate::session::Session;

/// One `[override-ips]` entry (ArkimeIpInfo_t).
#[derive(Default)]
pub struct IpInfo {
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub as_num: u32,
    pub rir: Option<String>,
    pub tags: Vec<String>,
    pub ops: Option<FieldOps>,
}

struct Tables {
    overrides: IpTrie<IpInfo>,
    /// value: true = allow (`allow`), false = drop
    drops: IpTrie<bool>,
    extra_ops: FieldOps,
}

static TABLES: OnceLock<Tables> = OnceLock::new();

fn section_lists(kf: &KeyFile, section: &str) -> Vec<(String, Vec<String>)> {
    kf.section_keys(section)
        .into_iter()
        .map(|k| {
            let v = kf.get(section, &k).unwrap_or("").to_string();
            let vals = v.split(';').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
            (k, vals)
        })
        .collect()
}

fn parse_override(entries: Vec<(String, Vec<String>)>, t: &mut IpTrie<IpInfo>) -> Result<(), String> {
    for (k, values) in entries {
        let mut ii = IpInfo::default();
        for v in values {
            if let Some(a) = v.strip_prefix("asn:") {
                // ^AS\d+ .+
                let ok = a.starts_with("AS") && a[2..].find(' ').is_some_and(|sp| sp > 0 && a[2..2 + sp].bytes().all(|c| c.is_ascii_digit()) && a.len() > 2 + sp + 1);
                if !ok {
                    return Err(format!("Value for override-ips doesn't match ASN format of /^AS\\d+ .+/ '{a}'"));
                }
                let sp = a[2..].find(' ').unwrap() + 2;
                ii.as_num = fieldops::atoi(&a[2..sp]) as u32;
                ii.asn = Some(a[sp + 1..].to_string());
            } else if let Some(r) = v.strip_prefix("rir:") {
                ii.rir = Some(r.to_string());
            } else if let Some(tg) = v.strip_prefix("tag:") {
                if ii.tags.len() < 10 {
                    ii.tags.push(tg.to_string());
                }
            } else if let Some(c) = v.strip_prefix("country:") {
                ii.country = Some(c.to_string());
            } else if let Some(r) = v.strip_prefix("region:") {
                ii.region = Some(r.to_string());
            } else if let Some(c) = v.strip_prefix("city:") {
                ii.city = Some(c.to_string());
            } else if let Some((f, val)) = v.split_once(':') {
                if let Some(t) = fieldops::resolve(f) {
                    ii.ops.get_or_insert_with(|| FieldOps::new(true)).add(t, val.as_bytes());
                }
            }
        }
        match t.entry(&k, IpInfo::default) {
            Some(slot) => *slot = ii,
            None => println!("WARNING - override-ips: bad ip '{k}'"),
        }
    }
    Ok(())
}

fn parse_drops(entries: Vec<(String, Vec<String>)>, t: &mut IpTrie<bool>) -> Result<(), String> {
    for (k, values) in entries {
        let mut allow = false;
        for v in values {
            if v.starts_with("drop") {
            } else if v.starts_with("allow") {
                allow = true;
            } else {
                return Err(format!("Unknown argument to packet-drop-ips {k} {v}"));
            }
        }
        match t.entry(&k, || false) {
            Some(slot) => *slot = allow,
            None => println!("WARNING - packet-drop-ips: bad ip '{k}'"),
        }
    }
    Ok(())
}

fn load_files(cfg: &Config, key: &str, section: &str) -> Result<Vec<KeyFile>, String> {
    let mut out = Vec::new();
    for f in cfg.raw.str_list(key, None).unwrap_or_default() {
        let (path, optional) = match f.strip_prefix('-') {
            Some(p) => (p.to_string(), true),
            None => (f.clone(), false),
        };
        match std::fs::read_to_string(&path) {
            Ok(t) => out.push(KeyFile::parse(&t)),
            Err(e) if optional => {
                let _ = e;
            }
            Err(e) => return Err(format!("Couldn't load {key} file ({path}) {e} [{section}]")),
        }
    }
    Ok(out)
}

/// Load the tables (after fields are installed: override ops reference fields).
pub fn init(cfg: &Config, extra_ops: &[String]) -> Result<(), String> {
    if TABLES.get().is_some() {
        return Ok(());
    }
    let mut overrides = IpTrie::default();
    parse_override(section_lists(&cfg.raw.kf, "override-ips"), &mut overrides)?;
    for kf in load_files(cfg, "overrideIpsFiles", "override-ips")? {
        parse_override(section_lists(&kf, "override-ips"), &mut overrides)?;
    }
    let mut drops = IpTrie::default();
    parse_drops(section_lists(&cfg.raw.kf, "packet-drop-ips"), &mut drops)?;
    for kf in load_files(cfg, "packetDropIpsFiles", "packet-drop-ips")? {
        parse_drops(section_lists(&kf, "packet-drop-ips"), &mut drops)?;
    }
    let extra_ops = FieldOps::parse(extra_ops, false)?;
    let _ = TABLES.set(Tables { overrides, drops, extra_ops });
    Ok(())
}

/// packet.c: drop a packet whose source or destination best-matches a `drop` entry.
#[inline]
pub fn packet_drop(src: &[u8; 16], dst: &[u8; 16]) -> bool {
    let Some(t) = TABLES.get() else { return false };
    if t.drops.is_empty() {
        return false;
    }
    matches!(t.drops.best(src), Some(false)) || matches!(t.drops.best(dst), Some(false))
}

pub fn has_packet_drops() -> bool {
    TABLES.get().is_some_and(|t| !t.drops.is_empty())
}

/// `config.ops` (extraOps), run for every new session in `arkime_parsers_initial_tag`.
pub fn run_extra_ops(s: &mut Session) {
    if let Some(t) = TABLES.get()
        && !t.extra_ops.is_empty()
    {
        t.extra_ops.run(s);
    }
}

/// `arkime_db_geo_lookup6` with overrides: tags and ops of the matching override entry are applied to the
/// session (when given), override values win over the GeoIP/RIR databases.
pub fn geo_lookup(s: Option<&mut Session>, addr: &[u8; 16]) -> GeoInfo {
    let mut base = GeoInfo::default();
    if let Some(t) = TABLES.get()
        && let Some(ii) = t.overrides.best(addr)
    {
        if let Some(s) = s {
            for tg in &ii.tags {
                s.add_tag(tg);
            }
            if let Some(o) = &ii.ops {
                o.run(s);
            }
        }
        base.country = ii.country.clone();
        base.region = ii.region.clone();
        base.city = ii.city.clone();
        base.asn = ii.asn.clone();
        base.as_num = ii.as_num;
        base.rir = ii.rir.clone();
    }
    geo().lookup_with(addr, base)
}

pub fn has_overrides() -> bool {
    TABLES.get().is_some_and(|t| !t.overrides.is_empty())
}
