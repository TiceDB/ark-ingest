//! GeoIP (MaxMind country/city + ASN), RIR (IANA ipv4-address-space.csv) and OUI lookups (db.c).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use maxminddb::{PathElement, Reader};

/// The databases are memory-mapped: their pages are clean page cache the kernel can drop under
/// memory pressure (a 60 MB City database read into the heap would be an unspillable floor).
type Db = Reader<maxminddb::Mmap>;

/// Open a MaxMind database by mapping it.
fn open_db(path: &str) -> Result<Db, maxminddb::MaxMindDbError> {
    // SAFETY: the database file is not modified while we run (same contract as Arkime's mmap use).
    unsafe { Reader::open_mmap(path) }
}

pub struct GeoDb {
    country: Option<Db>,
    country_is_city: bool,
    asn: Option<Db>,
    rirs: Vec<Option<String>>,
    /// bitlen -> (prefix bits -> vendor), longest prefix first
    oui: Vec<(u32, HashMap<u64, String>)>,
}

#[derive(Default, Debug, Clone)]
pub struct GeoInfo {
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub as_num: u32,
    pub rir: Option<String>,
}

static GEO: OnceLock<GeoDb> = OnceLock::new();

pub fn install(db: GeoDb) {
    let _ = GEO.set(db);
}

pub fn geo() -> &'static GeoDb {
    GEO.get_or_init(GeoDb::empty)
}

fn load_rir(path: &str) -> Result<Vec<Option<String>>, String> {
    let data = std::fs::read(path).map_err(|e| format!("Couldn't open RIR from {path}: {e}"))?;
    let mut rirs: Vec<Option<String>> = vec![None; 256];
    for line in data.split(|&c| c == b'\n') {
        let mut cnt = 0;
        let mut quote = false;
        let mut start = 0usize;
        let mut num: i64 = 0;
        for (i, &c) in line.iter().enumerate() {
            if c == b'"' {
                quote = !quote;
                continue;
            }
            if quote || c != b',' {
                continue;
            }
            let field = &line[start..i];
            if cnt == 0 {
                num = atoi(field);
                if !(0..=255).contains(&num) {
                    break;
                }
            } else if !field.is_empty() && cnt == 3 {
                let s = String::from_utf8_lossy(field);
                let parts: Vec<&str> = s.split('.').collect();
                if parts.len() >= 2 && !parts[1].is_empty() {
                    rirs[num as usize] = Some(parts[1].to_ascii_uppercase());
                }
                break;
            }
            cnt += 1;
            start = i + 1;
        }
    }
    Ok(rirs)
}

fn atoi(s: &[u8]) -> i64 {
    let mut i = 0;
    while i < s.len() && (s[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut n: i64 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        n = n.saturating_mul(10).saturating_add((s[i] - b'0') as i64);
        i += 1;
    }
    if neg { -n } else { n }
}

fn hexval(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

fn load_oui(path: &str) -> Result<Vec<(u32, HashMap<u64, String>)>, String> {
    let data = std::fs::read(path).map_err(|e| format!("Couldn't open OUI from {path}: {e}"))?;
    let mut by_len: HashMap<u32, HashMap<u64, String>> = HashMap::new();
    for raw in data.split(|&c| c == b'\n') {
        let mut line = raw.to_vec();
        if let Some(h) = line.iter().position(|&c| c == b'#') {
            line.truncate(h);
        }
        if line.len() + 1 < 4 {
            // C counts the newline in strlen
            if line.len() < 3 {
                continue;
            }
        }
        while line.last().is_some_and(|c| c.is_ascii_whitespace() || *c == 0x0b) {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&[u8]> = line.split(|&c| c == b'\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let s: &[u8] = if parts.len() > 2 {
            if !parts[2].is_empty() {
                parts[2]
            } else if parts.len() > 3 {
                parts[3]
            } else {
                continue;
            }
        } else {
            parts[1]
        };
        let mut hex = Vec::new();
        let mut bitlen = 24u32;
        let p0 = parts[0];
        for (i, &c) in p0.iter().enumerate() {
            if c == b':' || c == b'-' || c == b'.' {
                continue;
            }
            if c == b'/' {
                bitlen = atoi(&p0[i + 1..]).clamp(0, 48) as u32;
                break;
            }
            hex.push(c);
        }
        let mut buf = [0u8; 8];
        let mut j = 0;
        let mut i = 0;
        while i < hex.len() && j < 8 {
            let hi = hexval(hex[i]);
            let lo = if i + 1 < hex.len() { hexval(hex[i + 1]) } else { 0 };
            buf[j] = (hi << 4) | lo;
            i += 2;
            j += 1;
        }
        let mut v: u64 = 0;
        for b in buf.iter().take(6) {
            v = (v << 8) | *b as u64;
        }
        let key = mask48(v, bitlen);
        by_len.entry(bitlen).or_default().insert(key, String::from_utf8_lossy(s).into_owned());
    }
    let mut v: Vec<(u32, HashMap<u64, String>)> = by_len.into_iter().collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(v)
}

fn mask48(v: u64, bitlen: u32) -> u64 {
    if bitlen == 0 {
        0
    } else if bitlen >= 48 {
        v & 0xffff_ffff_ffff
    } else {
        v & (0xffff_ffff_ffffu64 << (48 - bitlen)) & 0xffff_ffff_ffff
    }
}

impl GeoDb {
    pub fn empty() -> GeoDb {
        GeoDb { country: None, country_is_city: false, asn: None, rirs: vec![None; 256], oui: Vec::new() }
    }

    pub fn load(country: &[String], asn: &[String], rir: Option<&str>, oui: Option<&str>) -> Result<GeoDb, String> {
        let mut db = GeoDb::empty();
        if let Some(c) = country.first() {
            let r = open_db(c).map_err(|e| format!("Couldn't initialize Country file {c} error {e}"))?;
            db.country_is_city = r.metadata().database_type.contains("City");
            db.country = Some(r);
        }
        if let Some(a) = asn.first() {
            db.asn = Some(open_db(a).map_err(|e| format!("Couldn't initialize ASN file {a} error {e}"))?);
        }
        if let Some(r) = rir {
            db.rirs = load_rir(r)?;
        }
        if let Some(o) = oui {
            db.oui = load_oui(o)?;
        }
        Ok(db)
    }

    /// `arkime_db_geo_lookup6`
    pub fn lookup(&self, addr: &[u8; 16]) -> GeoInfo {
        self.lookup_with(addr, GeoInfo::default())
    }

    /// `arkime_db_geo_lookup6` starting from `[override-ips]` values: only missing parts are looked up.
    pub fn lookup_with(&self, addr: &[u8; 16], mut g: GeoInfo) -> GeoInfo {
        let ip: IpAddr = if addr[..10] == [0; 10] && addr[10] == 0xff && addr[11] == 0xff {
            if g.rir.is_none() {
                g.rir = self.rirs[addr[12] as usize].clone();
            }
            IpAddr::V4(Ipv4Addr::new(addr[12], addr[13], addr[14], addr[15]))
        } else {
            IpAddr::V6(Ipv6Addr::from(*addr))
        };
        if (g.country.is_none() || (self.country_is_city && (g.city.is_none() || g.region.is_none())))
            && let Some(r) = &self.country
            && let Ok(res) = r.lookup(ip)
            && res.has_data()
        {
            if g.country.is_none() {
                g.country = res.decode_path::<String>(&[PathElement::Key("country"), PathElement::Key("iso_code")]).ok().flatten();
            }
            if self.country_is_city {
                if g.region.is_none() {
                    g.region = res
                        .decode_path::<String>(&[PathElement::Key("subdivisions"), PathElement::Index(0), PathElement::Key("iso_code")])
                        .ok()
                        .flatten();
                }
                if g.city.is_none() {
                    g.city = res
                        .decode_path::<String>(&[PathElement::Key("city"), PathElement::Key("names"), PathElement::Key("en")])
                        .ok()
                        .flatten();
                }
            }
        }
        if g.asn.is_none()
            && let Some(r) = &self.asn
            && let Ok(res) = r.lookup(ip)
            && res.has_data()
        {
            let org = res.decode_path::<String>(&[PathElement::Key("autonomous_system_organization")]).ok().flatten();
            let num = res.decode_path::<u32>(&[PathElement::Key("autonomous_system_number")]).ok().flatten();
            if let (Some(o), Some(n)) = (org, num) {
                g.asn = Some(o);
                g.as_num = n;
            }
        }
        g
    }

    /// `arkime_db_oui_lookup`: longest prefix match on the 48 bit MAC.
    pub fn oui(&self, mac: &[u8]) -> Option<&str> {
        if mac.len() < 6 {
            return None;
        }
        let mut v: u64 = 0;
        for b in &mac[..6] {
            v = (v << 8) | *b as u64;
        }
        for (bitlen, map) in &self.oui {
            if let Some(s) = map.get(&mask48(v, *bitlen)) {
                return Some(s.as_str());
            }
        }
        None
    }
}
