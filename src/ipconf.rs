//! `[override-ips]` / `overrideIpsFiles` (config.c + db.c `arkime_db_geo_lookup6`) and `[packet-drop-ips]` /
//! `packetDropIpsFiles` (config.c + packet.c `ipTree4/6`), plus the global extraOps (`--op`) and
//! `filenameOps` (readers.c: field ops chosen by a regex on the input file name).

use std::sync::{Arc, OnceLock, RwLock};

use crate::config::{Config, KeyFile};
use crate::fieldops::{self, FieldOps};
use crate::geo::{GeoInfo, geo};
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
                let ok = a.starts_with("AS")
                    && a[2..].find(' ').is_some_and(|sp| sp > 0 && a[2..2 + sp].bytes().all(|c| c.is_ascii_digit()) && a.len() > 2 + sp + 1);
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
            } else if let Some((f, val)) = v.split_once(':')
                && let Some(t) = fieldops::resolve(f)
            {
                ii.ops.get_or_insert_with(|| FieldOps::new(true)).add(t, val.as_bytes());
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

// ------------------------------------------------------------------------------------- filenameOps

/// One `filenameOps` entry: `FieldExpr=regex%value`, value expanded with the regex's groups.
struct FilenameOp {
    re: pcre2::bytes::Regex,
    expand: String,
    target: fieldops::Target,
}

static FILENAME_OPS: OnceLock<Vec<FilenameOp>> = OnceLock::new();

/// Ops of each input file of a stream (by file index), applied to sessions created by that file's packets;
/// shared by an engine and its shards.
pub type FileOps = Arc<RwLock<Vec<Option<Arc<FieldOps>>>>>;

/// readers.c `arkime_readers_start`: compile `filenameOps` (after the fields are installed).
pub fn init_filename_ops(cfg: &Config) -> Result<(), String> {
    if FILENAME_OPS.get().is_some() {
        return Ok(());
    }
    let mut v = Vec::new();
    for (i, e) in cfg.raw.str_list("filenameOps", Some("")).unwrap_or_default().iter().enumerate() {
        if i >= 256 {
            return Err("Too many filenameOps, max is 256".into());
        }
        let Some((exp, rest)) = e.split_once('=') else {
            return Err(format!("Must be FieldExpr=regex%value, missing equal '{e}'"));
        };
        let Some((re, val)) = rest.split_once('%') else {
            return Err(format!("Must be FieldExpr=regex%value, missing percent '{e}'"));
        };
        if re.is_empty() {
            return Err(format!("Must be FieldExpr=regex%value, empty regex for '{e}'"));
        }
        if val.is_empty() {
            return Err(format!("Must be FieldExpr=regex%value, empty value for '{e}'"));
        }
        let target = fieldops::resolve(exp).ok_or_else(|| format!("Must be FieldExpr=regex%value, Unknown field expression '{exp}'"))?;
        let re = glib_regex(re)?;
        v.push(FilenameOp { re, expand: val.to_string(), target });
    }
    let _ = FILENAME_OPS.set(v);
    Ok(())
}

/// glib regex for `filenameOps`: PCRE2 compiled like `g_regex_new(re, 0, 0)` (UTF + UCP), so look-around and
/// back-references work as upstream.
pub(crate) fn glib_regex(re: &str) -> Result<pcre2::bytes::Regex, String> {
    pcre2::bytes::RegexBuilder::new().utf(true).ucp(true).build(re).map_err(|err| format!("Couldn't compile regex '{re}': {err}"))
}

/// One piece of a parsed glib replacement string (gregex.c `InterpolationData`).
enum Repl {
    Str(String),
    Char(char),
    Num(usize),
    Name(String),
    Case(u8),
}
const CASE_NONE: u8 = 1;
const CASE_UPPER: u8 = 2;
const CASE_LOWER: u8 = 4;
const CASE_UPPER_SINGLE: u8 = 8;
const CASE_LOWER_SINGLE: u8 = 16;

/// gregex.c `split_replacement` / `expand_escape`; `None` = the replacement has an error (no op added).
fn split_replacement(t: &[u8]) -> Option<Vec<Repl>> {
    let mut v = Vec::new();
    let mut lit = Vec::new();
    let mut p = 0;
    let push_char = |out: &mut Vec<u8>, x: u32| {
        // g_unichar_to_utf8; a NUL ends the C string
        if let Some(c) = char::from_u32(x).filter(|&c| c != '\0') {
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
    };
    let at = |i: usize| t.get(i).copied().unwrap_or(0);
    while p < t.len() {
        if t[p] != b'\\' {
            lit.push(t[p]);
            p += 1;
            continue;
        }
        if !lit.is_empty() {
            v.push(Repl::Str(String::from_utf8_lossy(&std::mem::take(&mut lit)).into_owned()));
        }
        p += 1;
        let c = at(p);
        match c {
            b't' | b'n' | b'v' | b'r' | b'f' | b'a' | b'b' | b'\\' => {
                p += 1;
                v.push(Repl::Char(match c {
                    b't' => '\t',
                    b'n' => '\n',
                    b'v' => '\x0b',
                    b'r' => '\r',
                    b'f' => '\x0c',
                    b'a' => '\x07',
                    b'b' => '\x08',
                    _ => '\\',
                }));
            }
            b'x' => {
                p += 1;
                let mut x: u32 = 0;
                let hex = |b: u8| (b as char).to_digit(16);
                if at(p) == b'{' {
                    p += 1;
                    loop {
                        x = x.wrapping_mul(16).wrapping_add(hex(at(p))?);
                        p += 1;
                        if at(p) == b'}' {
                            break;
                        }
                    }
                    p += 1;
                } else {
                    for _ in 0..2 {
                        x = x * 16 + hex(at(p))?;
                        p += 1;
                    }
                }
                let mut o = Vec::new();
                push_char(&mut o, x);
                v.push(Repl::Str(String::from_utf8(o).unwrap()));
            }
            b'l' | b'u' | b'L' | b'U' | b'E' => {
                p += 1;
                v.push(Repl::Case(match c {
                    b'l' => CASE_LOWER_SINGLE,
                    b'u' => CASE_UPPER_SINGLE,
                    b'L' => CASE_LOWER,
                    b'U' => CASE_UPPER,
                    _ => CASE_NONE,
                }));
            }
            b'g' => {
                p += 1;
                if at(p) != b'<' {
                    return None;
                }
                let q = p + 1;
                let e = q + t.get(q..)?.iter().position(|&b| b == b'>')?;
                if e == q {
                    return None;
                }
                let name = &t[q..e];
                if name[0].is_ascii_digit() {
                    let mut x: usize = 0;
                    for &b in name {
                        x = x.wrapping_mul(10).wrapping_add((b as char).to_digit(10)? as usize);
                    }
                    v.push(Repl::Num(x));
                } else {
                    if !name.iter().all(u8::is_ascii_alphanumeric) {
                        return None;
                    }
                    v.push(Repl::Name(String::from_utf8_lossy(name).into_owned()));
                }
                p = e + 1;
            }
            b'0'..=b'9' => {
                let mut base = 0;
                if c == b'0' && at(p + 1).is_ascii_digit() {
                    base = 8;
                    p += 1;
                }
                let (mut x, mut d, mut i) = (0u32, 0usize, 0);
                while i < 3 {
                    let ch = at(p);
                    if !ch.is_ascii_digit() {
                        break;
                    }
                    let h = (ch - b'0') as u32;
                    if h > 7 {
                        if base == 8 {
                            break;
                        }
                        base = 10;
                    }
                    if i == 2 && base == 10 {
                        break;
                    }
                    x = x * 8 + h;
                    d = d * 10 + h as usize;
                    p += 1;
                    i += 1;
                }
                if base == 8 || i == 3 {
                    let mut o = Vec::new();
                    push_char(&mut o, x);
                    v.push(Repl::Str(String::from_utf8(o).unwrap()));
                } else {
                    v.push(Repl::Num(d));
                }
            }
            _ => return None, // stray final `\` or unknown escape sequence
        }
    }
    if !lit.is_empty() {
        v.push(Repl::Str(String::from_utf8_lossy(&lit).into_owned()));
    }
    Some(v)
}

/// gregex.c `string_append` with a pending case change.
fn append_case(out: &mut String, text: &str, cc: u8) -> u8 {
    let mut chars = text.chars();
    let Some(first) = chars.clone().next() else { return cc };
    let mut res = cc;
    if cc & (CASE_UPPER_SINGLE | CASE_LOWER_SINGLE) != 0 {
        let mut m = if cc & CASE_UPPER_SINGLE != 0 { first.to_uppercase().collect::<Vec<_>>() } else { first.to_lowercase().collect() };
        if m.len() != 1 {
            m = vec![first]; // g_unichar_toupper/tolower map one char to one char
        }
        out.push(m[0]);
        chars.next();
        res = 0;
    }
    let rest = chars.as_str();
    if res & CASE_LOWER != 0 {
        out.push_str(&rest.to_lowercase());
    } else if res & CASE_UPPER != 0 {
        out.push_str(&rest.to_uppercase());
    } else {
        out.push_str(rest);
    }
    res
}

/// `g_match_info_expand_references` (gregex.c `interpolate_replacement`): `\0`-`\99`, octal `\0nn`/`\nnn`,
/// `\g<n>`, `\g<name>`, `\xHH`, `\x{H..}`, `\t\n\v\r\f\a\b\\`, case changes `\l\u\L\U\E`.
/// `None` when the replacement text has a parse error (glib returns NULL and Arkime adds no op).
fn expand(caps: &pcre2::bytes::Captures<'_>, tmpl: &str) -> Option<String> {
    let parts = split_replacement(tmpl.as_bytes())?;
    let mut out = String::new();
    let mut cc = CASE_NONE;
    for part in &parts {
        match part {
            Repl::Str(s) => cc = append_case(&mut out, s, cc),
            Repl::Char(c) => {
                out.push(*c);
                if cc & (CASE_UPPER_SINGLE | CASE_LOWER_SINGLE) != 0 {
                    cc = CASE_NONE;
                }
            }
            Repl::Num(n) => {
                if let Some(m) = caps.get(*n) {
                    cc = append_case(&mut out, &String::from_utf8_lossy(m.as_bytes()), cc);
                }
            }
            Repl::Name(n) => {
                if let Some(m) = caps.name(n) {
                    cc = append_case(&mut out, &String::from_utf8_lossy(m.as_bytes()), cc);
                }
            }
            Repl::Case(c) => cc = *c,
        }
    }
    Some(out)
}

/// Input file `idx` of a stream is `path` (matched as its real path, like reader-libpcap-file.c).
pub fn set_input_file(t: &FileOps, idx: u32, path: &str) {
    let Some(ops) = FILENAME_OPS.get().filter(|v| !v.is_empty()) else { return };
    let name = std::fs::canonicalize(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| path.to_string());
    let mut fo = FieldOps::new(true);
    for op in ops {
        match op.re.captures(name.as_bytes()) {
            Ok(Some(c)) => match expand(&c, &op.expand) {
                Some(x) => fo.add(op.target, x.as_bytes()),
                None => println!("Error expanding '{name}' with '{}'", op.expand),
            },
            Ok(None) => {}
            Err(e) => println!("Error matching filenameOps regex on '{name}': {e}"),
        }
    }
    let mut t = t.write().unwrap();
    if t.len() <= idx as usize {
        t.resize(idx as usize + 1, None);
    }
    t[idx as usize] = (!fo.is_empty()).then(|| Arc::new(fo));
}

/// Any `filenameOps` configured.
#[inline]
pub fn has_filename_ops() -> bool {
    FILENAME_OPS.get().is_some_and(|v| !v.is_empty())
}

/// Run the filename ops of the file whose packet created `s` (packet.c, new session).
#[inline]
pub fn run_filename_ops(s: &mut Session, t: &FileOps, file_idx: u32) {
    if FILENAME_OPS.get().is_none_or(|v| v.is_empty()) {
        return;
    }
    let ops = t.read().unwrap().get(file_idx as usize).cloned().flatten();
    if let Some(o) = ops {
        o.run(s);
    }
}

#[cfg(test)]
mod tests {
    fn x(re: &str, s: &str, t: &str) -> Option<String> {
        let re = super::glib_regex(re).unwrap();
        let c = re.captures(s.as_bytes()).unwrap().unwrap();
        super::expand(&c, t)
    }

    /// Expected values from glib 2.84 `g_match_info_expand_references`.
    #[test]
    fn expand_references() {
        assert_eq!(x("/gre-(.*)\\.pcap", "/x/pcap/gre-sample.pcap", "gretest-\\1").as_deref(), Some("gretest-sample"));
        assert_eq!(x("/gre-(.*)\\.pcap", "/x/pcap/gre-sample.pcap", "\\0|\\g<1>|\\\\|\\5").as_deref(), Some("/gre-sample.pcap|sample|\\|"));
        assert_eq!(x("^\\w+$", "é", "x\\0").as_deref(), Some("xé"));
        assert_eq!(x("(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)", "abcdefghijk", "\\10|\\11|\\1\\2").as_deref(), Some("j|k|ab"));
        assert_eq!(x("a(b)", "ab", "\\q"), None);
        assert_eq!(x("a(b)", "ab", "\\x41\\x{42}\\u\\1\\Uxy\\Ez\\l\\0").as_deref(), Some("ABBXYzab"));
        assert_eq!(x("(a)", "a", "\\00\\012").as_deref(), Some("\n"));
        assert_eq!(x("(a)", "a", "x\\"), None);
        assert_eq!(x("(?<a_b>x)", "x", "\\g<a_b>"), None);
        assert_eq!(x("(a)", "a", "\\e"), None);
        assert_eq!(x("(a)", "a", "\\123\\189|\\g<>"), None);
        assert_eq!(x("(?<n>a)", "a", "\\g<n>\\g<0>\\g<9>").as_deref(), Some("aa"));
        assert_eq!(x("(?<=/)gre-(\\w+)(?=\\.pcap)", "/x/gre-sample.pcap", "\\U\\0").as_deref(), Some("GRE-SAMPLE"));
        assert_eq!(x("(a)\\1", "aa", "y\\L\\0Z").as_deref(), Some("yaaz"));
        assert_eq!(x("(a)", "a", "\\123\\189").as_deref(), Some("S9"));
    }
}
