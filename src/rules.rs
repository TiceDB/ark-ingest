//! Rules files (capture/rules.c): YAML `rules:` with `when` = sessionSetup, afterClassify, fieldSet,
//! beforeMiddleSave, beforeFinalSave, beforeBothSave and `everyPacket`; matching by `bpf` or `fields`
//! (exact, `,startsWith/head`, `,endsWith/tail`, `,contains`, integer ranges, CIDR, `ipv4`/`ipv6`, `!field`
//! negation, `<field>.cnt`); `ops` are field ops. Also `dontSaveBPFs` / `minPacketsSaveBPFs`.
//!
//! Deviation: Arkime parses `everyPacket` rules but never runs them; here they run for every packet of a
//! session (BPF on the raw packet, ops on the packet's session).
//!
//! Reload (config.c `arkime_config_monitor_files`): the rules files are polled every `rulesReloadSeconds`
//! (default 10 like Arkime, 0 = off); a file whose mtime advanced and whose size stayed the same for one
//! more poll triggers a reload of all of them. The new rule set replaces the old one atomically for later
//! lookups (old sets are kept alive, like Arkime's free-later). A reload that fails to parse keeps the old
//! rules with an error (Arkime exits).

use std::collections::{HashMap, HashSet};
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::bpf;
use crate::config::Config;
use crate::field::{self, FieldId, FieldType, FieldVal};
use crate::fieldops::{self, FieldOps, IType, Internal, Special, Target};
use crate::iptrie::IpTrie;
use crate::session::Session;

pub const EVERY_PACKET: usize = 0;
pub const SESSION_SETUP: usize = 1;
pub const AFTER_CLASSIFY: usize = 2;
pub const FIELD_SET: usize = 3;
pub const BEFORE_SAVE: usize = 4;

const SAVE_MIDDLE: u8 = 1;
const SAVE_FINAL: u8 = 2;

const MATCH_HEAD: u8 = 1;
const MATCH_TAIL: u8 = 2;
const MATCH_CONTAINS: u8 = 3;

// ---- tiny YAML tree with the same shape as rules.c YamlNode_t --------------------------

#[derive(Debug)]
enum YVal {
    Scalar(String),
    /// a scalar inside a sequence (the text is the key)
    SeqItem,
    Children(Vec<YNode>),
}

#[derive(Debug)]
struct YNode {
    key: String,
    val: YVal,
}

impl YNode {
    fn get(&self, path: &str) -> Option<&YNode> {
        let mut node = self;
        for part in path.split(':') {
            let YVal::Children(c) = &node.val else { return None };
            node = c.iter().find(|n| n.key == part)?;
        }
        Some(node)
    }
    fn value(&self, path: &str) -> Option<&str> {
        match &self.get(path)?.val {
            YVal::Scalar(s) => Some(s),
            _ => None,
        }
    }
    fn values(&self, path: &str) -> Option<&Vec<YNode>> {
        match &self.get(path)?.val {
            YVal::Children(c) => Some(c),
            _ => None,
        }
    }
}

/// Parse with libyaml's event API (unsafe-libyaml is a Rust translation of libyaml), mirroring
/// `arkime_rules_parser_parse_yaml` (duplicate keys allowed, `${var}` values read from the config).
fn parse_yaml(filename: &str, data: &[u8], cfg: &Config) -> Result<Option<YNode>, String> {
    use unsafe_libyaml::*;
    struct Frame {
        node: YNode,
        seq: bool,
        key: Option<String>,
    }
    let subst = |v: String| -> Result<String, String> {
        if v.len() >= 3 && v.starts_with("${") && v.ends_with('}') {
            let k = &v[2..v.len() - 1];
            return cfg.raw.str(k, None).ok_or_else(|| format!("Couldn't find config value {k}"));
        }
        Ok(v)
    };
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<YNode> = None;
    // SAFETY: standard libyaml usage; every event is deleted after use and the parser after the loop.
    unsafe {
        let mut parser = MaybeUninit::<yaml_parser_t>::uninit();
        if yaml_parser_initialize(parser.as_mut_ptr()).fail {
            return Err("yaml init failed".into());
        }
        let parser = parser.as_mut_ptr();
        yaml_parser_set_input_string(parser, data.as_ptr(), data.len() as _);
        let mut result = Ok(());
        loop {
            let mut ev = MaybeUninit::<yaml_event_t>::uninit();
            if yaml_parser_parse(parser, ev.as_mut_ptr()).fail {
                let pr = &*parser;
                let p = pr.problem;
                let msg = if p.is_null() {
                    "unknown".to_string()
                } else {
                    std::ffi::CStr::from_ptr(p as *const std::ffi::c_char).to_string_lossy().into_owned()
                };
                result = Err(format!("{filename}:{} - Parse error '{msg}'", pr.problem_mark.line));
                break;
            }
            let mut ev = ev.assume_init();
            let t = ev.type_;
            let mut done = false;
            if t == YAML_NO_EVENT || t == YAML_STREAM_END_EVENT {
                done = true;
            } else if t == YAML_SCALAR_EVENT {
                let sc = ev.data.scalar;
                let s = String::from_utf8_lossy(std::slice::from_raw_parts(sc.value, sc.length as usize)).into_owned();
                if let Some(top) = stack.last_mut() {
                    let YVal::Children(c) = &mut top.node.val else { unreachable!() };
                    if top.seq {
                        c.push(YNode { key: s, val: YVal::SeqItem });
                    } else if let Some(k) = top.key.take() {
                        match subst(s) {
                            Ok(v) => c.push(YNode { key: k, val: YVal::Scalar(v) }),
                            Err(e) => {
                                result = Err(e);
                                yaml_event_delete(&mut ev);
                                break;
                            }
                        }
                    } else {
                        top.key = Some(s);
                    }
                }
            } else if t == YAML_SEQUENCE_START_EVENT || t == YAML_MAPPING_START_EVENT {
                let seq = t == YAML_SEQUENCE_START_EVENT;
                let key = match stack.last_mut() {
                    None => "root".to_string(),
                    Some(top) => match top.key.take() {
                        Some(k) => k,
                        None => match &top.node.val {
                            YVal::Children(c) => c.len().to_string(),
                            _ => "0".into(),
                        },
                    },
                };
                stack.push(Frame { node: YNode { key, val: YVal::Children(Vec::new()) }, seq, key: None });
            } else if t == YAML_SEQUENCE_END_EVENT || t == YAML_MAPPING_END_EVENT {
                let f = stack.pop().unwrap();
                match stack.last_mut() {
                    Some(top) => {
                        if let YVal::Children(c) = &mut top.node.val {
                            c.push(f.node);
                        }
                    }
                    None => {
                        if root.is_none() {
                            root = Some(f.node);
                        }
                    }
                }
            }
            yaml_event_delete(&mut ev);
            if done {
                break;
            }
        }
        yaml_parser_delete(parser);
        result?;
    }
    Ok(root)
}

// ---- rules --------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TT {
    Int,
    Float,
    Ip,
    Str,
    Object,
}

fn ttype(t: Target) -> TT {
    match t {
        Target::Field(id) => match field::registry().info(id).map(|i| i.ftype) {
            Some(FieldType::Int | FieldType::IntArray | FieldType::IntArrayUnique | FieldType::IntHash | FieldType::IntGHash) => TT::Int,
            Some(FieldType::Float | FieldType::FloatArray | FieldType::FloatGHash) => TT::Float,
            Some(FieldType::Ip | FieldType::IpGHash) => TT::Ip,
            Some(FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash) => TT::Str,
            _ => TT::Object,
        },
        Target::Internal(i) => match i.itype() {
            IType::Ip => TT::Ip,
            IType::Int => TT::Int,
            IType::Str => TT::Str,
        },
        Target::Count(_) => TT::Int,
        Target::Special(_) => TT::Object,
    }
}

fn exp_name(t: Target) -> String {
    match t {
        Target::Field(id) => field::registry().info(id).map(|i| i.expression.clone()).unwrap_or_default(),
        Target::Internal(i) => i.name(),
        Target::Count(id) => format!("{}.cnt", field::registry().info(id).map(|i| i.expression.as_str()).unwrap_or("")),
        Target::Special(s) => format!("{s:?}"),
    }
}

#[derive(Default)]
struct Matcher {
    ints: HashSet<u32>,
    ranges: Vec<(u32, u32)>,
    floats: HashSet<u32>,
    strs: HashSet<Vec<u8>>,
    smatch: Vec<(u8, Vec<u8>)>,
    ips: IpTrie<()>,
}

enum NotSet {
    Str(HashSet<Vec<u8>>),
    Int(HashSet<u32>),
}

pub struct Rule {
    pub filename: String,
    pub name: String,
    pub bpf: Option<bpf::Filter>,
    fields: Vec<Target>,
    fields_not: Vec<Target>,
    m: HashMap<Target, Matcher>,
    not: HashMap<Target, NotSet>,
    pub ops: FieldOps,
    save_flags: u8,
    log: bool,
    pub matched: AtomicU64,
}

#[derive(Default)]
struct SetIndex {
    ints: HashMap<u32, Vec<usize>>,
    floats: HashMap<u32, Vec<usize>>,
    strs: HashMap<Vec<u8>, Vec<usize>>,
    ranges: Vec<((u32, u32), Vec<usize>)>,
    smatch: Vec<((u8, Vec<u8>), Vec<usize>)>,
    ips: IpTrie<Vec<usize>>,
}

#[derive(Default)]
pub struct Rules {
    pub by_type: [Vec<Rule>; 5],
    set_index: HashMap<Target, SetIndex>,
    /// field positions with fieldSet rules (`ruleEnabled`)
    set_enabled: Vec<bool>,
    internal_enabled: HashSet<Internal>,
}

fn push_idx<K: std::hash::Hash + Eq>(m: &mut HashMap<K, Vec<usize>>, k: K, idx: usize) {
    m.entry(k).or_default().push(idx);
}

struct Loader<'a> {
    rules: &'a mut Rules,
}

impl Loader<'_> {
    fn add_field(&mut self, rule: &mut Rule, set_idx: Option<usize>, t: Target, key: &str) -> Result<(), String> {
        let tt = ttype(t);
        match tt {
            TT::Int => {
                if !key.starts_with('-')
                    && let Some(d) = key.find('-')
                {
                    let min = fieldops::atoi(&key[..d]) as u32;
                    let max = fieldops::atoi(&key[d + 1..]) as u32;
                    if min > max {
                        return Err(format!("Min {min} > Max {max} not allowed"));
                    }
                    if max - min < 20 {
                        for v in min..=max {
                            self.add_field(rule, set_idx, t, &v.to_string())?;
                        }
                        return Ok(());
                    }
                    rule.m.entry(t).or_default().ranges.push((min, max));
                    if let Some(i) = set_idx {
                        let si = self.rules.set_index.entry(t).or_default();
                        match si.ranges.iter_mut().find(|x| x.0 == (min, max)) {
                            Some(x) => x.1.push(i),
                            None => si.ranges.push(((min, max), vec![i])),
                        }
                    }
                    return Ok(());
                }
                let n = fieldops::atoi(key) as u32;
                rule.m.entry(t).or_default().ints.insert(n);
                if let Some(i) = set_idx {
                    push_idx(&mut self.rules.set_index.entry(t).or_default().ints, n, i);
                }
            }
            TT::Float => {
                if !key.starts_with('-') && key.contains('-') {
                    return Err("Range match not supported for float fields".into());
                }
                let f = fieldops::atof(key).to_bits();
                rule.m.entry(t).or_default().floats.insert(f);
                if let Some(i) = set_idx {
                    push_idx(&mut self.rules.set_index.entry(t).or_default().floats, f, i);
                }
            }
            TT::Ip => {
                if key.contains('-') {
                    return Err("Range match not supported for ip fields".into());
                }
                let p = match key {
                    "ipv4" => "0.0.0.0/0",
                    "ipv6" => "::/0",
                    k => k,
                };
                if rule.m.entry(t).or_default().ips.entry(p, || ()).is_none() {
                    return Err(format!("Bad ip/cidr '{key}'"));
                }
                if let Some(i) = set_idx
                    && let Some(v) = self.rules.set_index.entry(t).or_default().ips.entry(p, Vec::new)
                {
                    v.push(i);
                }
            }
            TT::Str => {
                rule.m.entry(t).or_default().strs.insert(key.as_bytes().to_vec());
                if let Some(i) = set_idx {
                    push_idx(&mut self.rules.set_index.entry(t).or_default().strs, key.as_bytes().to_vec(), i);
                }
            }
            TT::Object => {}
        }
        Ok(())
    }

    fn add_field_match(&mut self, rule: &mut Rule, set_idx: Option<usize>, t: Target, mtype: u8, key: &str) -> Result<(), String> {
        if key.len() > 255 {
            return Err(format!("Match {key} is too large"));
        }
        let k = (mtype, key.as_bytes().to_vec());
        rule.m.entry(t).or_default().smatch.push(k.clone());
        if let Some(i) = set_idx {
            let si = self.rules.set_index.entry(t).or_default();
            match si.smatch.iter_mut().find(|x| x.0 == k) {
                Some(x) => x.1.push(i),
                None => si.smatch.push((k, vec![i])),
            }
        }
        Ok(())
    }

    fn load_rule(&mut self, filename: &str, parent: &YNode) -> Result<(), String> {
        let name = parent.value("name").ok_or_else(|| format!("{filename}: name required for rule"))?;
        let when = parent.value("when").ok_or_else(|| format!("{filename}: when required for rule '{name}'"))?;
        let bpf = parent.value("bpf");
        let fields = parent.values("fields");
        let expression = parent.value("expression");
        if bpf.is_none() && fields.is_none() && expression.is_none() {
            return Err(format!("{filename}: bpf, fields, or expressions required for rule '{name}'"));
        }
        if [bpf.is_some(), fields.is_some(), expression.is_some()].iter().filter(|x| **x).count() > 1 {
            return Err(format!("{filename}: Only one of bpf, fields, or expressions can be set for rule '{name}'"));
        }
        let ops = parent.values("ops").ok_or_else(|| format!("{filename}: ops required for rule '{name}'"))?;
        if expression.is_some() {
            return Err("Currently don't support expression, hopefully soon!".into());
        }
        let log = parent.value("log").is_some_and(|l| l.eq_ignore_ascii_case("true"));
        let (typ, save_flags) = match when {
            "everyPacket" => {
                if bpf.is_none() {
                    return Err(format!("{filename}: everyPacket only supports bpf"));
                }
                (EVERY_PACKET, 0)
            }
            "sessionSetup" => (SESSION_SETUP, 0),
            "afterClassify" => (AFTER_CLASSIFY, 0),
            "fieldSet" => (FIELD_SET, 0),
            "beforeMiddleSave" => (BEFORE_SAVE, SAVE_MIDDLE),
            "beforeFinalSave" => (BEFORE_SAVE, SAVE_FINAL),
            "beforeBothSave" => (BEFORE_SAVE, SAVE_MIDDLE | SAVE_FINAL),
            w => return Err(format!("{filename}: Unknown when '{w}'")),
        };
        if bpf.is_some() && typ != EVERY_PACKET && typ != SESSION_SETUP {
            return Err(format!("{filename}: {when} doesn't support bpf"));
        }
        let set_rule = typ == FIELD_SET;
        let set_idx = if set_rule { Some(self.rules.by_type[FIELD_SET].len()) } else { None };
        let mut rule = Rule {
            filename: filename.to_string(),
            name: name.to_string(),
            bpf: bpf.map(bpf::Filter::new),
            fields: Vec::new(),
            fields_not: Vec::new(),
            m: HashMap::new(),
            not: HashMap::new(),
            ops: FieldOps::new(true),
            save_flags,
            log,
            matched: AtomicU64::new(0),
        };
        if let Some(b) = &rule.bpf {
            b.check().map_err(|e| format!("Couldn't compile bpf filter {filename}: '{}' with {e}", b.expr))?;
        }
        let item_values = |node: &YNode| -> Vec<String> {
            match &node.val {
                YVal::Scalar(v) => vec![v.clone()],
                YVal::Children(c) => c.iter().map(|n| n.key.clone()).collect(),
                YVal::SeqItem => vec![],
            }
        };
        for node in fields.map(|v| v.as_slice()).unwrap_or(&[]) {
            if let Some(fname) = node.key.strip_prefix('!') {
                if set_rule {
                    return Err(format!("{filename}:'{name}' NOT rules are not supported for fieldSet rules"));
                }
                let t = fieldops::resolve(fname).ok_or_else(|| format!("{filename}:'{name}' Couldn't find field '{fname}'"))?;
                if rule.m.contains_key(&t) {
                    return Err(format!("{filename}:'{name}' Can't have both ! and normal fields: {fname}"));
                }
                if !rule.not.contains_key(&t) {
                    rule.fields_not.push(t);
                }
                let vals = item_values(node);
                let is_str = match t {
                    Target::Field(id) => match field::registry().info(id).map(|i| i.ftype) {
                        Some(FieldType::Str | FieldType::StrArray | FieldType::StrHash | FieldType::StrGHash) => true,
                        Some(FieldType::Int | FieldType::IntArray | FieldType::IntHash | FieldType::IntGHash) => false,
                        _ => return Err(format!("{filename}:'{name}' Currently only string and integer fields support NOT rules {fname}")),
                    },
                    Target::Internal(i) => match i.itype() {
                        IType::Str => true,
                        IType::Int => false,
                        IType::Ip => return Err(format!("{filename}:'{name}' Currently only string and integer fields support NOT rules {fname}")),
                    },
                    Target::Count(_) => false,
                    Target::Special(_) => {
                        return Err(format!("{filename}:'{name}' Currently only string and integer fields support NOT rules {fname}"));
                    }
                };
                let e = rule.not.entry(t).or_insert_with(|| if is_str { NotSet::Str(HashSet::new()) } else { NotSet::Int(HashSet::new()) });
                for v in vals {
                    match e {
                        NotSet::Str(h) => {
                            h.insert(v.into_bytes());
                        }
                        NotSet::Int(h) => {
                            h.insert(fieldops::atoi(&v) as u32);
                        }
                    }
                }
                continue;
            }
            let (fname, mtype) = match node.key.split_once(',') {
                Some((f, m)) => {
                    let mt = match m {
                        "tail" | "endsWith" => MATCH_TAIL,
                        "head" | "startsWith" => MATCH_HEAD,
                        "contains" => MATCH_CONTAINS,
                        _ => return Err(format!("Rule field {} doesn't support modifier {m}", node.key)),
                    };
                    (f, mt)
                }
                None => (node.key.as_str(), 0),
            };
            let t = fieldops::resolve(fname).ok_or_else(|| format!("{filename} Couldn't find field '{fname}'"))?;
            if matches!(t, Target::Special(_)) {
                return Err(format!("{filename} Couldn't find field '{fname}'"));
            }
            if rule.not.contains_key(&t) {
                return Err(format!("{filename}: Can't have both ! and normal fields: {fname}"));
            }
            let tt = ttype(t);
            if mtype != 0 && tt != TT::Str {
                return Err(format!("Rule field {fname} doesn't support modifier"));
            }
            if tt == TT::Object {
                return Err(format!("{filename}: Currently don't support any generic object fields"));
            }
            if !rule.m.contains_key(&t) {
                rule.fields.push(t);
                rule.m.insert(t, Matcher::default());
            }
            if set_rule {
                match t {
                    Target::Field(id) => {
                        if let Some(p) = id.idx() {
                            if self.rules.set_enabled.len() <= p {
                                self.rules.set_enabled.resize(p + 1, false);
                            }
                            self.rules.set_enabled[p] = true;
                        }
                    }
                    Target::Internal(i) => {
                        self.rules.internal_enabled.insert(i);
                    }
                    _ => {}
                }
            }
            for v in item_values(node) {
                if mtype != 0 {
                    self.add_field_match(&mut rule, set_idx, t, mtype, &v)?;
                } else {
                    self.add_field(&mut rule, set_idx, t, &v)?;
                }
            }
        }
        for node in ops {
            let t = fieldops::resolve(&node.key).ok_or_else(|| format!("{filename} Couldn't find field '{}'", node.key))?;
            let v = match &node.val {
                YVal::Scalar(v) => v.clone(),
                _ => return Err(format!("{filename}: op '{}' needs a value", node.key)),
            };
            rule.ops.add(t, v.as_bytes());
        }
        self.rules.by_type[typ].push(rule);
        Ok(())
    }
}

fn bpf_rules(r: &mut Rules, cfg: &Config, key: &str, special: Special) -> Result<(), String> {
    let Some(list) = cfg.raw.str_list(key, None) else { return Ok(()) };
    for b in list {
        // `:\s*(\d+)\s*$` -> value; the bpf is everything before the match
        let t = b.trim_end();
        let digits = t.len() - t.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let before = t[..t.len() - digits].trim_end();
        let (bpf, val) = if digits > 0 && before.ends_with(':') {
            (before[..before.len() - 1].to_string(), t[t.len() - digits..].to_string())
        } else {
            (b.clone(), "1".to_string())
        };
        let f = bpf::Filter::new(&bpf);
        f.check().map_err(|e| format!("Couldn't compile bpf filter {key}: '{bpf}' with {e}"))?;
        let mut ops = FieldOps::new(true);
        ops.add(Target::Special(special), val.as_bytes());
        r.by_type[SESSION_SETUP].push(Rule {
            filename: key.to_string(),
            name: String::new(),
            bpf: Some(f),
            fields: Vec::new(),
            fields_not: Vec::new(),
            m: HashMap::new(),
            not: HashMap::new(),
            ops,
            save_flags: 0,
            log: false,
            matched: AtomicU64::new(0),
        });
    }
    Ok(())
}

/// Current rule set (null until `init`). Replaced sets are leaked on purpose: lookups hand out `&'static`
/// references that may still be in use on other threads (reloads are rare).
static RULES: AtomicPtr<Rules> = AtomicPtr::new(std::ptr::null_mut());
static INIT: std::sync::Once = std::sync::Once::new();
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Number of rule sets installed so far (1 after `init`, +1 per reload).
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

fn install(r: Rules) {
    RULES.store(Box::into_raw(Box::new(r)), Ordering::Release);
    GENERATION.fetch_add(1, Ordering::AcqRel);
}

/// Parse `rulesFiles` and the BPF options into a new rule set.
fn load(cfg: &Config) -> Result<Rules, String> {
    let mut r = Rules::default();
    if let Some(files) = cfg.raw.str_list("rulesFiles", None) {
        for f in files {
            let data = std::fs::read(&f).map_err(|e| format!("cannot open rules file {f}: {e}"))?;
            let Some(root) = parse_yaml(&f, &data, cfg)? else {
                println!("WARNING - {f} has no rules");
                continue;
            };
            if root.value("version") != Some("1") {
                return Err(format!("{f}: Missing version: 1"));
            }
            let rules = root.values("rules").ok_or_else(|| format!("{f}: Missing rules"))?;
            let mut l = Loader { rules: &mut r };
            for rn in rules {
                l.load_rule(&f, rn)?;
            }
        }
    }
    bpf_rules(&mut r, cfg, "dontSaveBPFs", Special::StopPcap)?;
    bpf_rules(&mut r, cfg, "minPacketsSaveBPFs", Special::MinSave)?;
    Ok(r)
}

/// `arkime_rules_init`: load `rulesFiles` and the BPF options. Call once the field registry (incl. WISE
/// fields) is installed. Starts the reload monitor when rules files are configured.
pub fn init(cfg: &Config) -> Result<(), String> {
    let mut res = Ok(());
    INIT.call_once(|| {
        // Baseline mtimes are taken BEFORE loading (and not in the monitor thread): a file changed after this
        // point is newer than the baseline and gets reloaded, so no change between load and thread start is lost.
        let files = cfg.raw.str_list("rulesFiles", None).unwrap_or_default();
        let modify: Vec<Option<std::time::SystemTime>> = files.iter().map(|f| stat(f).map(|x| x.0)).collect();
        match load(cfg) {
            Ok(r) => {
                install(r);
                let secs = cfg.raw.int("rulesReloadSeconds", 10, 0, 86400) as u64;
                if !files.is_empty() && secs > 0 {
                    let cfg = cfg.clone();
                    let _ = std::thread::Builder::new().name("rules-reload".into()).spawn(move || monitor(cfg, files, modify, secs));
                }
            }
            Err(e) => res = Err(e),
        }
    });
    res
}

/// (mtime, size seen at the previous poll while the mtime was newer)
fn stat(f: &str) -> Option<(std::time::SystemTime, u64)> {
    let m = std::fs::metadata(f).ok()?;
    Some((m.modified().ok()?, m.len()))
}

/// `arkime_config_reload_files` for the rules files.
fn monitor(cfg: Config, files: Vec<String>, mut modify: Vec<Option<std::time::SystemTime>>, secs: u64) {
    let mut size: Vec<u64> = vec![0; files.len()];
    loop {
        std::thread::sleep(std::time::Duration::from_secs(secs));
        let mut changed = false;
        let mut now = Vec::with_capacity(files.len());
        for (i, f) in files.iter().enumerate() {
            let Some((mt, sz)) = stat(f) else {
                println!("WARNING - Couldn't stat rules file {f}");
                changed = false;
                break;
            };
            if sz <= 1 {
                // ignore tiny (truncated, being written) files
                changed = false;
                break;
            }
            now.push(mt);
            if modify[i].is_none_or(|m| mt > m) {
                if size[i] != sz {
                    // wait until the size is stable for one poll
                    size[i] = sz;
                    changed = false;
                    break;
                }
                changed = true;
            }
        }
        if !changed || now.len() != files.len() {
            continue;
        }
        match load(&cfg) {
            Ok(r) => {
                install(r);
                println!("INFO - rules reloaded from {}", files.join(", "));
            }
            Err(e) => println!("ERROR - rules reload failed, keeping the previous rules: {e}"),
        }
        for i in 0..files.len() {
            size[i] = 0;
            modify[i] = Some(now[i]);
        }
    }
}

#[inline]
fn rules() -> Option<&'static Rules> {
    let p = RULES.load(Ordering::Acquire);
    // SAFETY: installed sets are never freed
    if p.is_null() { None } else { Some(unsafe { &*p }) }
}

/// Any rules loaded at all (fast exit for the hooks).
pub fn active() -> bool {
    rules().is_some_and(|r| r.by_type.iter().any(|v| !v.is_empty()))
}

/// `config.fields[pos]->ruleEnabled` (only fields used by fieldSet rules need the hook).
#[inline]
pub fn field_set_enabled(pos: usize) -> bool {
    match rules() {
        Some(r) => r.set_enabled.get(pos).copied().unwrap_or(false),
        None => false,
    }
}

/// Value passed to `arkime_rules_run_field_set`.
pub enum SetVal<'a> {
    Int(u32),
    Float(u32),
    Ip(&'a [u8; 16]),
    Str(&'a [u8]),
}

fn str_match(m: &Matcher, key: &[u8]) -> bool {
    if m.strs.contains(key) {
        return true;
    }
    for (t, k) in &m.smatch {
        if key.len() < k.len() {
            continue;
        }
        let ok = match *t {
            MATCH_TAIL => key[key.len() - k.len()..] == k[..],
            MATCH_HEAD => key[..k.len()] == k[..],
            _ => memchr::memmem::find(key, k).is_some(),
        };
        if ok {
            return true;
        }
    }
    false
}

fn int_match(m: &Matcher, key: u32) -> bool {
    m.ints.contains(&key) || m.ranges.iter().any(|(a, b)| key >= *a && key <= *b)
}

fn ip_match(m: &Matcher, ip: &[u8; 16]) -> bool {
    m.ips.best(ip).is_some()
}

fn not_contains_any<'a>(n: &NotSet, vals: impl Iterator<Item = NVal<'a>>) -> bool {
    for v in vals {
        let hit = match (n, v) {
            (NotSet::Str(h), NVal::S(s)) => h.contains(s),
            (NotSet::Int(h), NVal::I(i)) => h.contains(&i),
            _ => false,
        };
        if hit {
            return false;
        }
    }
    true
}

enum NVal<'a> {
    S(&'a [u8]),
    I(u32),
}

/// `arkime_rules_check_rule_fields`: true when every field (and NOT field) matches.
fn check_fields(s: &Session, rule: &Rule, skip: Option<Target>) -> bool {
    // --- NOT fields
    for &t in &rule.fields_not {
        if Some(t) == skip {
            continue;
        }
        let Some(n) = rule.not.get(&t) else { continue };
        let good = match t {
            Target::Internal(i) => match i.itype() {
                IType::Str => match i.strs(s) {
                    None => true,
                    Some(v) => not_contains_any(n, v.iter().map(|x| NVal::S(x))),
                },
                IType::Int => not_contains_any(n, std::iter::once(NVal::I(i.int(s) as u32))),
                IType::Ip => true,
            },
            // count fields have no getCb in the NOT path: value NULL == 0
            Target::Count(_) => not_contains_any(n, std::iter::once(NVal::I(0))),
            Target::Field(id) => match s.field(id).map(|f| &f.val) {
                None => true,
                Some(FieldVal::StrGHash(h)) => not_contains_any(n, h.iter().map(|x| NVal::S(x))),
                Some(FieldVal::Str(x)) => not_contains_any(n, std::iter::once(NVal::S(x))),
                Some(FieldVal::StrArray(a)) => not_contains_any(n, a.iter().map(|x| NVal::S(x))),
                Some(FieldVal::StrHash(h)) => not_contains_any(n, h.keys().map(|x| NVal::S(x))),
                Some(FieldVal::Int(i)) => not_contains_any(n, std::iter::once(NVal::I(*i as u32))),
                Some(FieldVal::IntArray(a)) => {
                    // INT_ARRAY_UNIQUE is unsupported for NOT upstream (always good)
                    if field::registry().info(id).map(|i| i.ftype) == Some(FieldType::IntArrayUnique) {
                        true
                    } else {
                        not_contains_any(n, a.iter().map(|x| NVal::I(*x as u32)))
                    }
                }
                Some(FieldVal::IntHash(h)) => not_contains_any(n, h.iter().map(|x| NVal::I(*x as u32))),
                _ => true,
            },
            Target::Special(_) => true,
        };
        if !good {
            return false;
        }
    }
    // --- normal fields
    for &t in &rule.fields {
        if Some(t) == skip {
            continue;
        }
        let Some(m) = rule.m.get(&t) else { return false };
        let good = match t {
            Target::Count(id) => {
                // cntForPos == 0 is falsy upstream: such a "count" field reads as a plain internal int 0
                if id.0 == 0 {
                    int_match(m, 0)
                } else {
                    match s.field(id) {
                        None => int_match(m, 0),
                        Some(f) => match &f.val {
                            FieldVal::Object(_) => true,
                            _ => int_match(m, f.count() as u32),
                        },
                    }
                }
            }
            Target::Internal(i) => match i.itype() {
                IType::Ip => ip_match(m, &i.ip(s)),
                IType::Int => int_match(m, i.int(s) as u32),
                IType::Str => match i.strs(s) {
                    None => false,
                    Some(v) => v.iter().any(|x| str_match(m, x)),
                },
            },
            Target::Field(id) => match s.field(id).map(|f| &f.val) {
                None => false,
                Some(FieldVal::Ip(a)) => ip_match(m, a),
                Some(FieldVal::Int(i)) => int_match(m, *i as u32),
                Some(FieldVal::IntArray(a)) => a.iter().any(|x| int_match(m, *x as u32)),
                Some(FieldVal::IntHash(h)) => h.iter().any(|x| int_match(m, *x as u32)),
                Some(FieldVal::Float(f)) => m.floats.contains(&f.to_bits()),
                Some(FieldVal::FloatArray(a)) => a.iter().any(|x| m.floats.contains(&x.to_bits())),
                Some(FieldVal::FloatGHash(h)) => h.iter().any(|x| m.floats.contains(x)),
                Some(FieldVal::IpGHash(h)) => h.iter().any(|x| ip_match(m, x)),
                Some(FieldVal::StrGHash(h)) => h.iter().any(|x| str_match(m, x)),
                Some(FieldVal::Str(x)) => str_match(m, x),
                Some(FieldVal::StrArray(a)) => a.iter().any(|x| str_match(m, x)),
                Some(FieldVal::StrHash(h)) => h.keys().any(|x| str_match(m, x)),
                Some(FieldVal::Object(_)) => true,
            },
            Target::Special(_) => false,
        };
        if !good {
            return false;
        }
    }
    true
}

/// `arkime_rules_match`
fn matched(s: &mut Session, rule: &Rule) {
    if rule.log {
        println!("{} - {}:{} => {}:{} - matched", rule.name, crate::db::ip_str(&s.addr1), s.port1, crate::db::ip_str(&s.addr2), s.port2);
    }
    rule.matched.fetch_add(1, Ordering::Relaxed);
    rule.ops.run(s);
}

fn check_and_run(s: &mut Session, rule: &Rule, skip: Option<Target>) {
    if check_fields(s, rule, skip) {
        matched(s, rule);
    }
}

fn run_set_rules(s: &mut Session, r: &'static Rules, t: Target, idxs: &[usize]) {
    for &i in idxs {
        let rule = &r.by_type[FIELD_SET][i];
        if rule.fields.len() + rule.fields_not.len() == 1 {
            matched(s, rule);
        } else {
            check_and_run(s, rule, Some(t));
        }
    }
}

/// `arkime_rules_run_field_set`
pub fn run_field_set(s: &mut Session, t: Target, v: SetVal) {
    let Some(r) = rules() else { return };
    let Some(si) = r.set_index.get(&t) else { return };
    match v {
        SetVal::Ip(ip) => {
            for idxs in si.ips.all(ip) {
                run_set_rules(s, r, t, idxs);
            }
        }
        SetVal::Int(n) => {
            for ((a, b), idxs) in &si.ranges {
                if n >= *a && n <= *b {
                    run_set_rules(s, r, t, idxs);
                }
            }
            if let Some(idxs) = si.ints.get(&n) {
                run_set_rules(s, r, t, idxs);
            }
        }
        SetVal::Float(f) => {
            if let Some(idxs) = si.floats.get(&f) {
                run_set_rules(s, r, t, idxs);
            }
        }
        SetVal::Str(v) => {
            for ((mt, k), idxs) in &si.smatch {
                if v.len() < k.len() {
                    continue;
                }
                let ok = match *mt {
                    MATCH_TAIL => v[v.len() - k.len()..] == k[..],
                    MATCH_HEAD => v[..k.len()] == k[..],
                    _ => memchr::memmem::find(v, k).is_some(),
                };
                if ok {
                    run_set_rules(s, r, t, idxs);
                }
            }
            if let Some(idxs) = si.strs.get(v) {
                run_set_rules(s, r, t, idxs);
            }
        }
    }
}

/// Hook from the session field-add functions.
pub fn field_set(s: &mut Session, pos: usize, v: SetVal) {
    run_field_set(s, Target::Field(FieldId(pos as i32)), v);
}

/// `ARKIME_RULES_RUN_FIELD_SET(session, internalField, value)` for parser-registered internal fields.
pub fn internal_set(s: &mut Session, i: Internal, v: &[u8]) {
    if rules().is_some_and(|r| r.internal_enabled.contains(&i)) {
        run_field_set(s, Target::Internal(i), SetVal::Str(v));
    }
}

/// `arkime_rules_session_create`: fieldSet rules on ip.src/port.src/ip.dst/port.dst.
pub fn session_create(s: &mut Session) {
    let Some(r) = rules() else { return };
    if r.internal_enabled.is_empty() {
        return;
    }
    match s.ip_protocol {
        6 | 17 | 132 => {
            if r.internal_enabled.contains(&Internal::SrcPort) {
                run_field_set(s, Target::Internal(Internal::SrcPort), SetVal::Int(s.port1 as u32));
            }
            if r.internal_enabled.contains(&Internal::DstPort) {
                run_field_set(s, Target::Internal(Internal::DstPort), SetVal::Int(s.port2 as u32));
            }
        }
        50 | 1 | 58 => {}
        _ => return,
    }
    if r.internal_enabled.contains(&Internal::SrcIp) {
        let a = s.addr1;
        run_field_set(s, Target::Internal(Internal::SrcIp), SetVal::Ip(&a));
    }
    if r.internal_enabled.contains(&Internal::DstIp) {
        let a = s.addr2;
        run_field_set(s, Target::Internal(Internal::DstIp), SetVal::Ip(&a));
    }
}

/// `arkime_rules_run_session_setup` (first packet of each direction while `stopSaving` is unset).
pub fn run_session_setup(s: &mut Session, dlt: u32, pkt: &[u8]) {
    let Some(r) = rules() else { return };
    for rule in &r.by_type[SESSION_SETUP] {
        if !rule.fields.is_empty() || !rule.fields_not.is_empty() {
            check_and_run(s, rule, None);
        } else if let Some(b) = &rule.bpf
            && b.matches(dlt, pkt)
        {
            matched(s, rule);
        }
    }
}

/// everyPacket rules (implemented here; Arkime never runs them).
pub fn run_every_packet(s: &mut Session, dlt: u32, pkt: &[u8]) {
    let Some(r) = rules() else { return };
    for rule in &r.by_type[EVERY_PACKET] {
        if let Some(b) = &rule.bpf
            && b.matches(dlt, pkt)
        {
            matched(s, rule);
        }
    }
}

pub fn has_every_packet() -> bool {
    rules().is_some_and(|r| !r.by_type[EVERY_PACKET].is_empty())
}

pub fn has_session_setup() -> bool {
    rules().is_some_and(|r| !r.by_type[SESSION_SETUP].is_empty())
}

/// `arkime_rules_run_after_classify`
pub fn run_after_classify(s: &mut Session) {
    let Some(r) = rules() else { return };
    for rule in &r.by_type[AFTER_CLASSIFY] {
        if !rule.fields.is_empty() || !rule.fields_not.is_empty() {
            check_and_run(s, rule, None);
        }
    }
}

/// `arkime_rules_run_before_save`
pub fn run_before_save(s: &mut Session, final_: bool) {
    let Some(r) = rules() else { return };
    let f = if final_ { SAVE_FINAL } else { SAVE_MIDDLE };
    for rule in &r.by_type[BEFORE_SAVE] {
        if rule.save_flags & f == 0 {
            continue;
        }
        if !rule.fields.is_empty() || !rule.fields_not.is_empty() {
            check_and_run(s, rule, None);
        }
    }
}

/// `arkime_rules_stats` lines (file, rule, matched) for rules that matched.
pub fn stats() -> Vec<(String, String, u64)> {
    let mut v = Vec::new();
    if let Some(r) = rules() {
        for t in &r.by_type {
            for rule in t {
                let n = rule.matched.load(Ordering::Relaxed);
                if n > 0 {
                    v.push((rule.filename.clone(), rule.name.clone(), n));
                }
            }
        }
    }
    v
}

#[allow(dead_code)]
fn debug_name(t: Target) -> String {
    exp_name(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_tree_shape() {
        let cfg = Config::from_text("[default]\nrv=7\n", "test").unwrap();
        let y = b"---\nversion: 1\nrules:\n  - name: \"a\"\n    when: \"fieldSet\"\n    fields:\n      port.dst:\n        - 400-500\n      port.dst: 9\n      x: ${rv}\n    ops:\n      tags: \"t\"\n";
        let root = parse_yaml("t.yaml", y, &cfg).unwrap().unwrap();
        assert_eq!(root.value("version"), Some("1"));
        let rules = root.values("rules").unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].key, "0");
        let f = rules[0].values("fields").unwrap();
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].key, "port.dst");
        assert!(matches!(&f[0].val, YVal::Children(c) if c[0].key == "400-500"));
        assert!(matches!(&f[2].val, YVal::Scalar(v) if v == "7"));
    }
}
