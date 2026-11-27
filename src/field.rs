//! Field registry (capture/field.c `arkime_field_define`) and per-session field values.

use std::collections::HashMap;
use std::sync::OnceLock;

use indexmap::{IndexMap, IndexSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    Int,
    IntArray,
    IntArrayUnique,
    IntHash,
    IntGHash,
    Str,
    StrArray,
    StrHash,
    StrGHash,
    Ip,
    IpGHash,
    Float,
    FloatArray,
    FloatGHash,
    Object,
}

pub mod flags {
    pub const CNT: u32 = 0x0001;
    pub const SCORE: u32 = 0x0002;
    pub const LINKED_SESSIONS: u32 = 0x0004;
    pub const FORCE_UTF8: u32 = 0x0008;
    pub const NODB: u32 = 0x0010;
    pub const FAKE: u32 = 0x0020;
    pub const DISABLED: u32 = 0x0040;
    pub const NOSAVE: u32 = 0x0080;
    pub const ECS_CNT: u32 = 0x0100;
    pub const IPPRE: u32 = 0x0200;
    pub const DIFF_FROM_LAST: u32 = 0x0400;
    /// ark-ingest only (never written anywhere): single-value instances of this field are shared
    /// between sessions (per-thread interner) instead of being allocated per session. Use for
    /// low-cardinality values (MACs, OUIs, TTLs, protocol names, method/version strings).
    pub const INTERN: u32 = 0x0001_0000;
}

/// Index of a field in the registry. `FieldId::NONE` (e.g. returned for fake fields) is ignored by all add functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FieldId(pub i32);

impl Default for FieldId {
    fn default() -> Self {
        FieldId::NONE
    }
}

impl FieldId {
    pub const NONE: FieldId = FieldId(-1);
    #[inline]
    pub fn idx(self) -> Option<usize> {
        if self.0 >= 0 { Some(self.0 as usize) } else { None }
    }
}

/// Serializer for OBJECT fields (dns, cert, ...). Implementations append the JSON object (including braces).
/// Objects are spillable when the type derives serde and is registered with `crate::spill::register_object::<T>()`.
pub trait FieldObject: std::any::Any + Send {
    /// Equality/dedup key (Arkime's object hash+cmp).
    fn key(&self) -> Vec<u8>;
    /// Append the JSON representation of this object.
    fn save(&self, out: &mut Vec<u8>);
    /// Like `save` but with the session's (save-time) first packet second, for objects whose JSON
    /// depends on the session (cert `remainingDays`). Defaults to `save`.
    /// Downcast hook for parser-registered internal getters (certs' `cert.alt`).
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
    fn save_session(&self, out: &mut Vec<u8>, _first_packet_sec: i64) {
        self.save(out)
    }
    /// Arkime's object hash function value. Objects are emitted in Arkime's 13-bucket hash order
    /// (bucket `hash % 13` ascending, then hash descending, then insertion). Default 0 keeps insertion order.
    fn hash32(&self) -> u32 {
        0
    }
    /// Downcast hook so a parser can update an object it added earlier.
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
}

#[derive(Clone, Debug)]
pub struct FieldInfo {
    pub expression: String,
    pub db_full: String,
    /// dbField with the group prefix removed (what is printed inside the group object).
    pub db_field: String,
    /// The part of the db name before the first '.', if any.
    pub db_group: Option<String>,
    pub group: String,
    pub kind: String,
    pub ftype: FieldType,
    pub flags: u32,
    pub pos: i32,
    pub friendly: String,
    pub help: String,
    /// Optional `category`, `transform`, `aliases` (field-doc extras, from define_text).
    pub extras: Vec<(String, String)>,
}

/// A field document that already exists in `<prefix>fields` (loaded at startup, db.c arkime_db_load_fields).
#[derive(Clone, Debug, Default)]
pub struct ExistingField {
    pub expression: String,
    pub kind: String,
    pub disabled: bool,
    pub friendly: Option<String>,
    pub category: Option<String>,
    pub transform: Option<String>,
    pub aliases: Option<String>,
}

static PRELOADED: OnceLock<HashMap<String, ExistingField>> = OnceLock::new();

/// Install the field docs loaded from ES, keyed by db field (fieldECS wins over dbField2), before
/// the registry is built. Fields found here keep their `disabled` setting (field.c arkime_field_define_json).
pub fn set_preloaded(m: HashMap<String, ExistingField>) {
    let _ = PRELOADED.set(m);
}

pub fn preloaded() -> Option<&'static HashMap<String, ExistingField>> {
    PRELOADED.get()
}

#[derive(Default, Clone)]
pub struct FieldRegistry {
    pub infos: Vec<FieldInfo>,
    by_db: HashMap<String, usize>,
    by_exp: HashMap<String, usize>,
    /// Positions sorted by db_full (strcmp), the JSON emission order.
    pub sorted: Vec<usize>,
    /// Position -> index in `sorted`.
    pub rank: Vec<u32>,
    pub protocol: FieldId,
    pub tags: FieldId,
    pub user: FieldId,
    /// Source field position -> key of its `*Tokens` copy (e.g. "hostTokens"), from the FAKE
    /// `...Tokens` field definitions (Arkime 7 field.c). Emitted only by sessions stores without ES's
    /// copy_to + wordSplit analyzer (ClickHouse, `Config::doc_tokens`).
    pub tokens: HashMap<usize, String>,
    /// Internal (getter / `.cnt`) positions allocated after Arkime's 22 core getters, counted down from
    /// ARKIME_FIELDS_MAX like `config.minInternalField`: `<exp>.cnt` of every CNT define call and parser
    /// getters (`arkime_field_by_exp_add_internal`), in registration order. Only used to give scripts the
    /// same `field_get` numbers as Arkime.
    internals_used: i32,
    internal_by_exp: HashMap<String, i32>,
    internal_by_pos: HashMap<i32, String>,
    /// Field groups whose `.cnt` internals Arkime never allocates (fields of a disabled `.so`, e.g. arp).
    pub no_count_groups: Vec<String>,
    /// FAKE field definitions (viewer-only docs, no slot): their field docs are registered in the
    /// Arkime 7 profile (dev7 capture writes them, Arkime 6's come from the field table).
    pub fakes: Vec<FieldInfo>,
}

/// ARKIME_FIELDS_MAX minus the core getters registered by field.c (`ip.src` .. `dst.ip:port`).
const FIRST_PARSER_INTERNAL: i32 = 1024 - 22 - 1;

impl FieldRegistry {
    pub fn new() -> Self {
        FieldRegistry { protocol: FieldId::NONE, tags: FieldId::NONE, user: FieldId::NONE, ..Default::default() }
    }

    /// `ARKIME_THREAD_DECRNEW(config.minInternalField)` for `exp` (first registration of a name wins lookups).
    fn alloc_internal(&mut self, exp: &str) -> i32 {
        let pos = FIRST_PARSER_INTERNAL - self.internals_used;
        self.internals_used += 1;
        self.internal_by_exp.entry(exp.to_string()).or_insert(pos);
        self.internal_by_pos.insert(pos, exp.to_string());
        pos
    }

    /// `arkime_field_by_exp_add_internal` (parser getters such as `dns.host`, `cert.alt`): Arkime's position.
    pub fn add_internal_pos(&mut self, exp: &str) -> i32 {
        self.alloc_internal(exp)
    }

    /// `arkime_field_by_exp_add_special(alias, pos)`.
    pub fn add_internal_alias(&mut self, alias: &str, pos: i32) {
        self.internal_by_exp.entry(alias.to_string()).or_insert(pos);
    }

    /// Arkime position of an internal expression (`dns.host`, `<field>.cnt`), if registered.
    pub fn internal_pos(&self, exp: &str) -> Option<i32> {
        self.internal_by_exp.get(exp).copied()
    }

    /// Expression of the internal at `pos`.
    pub fn internal_exp(&self, pos: i32) -> Option<&str> {
        self.internal_by_pos.get(&pos).map(|s| s.as_str())
    }

    /// field.c: a non-fake CNT/ECS_CNT define allocates `<exp>.cnt` unless the count field is known from ES.
    fn count_internal(&mut self, expression: &str, db: &str, flags: u32) {
        if flags & flags::NODB != 0 || expression == "protocols" {
            return; // protocols.cnt: allocated by corefields::define_post_parsers (session.c order)
        }
        if let Some(info) = self.by_db.get(db).map(|&i| &self.infos[i])
            && self.no_count_groups.contains(&info.group)
        {
            return;
        }
        let db2 = if flags & flags::CNT != 0 {
            format!("{db}Cnt")
        } else if flags & flags::ECS_CNT != 0 {
            format!("{db}-cnt")
        } else {
            return;
        };
        if preloaded().is_some_and(|m| m.contains_key(&db2)) {
            return;
        }
        self.alloc_internal(&format!("{expression}.cnt"));
    }

    fn valid_name(name: &str) -> bool {
        !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'@'))
    }

    /// `arkime_field_define`. Returns `FieldId::NONE` for FAKE fields (they only exist in the viewer).
    #[allow(clippy::too_many_arguments)]
    pub fn define(
        &mut self,
        group: &str,
        kind: &str,
        expression: &str,
        friendly: &str,
        db: &str,
        help: &str,
        ftype: FieldType,
        flags: u32,
    ) -> FieldId {
        self.define_ex(group, kind, expression, friendly, db, help, ftype, flags, Vec::new())
    }

    /// `define` with field-doc extras (`category`, `transform`, `aliases`).
    #[allow(clippy::too_many_arguments)]
    pub fn define_ex(
        &mut self,
        group: &str,
        kind: &str,
        expression: &str,
        friendly: &str,
        db: &str,
        help: &str,
        ftype: FieldType,
        mut flags: u32,
        extras: Vec<(String, String)>,
    ) -> FieldId {
        if let Some(e) = preloaded().and_then(|m| m.get(db)) {
            if e.disabled {
                flags |= flags::DISABLED;
            } else {
                flags &= !flags::DISABLED;
            }
        }
        if !Self::valid_name(expression) || !Self::valid_name(db) {
            eprintln!("ERROR - Ignoring field '{expression}' db '{db}'");
            return FieldId::NONE;
        }
        if flags & flags::FAKE != 0 {
            if !self.fakes.iter().any(|f| f.expression == expression) {
                let (db_group, db_field) = match db.find('.') {
                    Some(d) => (Some(db[..d].to_string()), db[d + 1..].to_string()),
                    None => (None, db.to_string()),
                };
                self.fakes.push(FieldInfo {
                    expression: expression.to_string(),
                    db_full: db.to_string(),
                    db_field,
                    db_group,
                    group: group.to_string(),
                    kind: kind.to_string(),
                    ftype,
                    flags,
                    pos: -1,
                    friendly: friendly.to_string(),
                    help: help.to_string(),
                    extras: extras.clone(),
                });
            }
            // Fake fields are only advertised to the viewer; an existing real field keeps its slot.
            if let Some(&i) = self.by_db.get(db) {
                return FieldId(self.infos[i].pos);
            }
            // A fake `*Tokens` field is the analyzed copy of its (earlier defined) source field.
            if let Some(src) = db.strip_suffix("Tokens")
                && let Some(&i) = self.by_db.get(src)
            {
                let key = db.rsplit('.').next().unwrap_or(db);
                self.tokens.insert(self.infos[i].pos as usize, key.to_string());
            }
            return FieldId::NONE;
        }
        if let Some(&i) = self.by_db.get(db) {
            // Once storage is assigned the type/flags can't change.
            let f = self.infos[i].flags;
            self.count_internal(expression, db, f);
            return FieldId(self.infos[i].pos);
        }
        let (db_group, db_field) = match db.find('.') {
            Some(d) => (Some(db[..d].to_string()), db[d + 1..].to_string()),
            None => (None, db.to_string()),
        };
        let pos = self.infos.len();
        assert!(pos < u16::MAX as usize, "too many fields");
        self.infos.push(FieldInfo {
            expression: expression.to_string(),
            db_full: db.to_string(),
            db_field,
            db_group,
            group: group.to_string(),
            kind: kind.to_string(),
            ftype,
            flags,
            pos: pos as i32,
            friendly: friendly.to_string(),
            help: help.to_string(),
            extras,
        });
        self.by_db.insert(db.to_string(), pos);
        self.by_exp.insert(expression.to_string(), pos);
        self.count_internal(expression, db, flags);
        FieldId(pos as i32)
    }

    /// `arkime_field_define_text` style definition (`kind:...;db:...;count:true;...`).
    pub fn define_text(&mut self, field: Option<&str>, text: &str) -> FieldId {
        let mut field = field.map(|s| s.to_string());
        let (mut kind, mut db, mut group) = (None, None, None);
        let (mut friendly, mut help) = (None, None);
        let mut extras = Vec::new();
        let (mut count, mut nolinked, mut noutf8, mut fake) = (false, false, false, false);
        for e in text.split(';') {
            let Some((k, v)) = e.split_once(':') else { continue };
            match k {
                "field" => field = Some(v.to_string()),
                "kind" => kind = Some(v.to_string()),
                "group" => group = Some(v.to_string()),
                "count" => count = v == "true",
                "nolinked" => nolinked = v == "true",
                "noutf8" => noutf8 = v == "true",
                "fake" | "viewerOnly" => fake = v == "true",
                "db" => db = Some(v.to_string()),
                "friendly" | "friendlyName" => friendly = Some(v.to_string()),
                "help" => help = Some(v.to_string()),
                "category" | "transform" | "aliases" => extras.push((k.to_string(), v.to_string())),
                _ => {}
            }
        }
        let Some(field) = field else { return FieldId::NONE };
        let Some(db) = db else { return self.by_exp(&field) };
        let Some(kind) = kind else { return FieldId::NONE };
        let group = group.unwrap_or_else(|| match field.find('.') {
            Some(d) => field[..d].to_string(),
            None => "general".into(),
        });
        let ftype = match kind.as_str() {
            "integer" | "seconds" => FieldType::IntGHash,
            "ip" => FieldType::IpGHash,
            "float" => FieldType::FloatGHash,
            _ => FieldType::StrHash,
        };
        let mut f = 0;
        if count {
            f |= flags::CNT;
        }
        if !nolinked {
            f |= flags::LINKED_SESSIONS;
        }
        if !noutf8 && ftype == FieldType::StrHash {
            f |= flags::FORCE_UTF8;
        }
        if fake {
            f |= flags::FAKE;
        }
        if kind == "ip" && !extras.iter().any(|(k, _)| k == "category") {
            extras.insert(0, ("category".to_string(), "ip".to_string()));
        }
        let friendly = friendly.unwrap_or_else(|| field.clone());
        let help = help.unwrap_or_else(|| field.clone());
        self.define_ex(&group, &kind, &field, &friendly, &db, &help, ftype, f, extras)
    }

    pub fn by_exp(&self, exp: &str) -> FieldId {
        self.by_exp.get(exp).map(|&i| FieldId(i as i32)).unwrap_or(FieldId::NONE)
    }

    pub fn by_db(&self, db: &str) -> FieldId {
        self.by_db.get(db).map(|&i| FieldId(i as i32)).unwrap_or(FieldId::NONE)
    }

    pub fn info(&self, id: FieldId) -> Option<&FieldInfo> {
        id.idx().and_then(|i| self.infos.get(i))
    }

    pub fn finalize(&mut self) {
        let mut v: Vec<usize> = (0..self.infos.len()).collect();
        v.sort_by(|a, b| self.infos[*a].db_full.as_bytes().cmp(self.infos[*b].db_full.as_bytes()));
        let mut rank = vec![0u32; v.len()];
        for (r, &p) in v.iter().enumerate() {
            rank[p] = r as u32;
        }
        self.sorted = v;
        self.rank = rank;
    }
}

static REGISTRY: std::sync::atomic::AtomicPtr<FieldRegistry> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static RUNTIME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Snapshots replaced by [`define_runtime`]. They are never freed (`&'static` references may still point
/// into them); keeping the pointers here makes the retention explicit and keeps them reachable, so leak
/// checkers (LeakSanitizer in the fuzz targets) do not report them. Bounded by [`RUNTIME_FIELDS_MAX`].
static RETIRED: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

/// Install the frozen registry. The first install wins (registries are deterministic per config).
pub fn install(reg: FieldRegistry) {
    let p = Box::into_raw(Box::new(reg));
    if REGISTRY.compare_exchange(std::ptr::null_mut(), p, std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Acquire).is_err() {
        // SAFETY: p was just created by Box::into_raw and never shared.
        drop(unsafe { Box::from_raw(p) });
    }
}

#[inline]
pub fn registry() -> &'static FieldRegistry {
    try_registry().expect("field registry not installed")
}

pub fn try_registry() -> Option<&'static FieldRegistry> {
    let p = REGISTRY.load(std::sync::atomic::Ordering::Acquire);
    // SAFETY: registries are leaked (never freed) once installed, so the pointer stays valid forever.
    if p.is_null() { None } else { Some(unsafe { &*p }) }
}

type NewFieldHook = Box<dyn Fn(&FieldInfo) + Send + Sync>;
static NEW_FIELD_HOOKS: std::sync::Mutex<Vec<NewFieldHook>> = std::sync::Mutex::new(Vec::new());

/// Called for every field created at runtime (WISE field definitions); ES mode registers it in `<prefix>fields`.
pub fn on_new_field(f: NewFieldHook) {
    NEW_FIELD_HOOKS.lock().unwrap().push(f);
}

/// Define fields after the registry was installed (WISE `/fields` and `/get` replies, Arkime defines
/// them at runtime too). The registry is copy-on-write: a new snapshot is published and the old one is
/// retained (never freed, see `RETIRED`), so `&'static` references held by running code stay valid. Positions of existing fields never change.
pub fn define_runtime(f: impl FnOnce(&mut FieldRegistry) -> FieldId) -> FieldId {
    let _g = RUNTIME_LOCK.lock().unwrap();
    let Some(cur) = try_registry() else { return FieldId::NONE };
    let before = cur.infos.len();
    if before >= RUNTIME_FIELDS_MAX {
        // Arkime exits ("Max Fields is too large") once ARKIME_FIELDS_MAX fields exist; a WISE server must
        // not be able to grow the (leaked, copy-on-write) registry without bound, so new fields are refused.
        let mut probe = cur.clone();
        let id = f(&mut probe);
        if probe.infos.len() == before {
            return id; // an existing field
        }
        println!("ERROR - Max Fields is too large {before}, ignoring runtime field definition");
        return FieldId::NONE;
    }
    let mut next = cur.clone();
    let id = f(&mut next);
    if next.infos.len() == before {
        return id;
    }
    next.finalize();
    let new_infos: Vec<FieldInfo> = next.infos[before..].to_vec();
    let old = REGISTRY.swap(Box::into_raw(Box::new(next)), std::sync::atomic::Ordering::AcqRel);
    RETIRED.lock().unwrap_or_else(|e| e.into_inner()).push(old as usize);
    let hooks = NEW_FIELD_HOOKS.lock().unwrap();
    for i in &new_infos {
        for h in hooks.iter() {
            h(i);
        }
    }
    id
}

/// Arkime's ARKIME_FIELDS_MAX: no runtime definitions beyond this many fields.
pub const RUNTIME_FIELDS_MAX: usize = 1024;

/// `arkime_field_define_text` at runtime.
pub fn define_text_runtime(text: &str) -> FieldId {
    if let Some(r) = try_registry() {
        // Fast path: an existing field (no db) or an already defined one.
        let probe = r.clone_probe_text(text);
        if let Some(id) = probe {
            return id;
        }
    }
    define_runtime(|r| r.define_text(None, text))
}

impl FieldRegistry {
    /// Resolve a define_text string without defining anything: Some(id) when the field already exists
    /// (or the text can't define one), None when a definition would add a new field.
    fn clone_probe_text(&self, text: &str) -> Option<FieldId> {
        let mut field = None;
        let mut db = None;
        let mut kind = None;
        for e in text.split(';') {
            if let Some((k, v)) = e.split_once(':') {
                match k {
                    "field" => field = Some(v),
                    "db" => db = Some(v),
                    "kind" => kind = Some(v),
                    _ => {}
                }
            }
        }
        let field = field?;
        match db {
            None => Some(self.by_exp(field)),
            Some(db) => {
                if let Some(&i) = self.by_db.get(db) {
                    return Some(FieldId(self.infos[i].pos));
                }
                if kind.is_none() {
                    return Some(FieldId::NONE);
                }
                None
            }
        }
    }

    /// Field kind starts with "lo"/"up": string ops lowercase/uppercase values (field.c strKind).
    pub fn str_kind(&self, id: FieldId) -> u8 {
        match self.info(id) {
            Some(i) if i.kind.starts_with("lo") => 1,
            Some(i) if i.kind.starts_with("up") => 2,
            _ => 0,
        }
    }
}

/// Values held by a session for one field.
pub enum FieldVal {
    Int(i32),
    Str(Vec<u8>),
    Float(f32),
    Ip([u8; 16]),
    IntArray(Vec<i32>),
    StrArray(Vec<Vec<u8>>),
    /// value -> utf8 flag (`hstring->utf8`)
    StrHash(IndexMap<Vec<u8>, bool>),
    StrGHash(IndexSet<Vec<u8>>),
    IntHash(IndexSet<i32>),
    FloatArray(Vec<f32>),
    FloatGHash(IndexSet<u32>),
    IpGHash(IndexSet<[u8; 16]>),
    Object(IndexMap<Vec<u8>, Box<dyn FieldObject>>),
}

pub struct Field {
    pub json_size: u32,
    /// Registry position (`FieldId.0`) of this field.
    pub(crate) pos: u16,
    pub val: FieldVal,
}

impl Field {
    pub fn new(pos: usize, json_size: u32, val: FieldVal) -> Field {
        Field { json_size, pos: pos as u16, val }
    }

    /// Registry position of this field.
    pub fn pos(&self) -> usize {
        self.pos as usize
    }

    /// Copy of a non-object field (objects are never shared, so they are never copied).
    fn clone_value(&self) -> Field {
        let val = match &self.val {
            FieldVal::Int(x) => FieldVal::Int(*x),
            FieldVal::Str(x) => FieldVal::Str(x.clone()),
            FieldVal::Float(x) => FieldVal::Float(*x),
            FieldVal::Ip(x) => FieldVal::Ip(*x),
            FieldVal::IntArray(x) => FieldVal::IntArray(x.clone()),
            FieldVal::StrArray(x) => FieldVal::StrArray(x.clone()),
            FieldVal::StrHash(x) => FieldVal::StrHash(x.clone()),
            FieldVal::StrGHash(x) => FieldVal::StrGHash(x.clone()),
            FieldVal::IntHash(x) => FieldVal::IntHash(x.clone()),
            FieldVal::FloatArray(x) => FieldVal::FloatArray(x.clone()),
            FieldVal::FloatGHash(x) => FieldVal::FloatGHash(x.clone()),
            FieldVal::IpGHash(x) => FieldVal::IpGHash(x.clone()),
            FieldVal::Object(_) => unreachable!("object fields are never shared"),
        };
        Field { json_size: self.json_size, pos: self.pos, val }
    }

    pub fn count(&self) -> usize {
        match &self.val {
            FieldVal::Int(_) | FieldVal::Str(_) | FieldVal::Ip(_) | FieldVal::Float(_) => 1,
            FieldVal::IntArray(v) => v.len(),
            FieldVal::StrArray(v) => v.len(),
            FieldVal::StrHash(v) => v.len(),
            FieldVal::StrGHash(v) => v.len(),
            FieldVal::IntHash(v) => v.len(),
            FieldVal::FloatArray(v) => v.len(),
            FieldVal::FloatGHash(v) => v.len(),
            FieldVal::IpGHash(v) => v.len(),
            FieldVal::Object(v) => v.len(),
        }
    }
}

/// Max bytes stored per string element (field.c ARKIME_FIELD_MAX_ELEMENT_SIZE).
pub const MAX_ELEMENT_SIZE: usize = 16384;
/// When a field's estimated JSON grows beyond this the session is mid-saved at the next packet.
pub const FIELD_MAX_JSON_SIZE: u32 = 20000;

/// Copy of a C string of at most `len` bytes: stops at the first NUL (g_strndup).
pub fn c_strndup(s: &[u8]) -> Vec<u8> {
    match memchr::memchr(0, s) {
        Some(n) => s[..n].to_vec(),
        None => s.to_vec(),
    }
}

// ------------------------------------------------------------------------------------------------
// Per-session sparse field storage (PLAN §4.6.2): only fields that have values take space, values of
// INTERN fields are shared copy-on-write between sessions.

/// A shared, copy-on-write field. Shared instances only ever hold non-object values (objects are
/// never interned), and are immutable while shared; that is what makes the Send/Sync impls sound.
#[derive(Clone)]
pub struct FieldRc(std::sync::Arc<Field>);

// SAFETY: see the type documentation. A `FieldRc` holding an `Object` value always has a reference
// count of 1 and is owned by exactly one session, which is used by one thread at a time.
unsafe impl Send for FieldRc {}
// SAFETY: as above; shared (count > 1) instances contain only plain data.
unsafe impl Sync for FieldRc {}

// Field is not Send/Sync (it may hold a boxed FieldObject); FieldRc's unsafe impls above are the
// justification for putting it in an Arc.
#[allow(clippy::arc_with_non_send_sync)]
impl FieldRc {
    pub fn new(f: Field) -> FieldRc {
        FieldRc(std::sync::Arc::new(f))
    }
    /// Mutable access; copies a shared value first.
    pub fn make_mut(&mut self) -> &mut Field {
        if std::sync::Arc::get_mut(&mut self.0).is_none() {
            let c = self.0.clone_value();
            self.0 = std::sync::Arc::new(c);
        }
        std::sync::Arc::get_mut(&mut self.0).expect("unique")
    }
    pub fn is_shared(&self) -> bool {
        std::sync::Arc::strong_count(&self.0) > 1
    }
}

impl std::ops::Deref for FieldRc {
    type Target = Field;
    fn deref(&self) -> &Field {
        &self.0
    }
}

/// The fields of one session: entries sorted by registry position, exactly sized.
#[derive(Default)]
pub struct Fields(Box<[FieldRc]>);

impl Fields {
    pub fn new() -> Fields {
        Fields(Box::new([]))
    }
    /// Number of fields that have values.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[inline]
    fn find(&self, pos: usize) -> Result<usize, usize> {
        self.0.binary_search_by_key(&(pos as u16), |f| f.pos)
    }
    /// Values of the field at registry position `pos`.
    #[inline]
    pub fn get(&self, pos: usize) -> Option<&Field> {
        self.find(pos).ok().map(|i| &*self.0[i])
    }
    /// Mutable values of the field at `pos` (copies a shared value first).
    pub fn get_mut(&mut self, pos: usize) -> Option<&mut Field> {
        let i = self.find(pos).ok()?;
        Some(self.0[i].make_mut())
    }
    pub fn contains(&self, pos: usize) -> bool {
        self.find(pos).is_ok()
    }
    /// Insert (or replace) a field.
    pub fn insert(&mut self, f: FieldRc) {
        match self.find(f.pos()) {
            Ok(i) => self.0[i] = f,
            Err(i) => {
                let mut v = std::mem::take(&mut self.0).into_vec();
                v.reserve_exact(1);
                v.insert(i, f);
                self.0 = v.into_boxed_slice();
            }
        }
    }
    /// Remove the field at `pos` (`arkime_field_free_one`).
    pub fn remove(&mut self, pos: usize) -> Option<FieldRc> {
        let i = self.find(pos).ok()?;
        let mut v = std::mem::take(&mut self.0).into_vec();
        let f = v.remove(i);
        self.0 = v.into_boxed_slice();
        Some(f)
    }
    /// Keep only the fields for which `keep` returns true.
    pub fn retain(&mut self, mut keep: impl FnMut(&Field) -> bool) {
        if self.0.iter().all(|f| keep(f)) {
            return;
        }
        let v: Vec<FieldRc> = std::mem::take(&mut self.0).into_vec().into_iter().filter(|f| keep(f)).collect();
        self.0 = v.into_boxed_slice();
    }
    /// Fields in registry position order.
    pub fn iter(&self) -> impl Iterator<Item = &Field> {
        self.0.iter().map(|f| &**f)
    }
    /// Shared (interned) entries.
    pub fn shared_count(&self) -> usize {
        self.0.iter().filter(|f| f.is_shared()).count()
    }
}

/// Per-thread interner of single-value fields.
struct Interner {
    map: std::collections::HashMap<Box<[u8]>, FieldRc>,
    full: bool,
}

const INTERN_CAP: usize = 1 << 14;
/// Longest value that is interned.
pub const INTERN_MAX_VALUE: usize = 48;

thread_local! {
    static INTERNER: std::cell::RefCell<Interner> = std::cell::RefCell::new(Interner { map: std::collections::HashMap::new(), full: false });
}

/// Interning key of a one-value field: position, JSON size, value kind, utf8 flag, value bytes.
pub(crate) struct InternKey {
    buf: [u8; 8 + INTERN_MAX_VALUE],
    len: usize,
}

impl InternKey {
    pub(crate) fn new(pos: usize, json_size: u32, kind: u8, flag: u8, value: &[u8]) -> Option<InternKey> {
        if value.len() > INTERN_MAX_VALUE {
            return None;
        }
        let mut buf = [0u8; 8 + INTERN_MAX_VALUE];
        buf[..2].copy_from_slice(&(pos as u16).to_le_bytes());
        buf[2..6].copy_from_slice(&json_size.to_le_bytes());
        buf[6] = kind;
        buf[7] = flag;
        buf[8..8 + value.len()].copy_from_slice(value);
        Some(InternKey { buf, len: 8 + value.len() })
    }
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Look up an interned field, or build it with `make` and intern it (when there is room).
pub(crate) fn intern(key: &InternKey, make: impl FnOnce() -> Field) -> FieldRc {
    let mut make = Some(make);
    INTERNER
        .try_with(|cell| {
            let mut it = cell.borrow_mut();
            if let Some(f) = it.map.get(key.bytes()) {
                return f.clone();
            }
            let f = FieldRc::new(make.take().expect("once")());
            if it.map.len() >= INTERN_CAP {
                if it.full {
                    return f;
                }
                // drop values no session uses any more
                it.map.retain(|_, v| std::sync::Arc::strong_count(&v.0) > 1);
                if it.map.len() >= INTERN_CAP / 2 {
                    // mostly live high-cardinality values: stop interning new ones until the next sweep
                    it.full = true;
                    return f;
                }
            }
            it.map.insert(key.bytes().into(), f.clone());
            f
        })
        .unwrap_or_else(|_| FieldRc::new(make.take().expect("once")()))
}

/// Periodic maintenance: release interned values no session uses (call from the owning thread).
pub fn intern_sweep() {
    let _ = INTERNER.try_with(|cell| {
        let mut it = cell.borrow_mut();
        it.map.retain(|_, v| std::sync::Arc::strong_count(&v.0) > 1);
        it.full = false;
    });
}

/// Number of interned values on this thread.
pub fn interned() -> usize {
    INTERNER.try_with(|c| c.borrow().map.len()).unwrap_or(0)
}

/// Re-share a restored single-value field of an INTERN field (same key as when it was first added).
pub(crate) fn reintern(f: Field) -> FieldRc {
    let Some(info) = try_registry().and_then(|r| r.infos.get(f.pos())) else { return FieldRc::new(f) };
    if info.flags & flags::INTERN == 0 || f.count() != 1 {
        return FieldRc::new(f);
    }
    let (kind, flag, val): (FieldType, u8, Vec<u8>) = match &f.val {
        FieldVal::Str(v) => (FieldType::Str, 0, v.clone()),
        FieldVal::StrArray(a) => (FieldType::StrArray, 0, a[0].clone()),
        FieldVal::StrHash(m) => {
            let (k, u) = m.first().expect("one");
            (FieldType::StrHash, *u as u8, k.clone())
        }
        FieldVal::StrGHash(m) => (FieldType::StrGHash, 0, m[0].clone()),
        FieldVal::Int(i) => (FieldType::Int, 0, i.to_le_bytes().to_vec()),
        FieldVal::IntArray(a) => (info.ftype, 0, a[0].to_le_bytes().to_vec()),
        FieldVal::IntHash(s) => (info.ftype, 0, s[0].to_le_bytes().to_vec()),
        FieldVal::Float(x) => (FieldType::Float, 0, x.to_bits().to_le_bytes().to_vec()),
        FieldVal::FloatArray(a) => (FieldType::FloatArray, 0, a[0].to_bits().to_le_bytes().to_vec()),
        FieldVal::FloatGHash(s) => (FieldType::FloatGHash, 0, s[0].to_le_bytes().to_vec()),
        FieldVal::Ip(a) => (FieldType::Ip, 0, a.to_vec()),
        FieldVal::IpGHash(s) => (FieldType::IpGHash, 0, s[0].to_vec()),
        FieldVal::Object(_) => return FieldRc::new(f),
    };
    if kind != info.ftype {
        return FieldRc::new(f);
    }
    match InternKey::new(f.pos(), f.json_size, kind as u8, flag, &val) {
        Some(k) => intern(&k, || f),
        None => FieldRc::new(f),
    }
}
