//! Classifier / parser framework (capture/parsers.c).
//!
//! See ARCHITECTURE.md for the porting guide. In short:
//! * every parser lives in `src/parsers/<name>.rs` and exposes `pub fn init(ctx: &mut ParserInit)`;
//! * it is registered with ONE line in the `register_parsers!` list at the bottom of this file;
//! * `init` defines fields (`ctx.fields.define(..)`) and classifiers (`ctx.tcp(..)`, `ctx.udp(..)`, `ctx.port(..)`);
//! * a classifier inspects the first payload of a direction and may attach a per-session
//!   `Box<dyn Parser>` with `session.register_parser(..)`, which then receives every following
//!   reassembled byte run via `Parser::parse`.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::config::Config;
use crate::field::FieldRegistry;
use crate::session::Session;

pub mod util;

/// What a parser did with the bytes it was handed (`arkime_packet_process_data` semantics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserRc {
    /// Returned 0: nothing consumed, keep calling.
    Continue,
    /// Returned n > 0 bytes "consumed": later parsers on the list are skipped when n >= len.
    Consumed(usize),
    /// ARKIME_PARSER_UNREGISTER: free and never call again for this session.
    Unregister,
}

/// Per-session protocol parser state. `which` is the direction (0 = client/src, 1 = server/dst).
/// Parser state is spillable when its type derives `serde::{Serialize, Deserialize}` and `init` calls
/// `crate::spill::register_parser::<T>()` (see ARCHITECTURE.md "Spillable parser state").
pub trait Parser: std::any::Any + Send {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc;
    /// Called before every save (`final == false` for mid-saves).
    fn save(&mut self, _s: &mut Session, _final: bool) {}
    /// Called when the parser is unregistered or the session is freed.
    fn free(&mut self, _s: &mut Session) {}
}

/// A parser asking (from inside its `parse`) to be replaced in its own slot (`arkime_parsers_replace`),
/// or with `None` to be unregistered while still reporting consumed bytes.
pub type ParserReplace = Option<(&'static str, Box<dyn Parser>)>;

pub struct ParserSlot {
    pub name: &'static str,
    /// Identity used by `register_parser_uw` (Arkime dedups on (func, uw)).
    pub uw: u64,
    pub parser: Option<Box<dyn Parser>>,
    pub active: bool,
}

/// Max parsers per session (Arkime refuses when parserNum > 30).
pub const MAX_PARSERS: usize = 31;

impl Session {
    /// `arkime_parsers_register2`. Returns false when the session already has too many parsers.
    pub fn register_parser(&mut self, name: &'static str, p: Box<dyn Parser>) -> bool {
        if self.parsers.len() > 30 {
            let mut p = p;
            p.free(self);
            return false;
        }
        self.parsers.push(ParserSlot { name, uw: 0, parser: Some(p), active: true });
        true
    }

    /// `arkime_parsers_register` with Arkime's duplicate check: when an active parser with the same
    /// `name` (standing in for the C function pointer) and `uw` is already registered, `p` is dropped
    /// and true is returned.
    pub fn register_parser_uw(&mut self, name: &'static str, uw: u64, p: Box<dyn Parser>) -> bool {
        if self.parsers.iter().any(|s| s.active && s.name == name && s.uw == uw) {
            return true;
        }
        if self.parsers.len() > 30 {
            let mut p = p;
            p.free(self);
            return false;
        }
        self.parsers.push(ParserSlot { name, uw, parser: Some(p), active: true });
        true
    }

    /// `arkime_parsers_has_registered`
    pub fn has_parser(&self, name: &str) -> bool {
        self.parsers.iter().any(|s| s.active && s.name == name)
    }

    /// `arkime_parsers_unregister` (by name; first active match).
    pub fn unregister_parser(&mut self, name: &str) {
        if let Some(i) = self.parsers.iter().position(|s| s.active && s.name == name) {
            self.parsers[i].active = false;
            if let Some(mut p) = self.parsers[i].parser.take() {
                p.free(self);
            }
        }
    }

    /// Called from inside `Parser::parse`: once `parse` returns, the calling parser is freed and its slot is
    /// taken by `new` (`arkime_parsers_replace`), or deactivated when `new` is None.
    pub fn replace_current_parser(&mut self, new: ParserReplace) {
        self.parser_replace = Some(Box::new(new));
    }

    /// Mutable access to a registered parser of a concrete type (for cross-parser hooks).
    pub fn parser_mut(&mut self, name: &str) -> Option<&mut Box<dyn Parser>> {
        self.parsers.iter_mut().find(|s| s.active && s.name == name).and_then(|s| s.parser.as_mut())
    }

    /// `arkime_packet_process_data`: hand `data` to every active parser in registration order.
    pub fn process_data(&mut self, data: &[u8], which: usize) {
        let len = data.len();
        let mut i = 0;
        while i < self.parsers.len() {
            if !self.parsers[i].active {
                i += 1;
                continue;
            }
            let Some(mut p) = self.parsers[i].parser.take() else {
                i += 1;
                continue;
            };
            let rc = p.parse(self, data, which);
            if let Some(r) = self.parser_replace.take().map(|b| *b) {
                p.free(self);
                match r {
                    Some((name, np)) => {
                        self.parsers[i].name = name;
                        self.parsers[i].parser = Some(np);
                    }
                    None => self.parsers[i].active = false,
                }
                let consumed = match rc {
                    ParserRc::Consumed(n) => n,
                    _ => 0,
                };
                if consumed > 0 {
                    self.consumed[which & 1] = self.consumed[which & 1].wrapping_add(consumed as u8);
                }
                if consumed >= len {
                    break;
                }
                i += 1;
                continue;
            }
            let consumed = match rc {
                ParserRc::Unregister => {
                    p.free(self);
                    self.parsers[i].active = false;
                    i += 1;
                    continue;
                }
                ParserRc::Continue => 0,
                ParserRc::Consumed(n) => n,
            };
            if self.parsers[i].active {
                self.parsers[i].parser = Some(p);
            } else {
                p.free(self);
            }
            if consumed > 0 {
                self.consumed[which & 1] = self.consumed[which & 1].wrapping_add(consumed as u8);
            }
            if consumed >= len {
                break;
            }
            i += 1;
        }
    }

    /// Run every parser's save hook.
    pub fn parsers_save(&mut self, final_: bool) {
        for i in 0..self.parsers.len() {
            if !self.parsers[i].active {
                continue;
            }
            if let Some(mut p) = self.parsers[i].parser.take() {
                p.save(self, final_);
                if self.parsers[i].active {
                    self.parsers[i].parser = Some(p);
                }
            }
        }
    }

    /// Free every parser (session end).
    pub fn parsers_free(&mut self) {
        for i in 0..self.parsers.len() {
            if self.parsers[i].active
                && let Some(mut p) = self.parsers[i].parser.take()
            {
                p.free(self);
            }
            self.parsers[i].active = false;
        }
    }
}

/// Classifier callback: `(session, first payload of the direction, which, uw)`.
pub type ClassifyFn = fn(&mut Session, &[u8], usize, &'static str);

#[derive(Clone)]
struct Classifier {
    name: &'static str,
    uw: &'static str,
    offset: usize,
    matchb: Vec<u8>,
    minlen: usize,
    func: ClassifyFn,
}

#[derive(Default, Clone)]
struct ClassHead(Vec<Classifier>);

impl ClassHead {
    fn add(&mut self, c: Classifier) {
        let dup = self.0.iter().any(|x| x.offset == c.offset && std::ptr::fn_addr_eq(x.func, c.func) && x.name == c.name && x.matchb == c.matchb);
        if !dup {
            self.0.push(c);
        }
    }
}

#[derive(Default)]
struct ProtoTables {
    t0: ClassHead,
    t1: HashMap<u8, ClassHead>,
    t2: HashMap<(u8, u8), ClassHead>,
    src: HashMap<u16, ClassHead>,
    dst: HashMap<u16, ClassHead>,
}

impl ProtoTables {
    fn register(&mut self, name: &'static str, uw: &'static str, offset: usize, m: &[u8], func: ClassifyFn) {
        let mut c = Classifier { name, uw, offset, matchb: m.to_vec(), minlen: m.len() + offset, func };
        if m.is_empty() || offset != 0 {
            self.t0.add(c);
        } else if m.len() == 1 {
            self.t1.entry(m[0]).or_default().add(c);
        } else {
            c.matchb = m[2..].to_vec();
            self.t2.entry((m[0], m[1])).or_default().add(c);
        }
    }

    fn run_bytes(&self, s: &mut Session, data: &[u8], which: usize) {
        for c in &self.t0.0 {
            if data.len() >= c.minlen && data[c.offset..c.offset + c.matchb.len()] == c.matchb[..] {
                (c.func)(s, data, which, c.uw);
            }
        }
        if let Some(h) = self.t1.get(&data[0]) {
            for c in &h.0 {
                (c.func)(s, data, which, c.uw);
            }
        }
        if let Some(h) = self.t2.get(&(data[0], data[1])) {
            for c in &h.0 {
                if data.len() >= c.minlen && data[2..2 + c.matchb.len()] == c.matchb[..] {
                    (c.func)(s, data, which, c.uw);
                }
            }
        }
    }

    fn run_ports(&self, s: &mut Session, data: &[u8], which: usize) {
        let (p1, p2) = (s.port1, s.port2);
        if let Some(h) = self.src.get(&p1) {
            for c in &h.0 {
                (c.func)(s, data, which, c.uw);
            }
        }
        if let Some(h) = self.dst.get(&p2) {
            for c in &h.0 {
                (c.func)(s, data, which, c.uw);
            }
        }
    }
}

pub const PORT_UDP_SRC: u32 = 0x01;
pub const PORT_UDP_DST: u32 = 0x02;
pub const PORT_UDP: u32 = 0x03;
pub const PORT_TCP_SRC: u32 = 0x04;
pub const PORT_TCP_DST: u32 = 0x08;
pub const PORT_TCP: u32 = 0x0c;
pub const PORT_SCTP_SRC: u32 = 0x10;
pub const PORT_SCTP_DST: u32 = 0x20;
pub const PORT_SCTP: u32 = 0x30;

/// Generic sub-parser callback signature (`arkime_parsers_register_sub`).
pub type SubParserFn = fn(&mut Session, &'static str, &[u8], usize);

/// Sub-parser that returns a parser result (`ArkimeParserFunc` registered with `arkime_parsers_register_sub`
/// whose return value the caller propagates, e.g. m3ua -> tcap -> camel).
pub type SubParserRcFn = fn(&mut Session, &'static str, &[u8], usize) -> ParserRc;

/// `ArkimeParsersNamedFunc`: cross-parser hook called by name (`arkime_parsers_call_named_func`).
pub type NamedFn = fn(&mut Session, &[u8]);

/// Priority-queue callback (`ArkimePQ_cb`): fired once `timeout` seconds of packet time after the last upsert.
pub type PqFn = fn(&mut Session, u64);

/// Handle returned by `ParserInit::pq_alloc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PqId(pub usize);

#[derive(Default)]
pub struct Classifiers {
    /// (timeout seconds, callback) per allocated priority queue
    pub pqs: Vec<(u32, PqFn)>,
    tcp: ProtoTables,
    udp: ProtoTables,
    sctp: ProtoTables,
    sctp_proto: HashMap<u32, ClassHead>,
    /// parser name -> key -> (callback, uw)
    pub subs: HashMap<String, HashMap<Vec<u8>, (SubParserFn, &'static str)>>,
    /// parser name -> key -> (callback returning ParserRc, uw)
    pub subs_rc: HashMap<String, HashMap<Vec<u8>, (SubParserRcFn, &'static str)>>,
    /// named function -> callbacks (`arkime_parsers_add_named_func`)
    pub named: HashMap<String, Vec<NamedFn>>,
}

/// Registration context handed to each parser's `init`.
pub struct ParserInit<'a> {
    pub fields: &'a mut FieldRegistry,
    pub cfg: &'a Config,
    pub classifiers: &'a mut Classifiers,
}

impl ParserInit<'_> {
    /// `arkime_parsers_classifier_register_tcp`
    pub fn tcp(&mut self, name: &'static str, uw: &'static str, offset: usize, m: &[u8], f: ClassifyFn) {
        self.classifiers.tcp.register(name, uw, offset, m, f);
    }
    /// `arkime_parsers_classifier_register_udp`
    pub fn udp(&mut self, name: &'static str, uw: &'static str, offset: usize, m: &[u8], f: ClassifyFn) {
        self.classifiers.udp.register(name, uw, offset, m, f);
    }
    /// `arkime_parsers_classifier_register_sctp`
    pub fn sctp(&mut self, name: &'static str, uw: &'static str, offset: usize, m: &[u8], f: ClassifyFn) {
        self.classifiers.sctp.register(name, uw, offset, m, f);
    }
    /// `arkime_parsers_classifier_register_sctp_protocol` (payload protocol id)
    pub fn sctp_protocol(&mut self, name: &'static str, uw: &'static str, proto: u32, f: ClassifyFn) {
        if proto < 256 {
            let c = Classifier { name, uw, offset: 0, matchb: Vec::new(), minlen: 0, func: f };
            self.classifiers.sctp_proto.entry(proto).or_default().add(c);
        }
    }
    /// `arkime_parsers_classifier_register_port` with PORT_* type bits.
    pub fn port(&mut self, name: &'static str, uw: &'static str, port: u16, typ: u32, f: ClassifyFn) {
        let c = Classifier { name, uw, offset: 0, matchb: Vec::new(), minlen: 0, func: f };
        let cl = &mut self.classifiers;
        if typ & PORT_TCP_SRC != 0 {
            cl.tcp.src.entry(port).or_default().add(c.clone());
        }
        if typ & PORT_TCP_DST != 0 {
            cl.tcp.dst.entry(port).or_default().add(c.clone());
        }
        if typ & PORT_UDP_SRC != 0 {
            cl.udp.src.entry(port).or_default().add(c.clone());
        }
        if typ & PORT_UDP_DST != 0 {
            cl.udp.dst.entry(port).or_default().add(c.clone());
        }
        if typ & PORT_SCTP_SRC != 0 {
            cl.sctp.src.entry(port).or_default().add(c.clone());
        }
        if typ & PORT_SCTP_DST != 0 {
            cl.sctp.dst.entry(port).or_default().add(c);
        }
    }
    /// Both TCP and UDP byte classifiers (PARSERS_CLASSIFY_BOTH).
    pub fn both(&mut self, name: &'static str, uw: &'static str, offset: usize, m: &[u8], f: ClassifyFn) {
        self.tcp(name, uw, offset, m, f);
        self.udp(name, uw, offset, m, f);
    }
    /// `arkime_pq_alloc`: per-session timers driven by packet time.
    pub fn pq_alloc(&mut self, timeout: u32, cb: PqFn) -> PqId {
        self.classifiers.pqs.push((timeout, cb));
        PqId(self.classifiers.pqs.len() - 1)
    }
    /// `arkime_parsers_register_sub`
    pub fn register_sub(&mut self, parser: &str, key: &[u8], f: SubParserFn, uw: &'static str) {
        self.classifiers.subs.entry(parser.to_string()).or_default().insert(key.to_vec(), (f, uw));
    }
    /// `arkime_parsers_register_sub` for sub-parsers whose return value the caller propagates.
    pub fn register_sub_rc(&mut self, parser: &str, key: &[u8], f: SubParserRcFn, uw: &'static str) {
        self.classifiers.subs_rc.entry(parser.to_string()).or_default().insert(key.to_vec(), (f, uw));
    }
    /// `arkime_parsers_add_named_func`
    pub fn add_named_func(&mut self, name: &str, f: NamedFn) {
        self.classifiers.named.entry(name.to_string()).or_default().push(f);
    }
}

static CLASSIFIERS: OnceLock<Classifiers> = OnceLock::new();

/// Optional session lifecycle hooks for extensions (the Python host). Absent = no overhead.
pub struct SessionHooks {
    /// `arkime_session_pre_save` named funcs: after the parsers' save callbacks, before every (mid-)save.
    pub pre_save: fn(&mut Session, bool),
    /// `arkime_session_save` named funcs: first thing in `arkime_db_save_session`.
    pub save: fn(&mut Session, bool),
    /// Final save: return the session to save it now, or keep it while it has outstanding references
    /// (`arkime_session_incr_outstanding`); it comes back later through `released`.
    pub hold: fn(Session) -> Option<Session>,
    /// Held sessions whose outstanding references reached zero (`all`: every held session, end of input).
    pub released: fn(bool) -> Vec<Session>,
    /// The session is about to be freed.
    pub free: fn(&mut Session),
}

static SESSION_HOOKS: OnceLock<SessionHooks> = OnceLock::new();

pub fn set_session_hooks(h: SessionHooks) {
    let _ = SESSION_HOOKS.set(h);
}

#[inline]
pub fn session_hooks() -> Option<&'static SessionHooks> {
    SESSION_HOOKS.get()
}

pub fn install(c: Classifiers) {
    let _ = CLASSIFIERS.set(c);
}

fn cls() -> &'static Classifiers {
    CLASSIFIERS.get_or_init(Classifiers::default)
}

/// Sub-parser table registered for `parser` (e.g. "http" path prefixes).
pub fn subs(parser: &str) -> Option<&'static HashMap<Vec<u8>, (SubParserFn, &'static str)>> {
    cls().subs.get(parser)
}

/// Sub-parser lookup for `register_sub_rc` tables.
pub fn sub_rc(parser: &str, key: &[u8]) -> Option<(SubParserRcFn, &'static str)> {
    cls().subs_rc.get(parser).and_then(|t| t.get(key)).copied()
}

/// `arkime_parsers_call_named_func`: run every callback registered under `name` (no-op when none).
pub fn call_named_func(name: &str, s: &mut Session, data: &[u8]) {
    if let Some(v) = cls().named.get(name) {
        for f in v {
            f(s, data);
        }
    }
}

pub fn pqs() -> &'static [(u32, PqFn)] {
    &cls().pqs
}

impl Session {
    /// `arkime_pq_upsert`: (re)arm timer `pq` for this session (expires `timeout` s after the current packet time).
    pub fn pq_upsert(&mut self, pq: PqId, uw: u64) {
        self.pq_ops.push((pq.0, Some(uw)));
    }
    /// `arkime_pq_remove`
    pub fn pq_remove(&mut self, pq: PqId) {
        self.pq_ops.push((pq.0, None));
    }
}

/// `arkime_parsers_add_protocol_cb`: sub-parser that just tags the protocol named by `uw`.
pub fn add_protocol_sub(s: &mut Session, uw: &'static str, _data: &[u8], _which: usize) {
    s.add_protocol(uw);
}

/// `arkime_parsers_classify_tcp`
pub fn classify_tcp(s: &mut Session, data: &[u8], which: usize) {
    if data.len() < 2 {
        return;
    }
    let c = cls();
    c.tcp.run_ports(s, data, which);
    c.tcp.run_bytes(s, data, which);
    crate::rules::run_after_classify(s);
}

/// `arkime_parsers_classify_udp` (byte classifiers skipped on port 53)
pub fn classify_udp(s: &mut Session, data: &[u8], which: usize) {
    if data.len() < 2 {
        return;
    }
    let c = cls();
    c.udp.run_ports(s, data, which);
    if s.port1 != 53 && s.port2 != 53 {
        c.udp.run_bytes(s, data, which);
    }
    crate::rules::run_after_classify(s);
}

/// `arkime_parsers_classify_sctp`
pub fn classify_sctp(s: &mut Session, proto: u32, data: &[u8], which: usize) {
    if data.len() < 2 {
        return;
    }
    let c = cls();
    if let Some(h) = c.sctp_proto.get(&proto) {
        for x in &h.0 {
            (x.func)(s, data, which, x.uw);
        }
    }
    c.sctp.run_ports(s, data, which);
    c.sctp.run_bytes(s, data, which);
    crate::rules::run_after_classify(s);
}

/// `ArkimeParserBuf_t`: per-direction reassembly buffer for framed protocols.
///
/// Arkime 6.9.3 / PR #4547 split the C struct's single `buf` into an allocation (`mem`) plus a parse
/// cursor (`buf`) inside it and renamed `bufSize` to `memSize`. We mirror that: `mem` is the
/// allocation, `head` is the cursor offset, and `data(which)` is the unconsumed window (`mem[head..]`).
/// `del` only advances the cursor (O(1)) instead of `memmove`-ing the remainder down; `compact` slides
/// the window back to the start and is called by `add`. This keeps crafted, repeatedly-drained,
/// buffer-filling traffic from costing O(n^2) (the "excessive CPU" the upstream PR fixed).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ParserBuf {
    /// The allocation per direction; the parse window is `mem[head..]`.
    pub mem: [Vec<u8>; 2],
    /// Cursor offset of the parse window inside `mem` (`ArkimeParserBuf_t.buf - .mem`).
    head: [usize; 2],
    pub skipping: [usize; 2],
    /// Logical size of `mem` (Arkime's `memSize`).
    pub mem_size: [usize; 2],
    pub buf_max: usize,
    pub state: [i32; 2],
    pub server_which: i32,
    pub version: u8,
    pub flags: u8,
}

impl Default for ParserBuf {
    fn default() -> Self {
        ParserBuf::new(1024, 8192)
    }
}

impl ParserBuf {
    /// `arkime_parser_buf_create2`
    pub fn new(initial: usize, max: usize) -> ParserBuf {
        let initial = initial.max(1);
        let max = max.max(initial);
        ParserBuf {
            mem: [Vec::with_capacity(initial), Vec::with_capacity(initial)],
            head: [0; 2],
            skipping: [0; 2],
            mem_size: [initial; 2],
            buf_max: max,
            state: [0; 2],
            server_which: 0,
            version: 0,
            flags: 0,
        }
    }

    pub fn len(&self, which: usize) -> usize {
        self.mem[which].len() - self.head[which]
    }

    pub fn is_empty(&self, which: usize) -> bool {
        self.head[which] == self.mem[which].len()
    }

    /// The unconsumed window (`ArkimeParserBuf_t.buf`).
    pub fn data(&self, which: usize) -> &[u8] {
        &self.mem[which][self.head[which]..]
    }

    /// The window as a mutable slice (for in-place record splicing, e.g. TLS record merging).
    pub fn data_mut(&mut self, which: usize) -> &mut [u8] {
        &mut self.mem[which][self.head[which]..]
    }

    fn grow(&mut self, which: usize, needed: usize) {
        if needed <= self.mem_size[which] {
            return;
        }
        let mut n = self.mem_size[which];
        while n < needed {
            n *= 2;
        }
        if n > self.buf_max {
            n = self.buf_max.max(needed);
        }
        if n > self.mem_size[which] {
            self.mem_size[which] = n;
        }
    }

    /// `arkime_parser_buf_compact`: slide the unconsumed window back to the start of `mem`.
    pub fn compact(&mut self, which: usize) {
        let h = self.head[which];
        if h == 0 {
            return;
        }
        if h < self.mem[which].len() {
            self.mem[which].drain(..h);
        } else {
            self.mem[which].clear();
        }
        self.head[which] = 0;
    }

    /// `arkime_parser_buf_add`: returns false (-1 in C) when the data didn't fit.
    pub fn add(&mut self, which: usize, mut data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        if self.skipping[which] > 0 {
            if self.skipping[which] >= data.len() {
                self.skipping[which] -= data.len();
                return true;
            }
            data = &data[self.skipping[which]..];
            self.skipping[which] = 0;
        }
        self.compact(which);
        let cur = self.mem[which].len();
        if cur >= self.buf_max + 16 {
            return false;
        }
        if cur + data.len() > self.mem_size[which] {
            self.grow(which, cur + data.len());
        }
        let available = self.mem_size[which] - cur;
        let n = data.len().min(available);
        self.mem[which].extend_from_slice(&data[..n]);
        available >= data.len()
    }

    /// `arkime_parser_buf_del`: advances the window (O(1)); the bytes stay in `mem` until `compact`.
    pub fn del(&mut self, which: usize, len: usize) {
        if len >= self.len(which) {
            self.mem[which].clear();
            self.head[which] = 0;
        } else {
            self.head[which] += len;
        }
    }

    /// `arkime_parser_buf_skip`: may extend into bytes not yet received.
    pub fn skip(&mut self, which: usize, skip: usize) {
        if skip == 0 {
            return;
        }
        let cur = self.len(which);
        if skip <= cur {
            self.del(which, skip);
        } else {
            self.skipping[which] += skip - cur;
            self.mem[which].clear();
            self.head[which] = 0;
        }
    }

    /// Consume the whole window (C: `pb->buf[which]` reset to empty).
    pub fn clear(&mut self, which: usize) {
        self.del(which, self.len(which));
    }

    /// Take the window as an owned `Vec` and reset the buffer (C parsers did `x = pb->buf[which]; pb->buf[which] = empty`).
    pub fn take(&mut self, which: usize) -> Vec<u8> {
        let v = self.mem[which].split_off(self.head[which]);
        self.mem[which].clear();
        self.head[which] = 0;
        v
    }

    /// Replace the window contents wholesale.
    pub fn set(&mut self, which: usize, v: Vec<u8>) {
        self.mem[which] = v;
        self.head[which] = 0;
    }

    /// In-place: overwrite one byte of the window (used by TLS record merging).
    pub fn set_byte(&mut self, which: usize, idx: usize, b: u8) {
        self.mem[which][self.head[which] + idx] = b;
    }

    /// In-place: remove `start..end` from the window, sliding the tail down (used by TLS record merging).
    pub fn remove(&mut self, which: usize, start: usize, end: usize) {
        let h = self.head[which];
        self.mem[which].drain(h + start..h + end);
    }
}

/// `arkime_memstr`
pub fn memstr(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    memchr::memmem::find(hay, needle)
}

/// glib `g_strstr_len`: like memstr but the haystack ends at the first NUL.
pub fn g_strstr_len(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let end = memchr::memchr(0, hay).unwrap_or(hay.len());
    memstr(&hay[..end], needle)
}

/// One line per parser: `name,` -> `pub mod name;` + entry in the init table. Keep alphabetical.
macro_rules! register_parsers {
    ($($name:ident),* $(,)?) => {
        $(pub mod $name;)*
        /// (name, init) for every Rust parser, in Arkime load order (alphabetical .so names).
        pub const PARSERS: &[(&str, fn(&mut ParserInit))] = &[$((stringify!($name), $name::init)),*];
    };
}

register_parsers! {
    adb,
    bacnet,
    bgp,
    c1222,
    camel,
    certs,
    dcerpc,
    dhcp,
    diameter,
    dnp3,
    dns,
    dtls,
    enip,
    ftp,
    gtp,
    http,
    http2,
    imap,
    irc,
    isakmp,
    ja4plus,
    krb5,
    ldap,
    m3ua,
    misc,
    modbus,
    mqtt,
    mysql,
    nbns,
    nfs,
    ntp,
    opcua,
    openvpn,
    oracle,
    pana,
    pop3,
    postgresql,
    ptp,
    quic,
    radius,
    rdp,
    rpc,
    s7comm,
    sip,
    smb,
    smtp,
    snmp,
    socks,
    ssdp,
    ssh,
    stun,
    synchrophasor,
    tcap,
    tds,
    tftp,
    tls,
    websocket,
}

/// Initialise every enabled parser (respecting `disableParsers`).
pub fn init_all(ctx: &mut ParserInit) {
    let mut list: Vec<&(&str, fn(&mut ParserInit))> = PARSERS.iter().collect();
    list.sort_by_key(|(n, _)| *n);
    for (name, f) in list {
        if ctx.cfg.parser_enabled(name) {
            f(ctx);
        }
    }
}
