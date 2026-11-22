//! Python parser host (capture/python.c, API 608).
//!
//! User scripts written for Arkime's `arkime`, `arkime_session` and `arkime_packet` modules run unmodified.
//! Differences from Arkime (see DEVIATIONS.md):
//! * `pythonMode=single` (default): ONE interpreter for the whole process, scripts executed once, callbacks
//!   serialised by the GIL; Python forces `packetThreads=1`.
//! * `pythonMode=per-shard` (Python >= 3.12): like Arkime, every thread that runs Python callbacks (each shard /
//!   packet thread) gets its own isolated sub-interpreter with its own GIL (`_PyInterpreterConfig_INIT`) and
//!   runs every script in it; the main interpreter (scripts loaded first, registrations with the engine)
//!   serves the thread that initialised Python (decoder / packet callbacks). Sub-interpreters are pooled and
//!   reused by later threads.
//! * `pythonMode=free-threaded`: one interpreter without a GIL; only accepted when built against a
//!   free-threaded CPython (`Py_GIL_DISABLED`, e.g. python3.14t), refused otherwise.
//! * Handles passed to Python are opaque ids validated on every call, never pointers. A session handle is valid
//!   while a callback for that session runs and while the session is held by `incref`; a parser-buf or packet
//!   handle only during its callback. Anything else raises `ValueError("Invalid Arkime handle")`.
//! * memoryviews passed to callbacks are backed by a private copy and released when the callback returns.
//! * Unknown field expressions return -1 / False with a warning instead of exiting the process.
//! * Callback exceptions are logged (script name, rate limited) and counted; a parser callback that raises is
//!   unregistered for that session (as in Arkime).
//! * Python's heap is counted (`heap_bytes()`), see `alloc.rs`.

pub mod alloc;
mod api;

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyMemoryView};

use crate::config::Config;
use crate::decode::{Decoder, PacketHooks, Rc};
use crate::packet::Packet;
use crate::parsers::{ParserBuf, ParserInit, ParserRc, SessionHooks};
use crate::session::Session;

/// Upstream Arkime version these modules emulate (`arkime.VERSION`).
pub const ARKIME_VERSION: &str = "6.9.3-GIT";
pub const CONFIG_PREFIX: &str = "/opt/arkime";
pub const API_VERSION: i32 = 608;

static ENABLED: AtomicBool = AtomicBool::new(false);
static HAS_PRE_SAVE: AtomicBool = AtomicBool::new(false);
static HAS_SAVE: AtomicBool = AtomicBool::new(false);
static PARITY_NAMES: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Single,
    PerShard,
    FreeThreaded,
}

static MODE: std::sync::OnceLock<Mode> = std::sync::OnceLock::new();

pub fn mode() -> Mode {
    *MODE.get().unwrap_or(&Mode::Single)
}

/// Python callbacks may run on several shard threads (`pythonMode=per-shard|free-threaded`).
pub fn allows_shards() -> bool {
    mode() != Mode::Single
}

/// True once Python has been initialised (`disablePython=false`).
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------------------------------------
// Registry of long-lived callbacks (classifiers, save hooks, packet callbacks)
// ---------------------------------------------------------------------------------------------------------

pub(crate) struct Cb {
    pub obj: Py<PyAny>,
    pub script: u32,
}

#[derive(Default)]
pub(crate) struct Registry {
    pub scripts: Vec<String>,
    pub cbs: Vec<Cb>,
    pub pre_save: Vec<usize>,
    pub save: Vec<usize>,
    pub ether: HashMap<u16, usize>,
    pub ip: HashMap<u16, usize>,
    /// Arkime keys callbacks by "<register name>:<__name__>" (parity mode only).
    pub by_key: HashMap<String, usize>,
}

/// One registry per interpreter slot (slot 0 = main interpreter; per-shard sub-interpreters 1..). Callback
/// indices are the same in every slot: each slot runs the same scripts in the same order.
pub(crate) static REGS: LazyLock<Mutex<Vec<Registry>>> = LazyLock::new(|| Mutex::new(vec![Registry::default()]));

/// Run `f` on the registry of this thread's interpreter.
pub(crate) fn with_reg<R>(f: impl FnOnce(&mut Registry) -> R) -> R {
    let slot = SLOT.with(|c| c.get());
    let mut g = REGS.lock().unwrap();
    f(&mut g[slot])
}

/// Script paths in load order (replayed in every sub-interpreter).
static SCRIPT_PATHS: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[derive(Default)]
struct ScriptStats {
    calls: u64,
    errors: u64,
    nanos: u64,
}

static STATS: LazyLock<Mutex<Vec<ScriptStats>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static CALLS: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);

/// Add a callback; returns `Some(idx)` when the caller must register it with the engine, `None` when (parity
/// mode) an earlier registration with the same key now points at this callable instead.
pub(crate) fn add_cb(py: Python<'_>, key_prefix: &str, cb: &Bound<'_, PyAny>) -> Option<usize> {
    let script = CUR_SCRIPT.with(|c| c.get());
    let slot = SLOT.with(|c| c.get());
    let mut regs = REGS.lock().unwrap();
    let reg = &mut regs[slot];
    if PARITY_NAMES.load(Ordering::Relaxed) {
        let key = match cb.getattr("__name__").and_then(|n| n.extract::<String>()) {
            Ok(n) => format!("{key_prefix}:{n}"),
            Err(_) => key_prefix.to_string(),
        };
        if let Some(&i) = reg.by_key.get(&key) {
            reg.cbs[i].obj = cb.clone().unbind();
            return None;
        }
        let n = reg.cbs.len();
        reg.by_key.insert(key, n);
    }
    let _ = py;
    reg.cbs.push(Cb { obj: cb.clone().unbind(), script });
    Some(reg.cbs.len() - 1)
}

fn cb_get(py: Python<'_>, idx: usize) -> Option<(Py<PyAny>, u32)> {
    with_reg(|reg| reg.cbs.get(idx).map(|c| (c.obj.clone_ref(py), c.script)))
}

pub(crate) fn script_name(i: u32) -> String {
    SCRIPT_PATHS.lock().unwrap().get(i as usize).cloned().unwrap_or_else(|| "?".into())
}

// ---------------------------------------------------------------------------------------------------------
// Load-time and call-time context
// ---------------------------------------------------------------------------------------------------------

thread_local! {
    /// The `ParserInit` of the running engine initialisation while scripts load (null otherwise).
    static LOAD: Cell<*mut ParserInit<'static>> = const { Cell::new(std::ptr::null_mut()) };
    /// Script the running callback (or the loading file) belongs to.
    static CUR_SCRIPT: Cell<u32> = const { Cell::new(0) };
    /// The thread keeps a Python thread state alive between callbacks (cheap re-attach).
    static PRIMED: Cell<bool> = const { Cell::new(false) };
    /// Interpreter slot of this thread (0 = main interpreter).
    static SLOT: Cell<usize> = const { Cell::new(0) };
    /// Scripts are being replayed into this thread's sub-interpreter (registrations stay local).
    static REPLAY: Cell<bool> = const { Cell::new(false) };
    /// Nesting depth of `attach` on this thread (per-shard mode).
    static DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// Run `f` with the `ParserInit` of the initialisation in progress (None at run time).
pub(crate) fn with_load<R>(f: impl FnOnce(&mut ParserInit<'static>) -> R) -> Option<R> {
    let p = LOAD.with(|c| c.get());
    if p.is_null() { None } else { Some(f(unsafe { &mut *p })) }
}

pub(crate) fn loading() -> bool {
    !LOAD.with(|c| c.get()).is_null() || REPLAY.with(|c| c.get())
}

/// Scripts are being replayed into a per-shard sub-interpreter.
pub(crate) fn replaying() -> bool {
    REPLAY.with(|c| c.get())
}

pub(crate) struct PktCtx {
    pub handle: u64,
    pub batch: u64,
    pub dec: *mut Decoder,
    pub pkt: *mut Packet,
    /// (copy start address, copy length, offset of the copy in the packet buffer)
    pub regions: Vec<(usize, usize, usize)>,
}

#[derive(Default)]
pub(crate) struct Ctx {
    pub sessions: Vec<(u64, *mut Session)>,
    pub pbs: Vec<(u64, *mut ParserBuf)>,
    pub pkts: Vec<PktCtx>,
}

thread_local! {
    /// Handles active in the callbacks running on this thread. Per thread: a handle (a guessable integer) is
    /// only usable by the thread whose suspended Rust frame owns the pointer behind it, so a script cannot
    /// reach another shard's session/buffer/packet while that shard runs (per-shard, free-threaded).
    static CTX: std::cell::RefCell<Ctx> = std::cell::RefCell::new(Ctx::default());
}

/// Run `f` on this thread's handle context (never re-entered: `f` does not call Python).
pub(crate) fn with_ctx<R>(f: impl FnOnce(&mut Ctx) -> R) -> R {
    CTX.with(|c| f(&mut c.borrow_mut()))
}
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

pub(crate) fn new_handle() -> u64 {
    NEXT_HANDLE.fetch_add(1, Ordering::Relaxed)
}

/// Per-session Python state, stored in `Session::ext`.
pub(crate) struct PySess {
    pub handle: u64,
    pub attrs: HashMap<String, Py<PyAny>>,
    pub outstanding: u32,
    /// Identity of plain `register_parser` callables currently registered (Arkime skips duplicates).
    pub parsers: Vec<usize>,
}

pub(crate) fn sess_state(s: &mut Session) -> &mut PySess {
    let ok = matches!(&s.ext, Some(b) if b.is::<PySess>());
    if !ok {
        s.ext = Some(Box::new(PySess { handle: new_handle(), attrs: HashMap::new(), outstanding: 0, parsers: Vec::new() }));
    }
    s.ext.as_mut().unwrap().downcast_mut::<PySess>().unwrap()
}

/// Owner of a held session: the interpreter slot (per-shard: its Python objects live there), or in
/// free-threaded mode the shard thread that held it (released and saved on that same thread).
fn held_owner() -> usize {
    if mode() == Mode::FreeThreaded {
        static NEXT: AtomicUsize = AtomicUsize::new(1 << 32);
        thread_local! { static ID: usize = NEXT.fetch_add(1, Ordering::Relaxed); }
        return ID.with(|i| *i);
    }
    SLOT.with(|c| c.get())
}

/// Sessions kept alive by `incref` after their final save was requested, with their owner (`held_owner`).
static HELD: LazyLock<Mutex<HashMap<u64, (usize, Session)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static RELEASED: LazyLock<Mutex<Vec<u64>>> = LazyLock::new(|| Mutex::new(Vec::new()));
static N_RELEASED: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn invalid_handle() -> PyErr {
    pyo3::exceptions::PyValueError::new_err("Invalid Arkime handle")
}

/// Run `f` on the session behind handle `h` (active in a callback or held by `incref`).
pub(crate) fn with_session<R>(h: u64, f: impl FnOnce(&mut Session) -> R) -> PyResult<R> {
    let p = with_ctx(|c| c.sessions.iter().rev().find(|(x, _)| *x == h).map(|x| x.1));
    if let Some(p) = p {
        return Ok(f(unsafe { &mut *p }));
    }
    let mut held = HELD.lock().unwrap();
    if let Some((_, s)) = held.get_mut(&h) {
        return Ok(f(s));
    }
    Err(invalid_handle())
}

/// A held session's outstanding count dropped to zero.
pub(crate) fn release_held(h: u64) {
    if HELD.lock().unwrap().contains_key(&h) {
        RELEASED.lock().unwrap().push(h);
        N_RELEASED.fetch_add(1, Ordering::Relaxed);
    }
}

struct SessGuard(u64);

impl SessGuard {
    fn push(h: u64, s: *mut Session) -> SessGuard {
        with_ctx(|c| c.sessions.push((h, s)));
        SessGuard(h)
    }
}

impl Drop for SessGuard {
    fn drop(&mut self) {
        with_ctx(|c| {
            if let Some(i) = c.sessions.iter().rposition(|(x, _)| *x == self.0) {
                c.sessions.remove(i);
            }
        });
    }
}

struct ScriptGuard(u32);

impl ScriptGuard {
    fn set(s: u32) -> ScriptGuard {
        ScriptGuard(CUR_SCRIPT.with(|c| c.replace(s)))
    }
}

impl Drop for ScriptGuard {
    fn drop(&mut self) {
        CUR_SCRIPT.with(|c| c.set(self.0));
    }
}

/// Attach to Python. The first call on a thread creates a thread state that stays alive so that later
/// attaches only swap the GIL instead of creating and destroying a thread state every time.
fn attach<R>(f: impl for<'py> FnOnce(Python<'py>) -> R) -> R {
    #[cfg(Py_3_12)]
    if mode() == Mode::PerShard
        && DEPTH.with(|c| c.get()) == 0
        && let Some(ts) = subinterp::thread_state()
    {
        // SAFETY: `ts` is this thread's own thread state of its sub-interpreter, detached between calls.
        // pyo3's PyGILState_Ensure then finds it bound and current (no-op).
        unsafe { pyo3::ffi::PyEval_RestoreThread(ts) };
        DEPTH.with(|c| c.set(1));
        let r = Python::attach(f);
        DEPTH.with(|c| c.set(0));
        unsafe { pyo3::ffi::PyEval_SaveThread() };
        return r;
    }
    if !PRIMED.with(|c| c.get()) {
        PRIMED.with(|c| c.set(true));
        unsafe {
            if pyo3::ffi::PyGILState_Check() == 0 {
                pyo3::ffi::PyGILState_Ensure();
                pyo3::ffi::PyEval_SaveThread();
            }
        }
    }
    Python::attach(f)
}

/// A read-only memoryview over a private copy of `data` (never dangles, released after the callback).
fn memview<'py>(py: Python<'py>, data: &[u8]) -> PyResult<(Bound<'py, PyMemoryView>, usize)> {
    let b = PyBytes::new(py, data);
    let addr = b.as_bytes().as_ptr() as usize;
    Ok((PyMemoryView::from(b.as_any())?, addr))
}

///
/// Free-threaded mode: not released. Another thread may hold the view (module globals are shared) and
/// CPython's `memoryview.release()` is not safe against a concurrent read or slice on another thread (the
/// released check and the buffer access are not atomic; the backing copy would be freed under the reader).
/// Unreleased, the view keeps its private copy alive by reference: a kept view stays readable (old bytes)
/// instead of raising, and `run_*_cb` still rejects it (its packet region is gone after the callback).
fn release(mv: &Bound<'_, PyMemoryView>) {
    if mode() == Mode::FreeThreaded {
        return;
    }
    if mv.call_method0("release").is_err() {
        // A view exported from it is still alive; the copy behind it stays valid, nothing to do.
    }
}

/// Call a Python callable, accounting time/calls and logging an exception. Returns None on exception.
fn call<'py>(py: Python<'py>, obj: &Py<PyAny>, script: u32, what: &str, args: impl pyo3::call::PyCallArgs<'py>) -> Option<Bound<'py, PyAny>> {
    let t0 = Instant::now();
    let r = {
        let _g = ScriptGuard::set(script);
        obj.bind(py).call1(args)
    };
    let dt = t0.elapsed().as_nanos() as u64;
    CALLS.fetch_add(1, Ordering::Relaxed);
    let failed = r.is_err();
    {
        let mut st = STATS.lock().unwrap();
        let i = script as usize;
        if st.len() <= i {
            st.resize_with(i + 1, ScriptStats::default);
        }
        st[i].calls += 1;
        st[i].nanos += dt;
        if failed {
            st[i].errors += 1;
        }
    }
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            report(py, script, what, &e);
            None
        }
    }
}

static ERR_COUNTS: LazyLock<Mutex<HashMap<(u32, String), u64>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Log a callback exception with the script name; first 10 per (script, callback kind), then every power of 2.
pub(crate) fn report(py: Python<'_>, script: u32, what: &str, e: &PyErr) {
    ERRORS.fetch_add(1, Ordering::Relaxed);
    let n = {
        let mut m = ERR_COUNTS.lock().unwrap();
        let c = m.entry((script, what.to_string())).or_insert(0);
        *c += 1;
        *c
    };
    if n > 10 && !n.is_power_of_two() {
        return;
    }
    let tb = py
        .import("traceback")
        .and_then(|t| t.call_method1("format_exception", (e.value(py),)))
        .and_then(|l| l.extract::<Vec<String>>())
        .map(|v| v.concat())
        .unwrap_or_else(|_| e.to_string());
    println!("PYTHON ERROR - {} {what} callback raised (occurrence {n}):\n{}", script_name(script), tb.trim_end());
}

// ---------------------------------------------------------------------------------------------------------
// Engine-facing callbacks
// ---------------------------------------------------------------------------------------------------------

/// Classifier trampoline: `uw` holds the callback index.
pub(crate) fn classify(s: &mut Session, data: &[u8], which: usize, uw: &'static str) {
    let Ok(idx) = uw.parse::<usize>() else { return };
    attach(|py| {
        let Some((obj, script)) = cb_get(py, idx) else { return };
        let h = sess_state(s).handle;
        let _g = SessGuard::push(h, s as *mut Session);
        let Ok((mv, _)) = memview(py, data) else { return };
        call(py, &obj, script, "classify", (h, &mv, data.len() as i64, which as i64));
        release(&mv);
    });
}

/// Per-session Python parser (`register_parser` / `register_parser_buf`).
pub(crate) struct PyParser {
    pub cb: Option<Py<PyAny>>,
    pub script: u32,
    /// `register_parser_buf`: handle + per-direction buffer
    pub buf: Option<(u64, ParserBuf)>,
    pub ident: usize,
}

// Python objects are released while attached on the dropping thread (per-shard: that thread's interpreter),
// never through pyo3's deferred pool, which could decref them from another interpreter.
impl Drop for PyParser {
    fn drop(&mut self) {
        if let Some(cb) = self.cb.take() {
            if unsafe { pyo3::ffi::Py_IsInitialized() } != 0 {
                attach(|_py| drop(cb));
            } else {
                std::mem::forget(cb);
            }
        }
    }
}

impl Drop for PySess {
    fn drop(&mut self) {
        if self.attrs.is_empty() {
            return;
        }
        let attrs = std::mem::take(&mut self.attrs);
        if unsafe { pyo3::ffi::Py_IsInitialized() } != 0 {
            attach(|_py| drop(attrs));
        } else {
            std::mem::forget(attrs);
        }
    }
}

impl crate::parsers::Parser for PyParser {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let Some(cb) = self.cb.as_ref() else { return ParserRc::Unregister };
        let script = self.script;
        let buf = &mut self.buf;
        attach(|py| {
            let h = sess_state(s).handle;
            let _g = SessGuard::push(h, s as *mut Session);
            let res = match buf {
                Some((pbh, pb)) => {
                    pb.add(which & 1, data);
                    let pbh = *pbh;
                    let Ok((mv, _)) = memview(py, pb.data(which & 1)) else { return ParserRc::Unregister };
                    with_ctx(|c| c.pbs.push((pbh, pb as *mut ParserBuf)));
                    let r = call(py, cb, script, "parser_buf", (h, pbh, &mv, which as i64)).map(|r| rc_of(&r));
                    with_ctx(|c| {
                        if let Some(i) = c.pbs.iter().rposition(|(x, _)| *x == pbh) {
                            c.pbs.remove(i);
                        }
                    });
                    release(&mv);
                    r
                }
                None => {
                    let Ok((mv, _)) = memview(py, data) else { return ParserRc::Unregister };
                    let r = call(py, cb, script, "parser", (h, &mv, data.len() as i64, which as i64)).map(|r| rc_of(&r));
                    release(&mv);
                    r
                }
            };
            res.unwrap_or(ParserRc::Unregister)
        })
    }

    fn free(&mut self, s: &mut Session) {
        if let Some(cb) = self.cb.take() {
            if let Some(st) = s.ext.as_mut().and_then(|b| b.downcast_mut::<PySess>()) {
                st.parsers.retain(|&x| x != self.ident);
            }
            attach(|_py| drop(cb));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Spill / checkpoint codec: attribute values and parser callables are pickled. Module-level functions of the
// scripts pickle by reference (`__main__.<name>`), so a restored parser calls the same function, also in a
// new process that loaded the same scripts. Anything pickle refuses (lambdas, closures, open files, a
// function whose global name was rebound) makes the session unspillable: it stays in RAM (counted) and is
// saved at a checkpoint instead of being carried.
// ---------------------------------------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct PyParserSnap {
    cb: Option<Vec<u8>>,
    script: u32,
    /// `register_parser` (deduplicated by callable identity) vs `register_parser_buf`
    plain: bool,
    buf: Option<ParserBuf>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PySessSnap {
    attrs: Vec<(String, Vec<u8>)>,
}

fn pickle_dumps(py: Python<'_>, v: &Py<PyAny>) -> Option<Vec<u8>> {
    let r = py.import("pickle").and_then(|m| m.call_method1("dumps", (v.bind(py), 4)));
    match r {
        Ok(b) => b.cast::<PyBytes>().ok().map(|b| b.as_bytes().to_vec()),
        Err(_) => None,
    }
}

fn pickle_loads(py: Python<'_>, b: &[u8]) -> Option<Py<PyAny>> {
    py.import("pickle").and_then(|m| m.call_method1("loads", (PyBytes::new(py, b),))).ok().map(|v| v.unbind())
}

impl serde::Serialize for PyParser {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        let cb = match &self.cb {
            None => None,
            Some(cb) => Some(attach(|py| pickle_dumps(py, cb)).ok_or_else(|| serde::ser::Error::custom("unpicklable python parser"))?),
        };
        PyParserSnap { cb, script: self.script, plain: self.buf.is_none() && self.ident != 0, buf: self.buf.as_ref().map(|b| b.1.clone()) }
            .serialize(ser)
    }
}

impl<'de> serde::Deserialize<'de> for PyParser {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let snap = PyParserSnap::deserialize(de)?;
        let cb = match &snap.cb {
            None => None,
            Some(b) => Some(attach(|py| pickle_loads(py, b)).ok_or_else(|| serde::de::Error::custom("python parser did not unpickle"))?),
        };
        let ident = match (&cb, snap.plain) {
            (Some(c), true) => c.as_ptr() as usize,
            _ => 0,
        };
        Ok(PyParser { cb, script: snap.script, buf: snap.buf.map(|b| (new_handle(), b)), ident })
    }
}

fn ext_encode(e: &(dyn std::any::Any + Send)) -> Option<Vec<u8>> {
    let st = e.downcast_ref::<PySess>()?;
    if st.outstanding > 0 {
        return None; // incref holds are not carried
    }
    let mut keys: Vec<&String> = st.attrs.keys().collect();
    keys.sort();
    let attrs = attach(|py| keys.into_iter().map(|k| Some((k.clone(), pickle_dumps(py, &st.attrs[k])?))).collect::<Option<Vec<_>>>())?;
    postcard::to_stdvec(&PySessSnap { attrs }).ok()
}

fn ext_decode(b: &[u8], s: &mut Session) -> bool {
    let Ok(snap) = postcard::from_bytes::<PySessSnap>(b) else { return false };
    let Some(attrs) = attach(|py| snap.attrs.into_iter().map(|(k, v)| Some((k, pickle_loads(py, &v)?))).collect::<Option<HashMap<_, _>>>()) else {
        return false;
    };
    // identities of the restored plain parsers (Arkime skips registering the same callable twice)
    let parsers = s
        .parsers
        .iter()
        .filter_map(|p| p.parser.as_ref())
        .filter_map(|p| (&**p as &dyn std::any::Any).downcast_ref::<PyParser>())
        .filter(|p| p.cb.is_some() && p.ident != 0)
        .map(|p| p.ident)
        .collect();
    s.ext = Some(Box::new(PySess { handle: new_handle(), attrs, outstanding: 0, parsers }));
    true
}

/// Parser return value -> `ParserRc` (non-int = 0 like Arkime; -1 unregisters).
fn rc_of(r: &Bound<'_, PyAny>) -> ParserRc {
    if !r.is_instance_of::<pyo3::types::PyInt>() {
        return ParserRc::Continue;
    }
    match r.extract::<i64>() {
        Ok(-1) => ParserRc::Unregister,
        Ok(n) if n > 0 => ParserRc::Consumed(n as usize),
        Ok(_) => ParserRc::Continue,
        Err(_) => ParserRc::Unregister, // PyLong_AsLong overflow returns -1
    }
}

fn run_save_list(s: &mut Session, final_: bool, pre: bool) {
    attach(|py| {
        let list = with_reg(|reg| {
            let l = if pre { &reg.pre_save } else { &reg.save };
            l.iter().map(|&i| (reg.cbs[i].obj.clone_ref(py), reg.cbs[i].script)).collect::<Vec<_>>()
        });
        let h = sess_state(s).handle;
        let _g = SessGuard::push(h, s as *mut Session);
        for (obj, script) in list {
            call(py, &obj, script, if pre { "pre_save" } else { "save" }, (h, final_ as i64));
        }
    });
}

fn hook_pre_save(s: &mut Session, final_: bool) {
    if HAS_PRE_SAVE.load(Ordering::Relaxed) {
        run_save_list(s, final_, true);
    }
}

fn hook_save(s: &mut Session, final_: bool) {
    if HAS_SAVE.load(Ordering::Relaxed) {
        run_save_list(s, final_, false);
    }
}

fn hook_hold(s: Session) -> Option<Session> {
    let (h, out) = match s.ext.as_ref().and_then(|b| b.downcast_ref::<PySess>()) {
        Some(st) => (st.handle, st.outstanding),
        None => return Some(s),
    };
    if out == 0 {
        return Some(s);
    }
    HELD.lock().unwrap().insert(h, (held_owner(), s));
    None
}

fn hook_released(all: bool) -> Vec<Session> {
    if !all && N_RELEASED.load(Ordering::Relaxed) == 0 {
        return Vec::new();
    }
    // only this thread's sessions (per-shard: their Python objects live in this thread's interpreter)
    let slot = held_owner();
    let mut held = HELD.lock().unwrap();
    let mut out = Vec::new();
    {
        let mut rel = RELEASED.lock().unwrap();
        rel.retain(|h| match held.get(h) {
            Some((sl, _)) if *sl == slot => {
                out.push(held.remove(h).unwrap().1);
                false
            }
            Some(_) => true,
            None => false,
        });
        N_RELEASED.store(rel.len(), Ordering::Relaxed);
    }
    if all {
        let mut rest: Vec<u64> = held.iter().filter(|(_, (sl, _))| *sl == slot).map(|(h, _)| *h).collect();
        if !rest.is_empty() {
            println!("WARNING - python: {} session(s) still incref'd at end of input; saving them anyway", rest.len());
            rest.sort();
            out.extend(rest.into_iter().map(|h| held.remove(&h).unwrap().1));
        }
    }
    out
}

fn hook_free(s: &mut Session) {
    if let Some(e) = s.ext.take() {
        attach(|_py| drop(e));
    }
}

/// Packet callback trampoline (`arkime_python_packet_cb`).
fn packet_run(dec: &mut Decoder, p: &mut Packet, off: usize, len: i32, is_ip: bool, t: u16) -> Rc {
    let idx = with_reg(|reg| if is_ip { reg.ip.get(&t).copied() } else { reg.ether.get(&t).copied() });
    let Some(idx) = idx else { return Rc::DoProcess };
    let decp = dec as *mut Decoder;
    let pktp = p as *mut Packet;
    attach(|py| {
        let Some((obj, script)) = cb_get(py, idx) else { return Rc::DoProcess };
        let (start, end) = {
            let p = unsafe { &*pktp };
            let s = off.min(p.buf.len());
            (s, (s + len.max(0) as usize).min(p.buf.len()))
        };
        let Ok((mv, addr)) = memview(py, unsafe { &(&(*pktp).buf)[start..end] }) else { return Rc::DoProcess };
        let (ph, bh, pushed) = with_ctx(|c| {
            if let Some(pc) = c.pkts.iter_mut().rev().find(|x| x.pkt == pktp) {
                pc.regions.push((addr, end - start, start));
                (pc.handle, pc.batch, false)
            } else {
                let (ph, bh) = (new_handle(), new_handle());
                c.pkts.push(PktCtx { handle: ph, batch: bh, dec: decp, pkt: pktp, regions: vec![(addr, end - start, start)] });
                (ph, bh, true)
            }
        });
        let r = call(py, &obj, script, if is_ip { "ip_cb" } else { "ethernet_cb" }, (bh, ph, &mv, len as i64));
        with_ctx(|c| {
            if let Some(i) = c.pkts.iter().rposition(|x| x.handle == ph) {
                if pushed {
                    c.pkts.remove(i);
                } else if let Some(j) = c.pkts[i].regions.iter().rposition(|r| r.0 == addr) {
                    c.pkts[i].regions.remove(j);
                }
            }
        });
        release(&mv);
        match r {
            Some(v) if v.is_instance_of::<pyo3::types::PyInt>() => match v.extract::<i64>().ok().and_then(Rc::from_i64) {
                Some(Rc::DontProcessOrFree) => Rc::DontProcess, // Python can't keep the packet
                Some(rc) => rc,
                None => {
                    println!("WARNING - python {}: packet callback returned invalid PacketRC {v}", script_name(script));
                    Rc::Corrupt
                }
            },
            _ => Rc::DoProcess, // None / non-int / exception == 0 (Arkime)
        }
    })
}

// ---------------------------------------------------------------------------------------------------------
// Initialisation and script loading
// ---------------------------------------------------------------------------------------------------------

fn run_script(py: Python<'_>, path: &str) -> bool {
    let src = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            println!("Error opening '{path}': {e}");
            return false;
        }
    };
    let idx = with_reg(|reg| {
        reg.scripts.push(path.to_string());
        (reg.scripts.len() - 1) as u32
    });
    if !replaying() {
        SCRIPT_PATHS.lock().unwrap().push(path.to_string());
    }
    let _g = ScriptGuard::set(idx);
    let r = (|| -> PyResult<()> {
        let main = py.import("__main__")?;
        let globals: Bound<'_, PyDict> = main.dict();
        let set_file = !globals.contains("__file__")?;
        if set_file {
            globals.set_item("__file__", path)?;
        }
        // C API compile (not builtins.compile/exec): on a free-threaded build the builtins do not immortalize
        // code constants, and every shard thread touching the same int/float/bytes constant then contends on
        // its atomic reference count (2x CPU for 2 threads on a byte loop, bench/RESULTS.md §4b)
        let csrc =
            std::ffi::CString::new(src).map_err(|_| pyo3::exceptions::PyValueError::new_err("source code string cannot contain null bytes"))?;
        let cpath = std::ffi::CString::new(path).map_err(|_| pyo3::exceptions::PyValueError::new_err("path contains a null byte"))?;
        // SAFETY: attached; both strings outlive the calls; returned references are owned (or NULL + error set)
        let r = unsafe {
            let code = pyo3::ffi::Py_CompileStringExFlags(csrc.as_ptr(), cpath.as_ptr(), pyo3::ffi::Py_file_input, std::ptr::null_mut(), -1);
            if code.is_null() {
                Err(PyErr::fetch(py))
            } else {
                let code = Bound::from_owned_ptr(py, code);
                let r = pyo3::ffi::PyEval_EvalCode(code.as_ptr(), globals.as_ptr(), globals.as_ptr());
                if r.is_null() { Err(PyErr::fetch(py)) } else { Ok(Bound::from_owned_ptr(py, r)) }
            }
        };
        if set_file {
            let _ = globals.del_item("__file__");
        }
        r.map(|_| ())
    })();
    if let Err(e) = r {
        report(py, idx, "load", &e);
        println!("Error loading '{path}'");
        return false;
    }
    true
}

fn load_with(ctx: &mut ParserInit, paths: &[String]) {
    if paths.is_empty() {
        return;
    }
    // The second cast only changes the lifetime (clippy sees the same type, the borrow checker does not).
    #[allow(clippy::unnecessary_cast)]
    LOAD.with(|c| c.set(ctx as *mut ParserInit as *mut ParserInit<'static>));
    attach(|py| {
        for p in paths {
            run_script(py, p);
        }
    });
    LOAD.with(|c| c.set(std::ptr::null_mut()));
}

/// `arkime_python_init`: reads `disablePython` (default true), installs the heap counter and starts Python.
/// Returns false when Python is disabled.
pub fn init(cfg: &Config) -> bool {
    if cfg.raw.boolean("disablePython", true) {
        return false;
    }
    if enabled() {
        return true;
    }
    let m = cfg.raw.str("pythonMode", Some("single")).unwrap_or_default();
    let mode = match m.as_str() {
        "single" => Mode::Single,
        "per-shard" if cfg!(Py_3_12) => Mode::PerShard,
        "per-shard" => {
            eprintln!("ERROR - pythonMode=per-shard needs Python >= 3.12 (isolated sub-interpreters); this build uses an older Python");
            std::process::exit(1);
        }
        "free-threaded" if cfg!(Py_GIL_DISABLED) => Mode::FreeThreaded,
        "free-threaded" => {
            eprintln!(
                "ERROR - pythonMode=free-threaded needs ark-ingest built against a free-threaded CPython (Py_GIL_DISABLED, e.g. python3.14t: PYO3_PYTHON=python3.14t cargo build); this build has a GIL"
            );
            std::process::exit(1);
        }
        other => {
            eprintln!("ERROR - Unknown pythonMode '{other}' (single, per-shard, free-threaded)");
            std::process::exit(1);
        }
    };
    let _ = MODE.set(mode);
    PARITY_NAMES.store(cfg.raw.boolean("pythonCallbackNameKeys", false), Ordering::Relaxed);
    alloc::install();
    pyo3::append_to_inittab!(arkime_mod);
    pyo3::append_to_inittab!(arkime_session_mod);
    pyo3::append_to_inittab!(arkime_packet_mod);
    Python::initialize();
    ENABLED.store(true, Ordering::Relaxed);
    true
}

use api::{arkime_mod, arkime_packet_mod, arkime_session_mod};

/// `.py` files in `parsersDir` (sorted, `disableParsers` respected), like `arkime_parsers_load`.
pub fn load_parsers_dir(ctx: &mut ParserInit) {
    if !enabled() {
        return;
    }
    let dirs = ctx.cfg.raw.str_list("parsersDir", Some(&format!("{CONFIG_PREFIX}/parsers"))).unwrap_or_default();
    let disabled = ctx.cfg.raw.str_list("disableParsers", Some("arp.so")).unwrap_or_default();
    let mut seen: HashSet<String> = disabled.into_iter().collect();
    let mut paths = Vec::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.') && n.ends_with(".py"))
            .collect();
        names.sort();
        for n in names {
            if seen.insert(n.clone()) {
                paths.push(format!("{}/{n}", d.trim_end_matches('/')));
            }
        }
    }
    load_with(ctx, &paths);
}

/// `.py` entries of the `plugins` list, searched in `pluginsDir` (`arkime_plugins_load`).
pub fn load_plugins(ctx: &mut ParserInit) {
    let list = ctx.cfg.raw.str_list("plugins", None).unwrap_or_default();
    let dirs = ctx.cfg.raw.str_list("pluginsDir", Some(&format!("{CONFIG_PREFIX}/plugins"))).unwrap_or_default();
    let mut paths = Vec::new();
    for name in list.iter().filter(|n| n.ends_with(".py")) {
        if !enabled() {
            println!("WARNING - plugin '{name}' has unknown extension");
            continue;
        }
        match dirs.iter().map(|d| format!("{}/{name}", d.trim_end_matches('/'))).find(|p| std::path::Path::new(p).exists()) {
            Some(p) => paths.push(p),
            None => println!("WARNING - plugin '{name}' not found"),
        }
    }
    load_with(ctx, &paths);
}

/// Install the engine hooks once all scripts are loaded.
pub fn install_hooks() {
    if !enabled() {
        return;
    }
    let (pre, save, ether, ip) = {
        let regs = REGS.lock().unwrap();
        let r = &regs[0];
        (!r.pre_save.is_empty(), !r.save.is_empty(), r.ether.keys().copied().collect::<Vec<_>>(), r.ip.keys().copied().collect::<Vec<_>>())
    };
    HAS_PRE_SAVE.store(pre, Ordering::Relaxed);
    HAS_SAVE.store(save, Ordering::Relaxed);
    // Python per-session state goes into spill records and checkpoints (pickled)
    crate::spill::register_parser::<PyParser>();
    crate::spill::register_ext(ext_encode, ext_decode);
    crate::parsers::set_session_hooks(SessionHooks {
        pre_save: hook_pre_save,
        save: hook_save,
        hold: hook_hold,
        released: hook_released,
        free: hook_free,
    });
    if !ether.is_empty() || !ip.is_empty() {
        let mut h = PacketHooks { ether: Box::new([false; 65536]), ip: [false; 256], run: packet_run };
        for t in ether {
            h.ether[t as usize] = true;
        }
        for t in ip {
            h.ip[t as usize & 0xff] = true;
        }
        crate::decode::set_packet_hooks(h);
    }
}

/// Bytes currently allocated by Python (0 when Python is disabled).
pub fn python_heap_bytes() -> u64 {
    alloc::heap_bytes()
}

/// Flush Python's stdio buffers (scripts that print) and return a one-line summary for the final stats.
pub fn finish() -> Option<String> {
    if !enabled() {
        return None;
    }
    attach(|py| {
        if let Ok(sys) = py.import("sys") {
            for f in ["stdout", "stderr"] {
                let _ = sys.getattr(f).and_then(|o| o.call_method0("flush"));
            }
        }
    });
    let st = STATS.lock().unwrap();
    let per: Vec<String> = st
        .iter()
        .enumerate()
        .filter(|(_, s)| s.calls > 0)
        .map(|(i, s)| {
            format!("{}:calls={},errors={},ms={:.1}", script_name(i as u32).rsplit('/').next().unwrap_or(""), s.calls, s.errors, s.nanos as f64 / 1e6)
        })
        .collect();
    Some(format!(
        "python: heap_bytes={} heap_peak_bytes={} callbacks={} errors={} held={} [{}]",
        alloc::heap_bytes(),
        alloc::heap_peak_bytes(),
        CALLS.load(Ordering::Relaxed),
        ERRORS.load(Ordering::Relaxed),
        HELD.lock().unwrap().len(),
        per.join(" ")
    ))
}

// ---------------------------------------------------------------------------------------------------------
// pythonMode=per-shard: one isolated sub-interpreter (own GIL) per callback thread
// ---------------------------------------------------------------------------------------------------------

#[cfg(Py_3_12)]
mod subinterp {
    use std::cell::Cell;
    use std::sync::Mutex;

    use pyo3::ffi;
    use pyo3::prelude::*;

    use super::{REGS, REPLAY, Registry, SCRIPT_PATHS, SLOT};

    /// Sub-interpreters (slot, interpreter) not bound to a live thread, reused by the next thread.
    static POOL: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

    /// This thread's binding: its thread state in its sub-interpreter (dropped at thread exit).
    struct Bound {
        ts: *mut ffi::PyThreadState,
        slot: usize,
        interp: *mut ffi::PyInterpreterState,
    }

    impl Drop for Bound {
        fn drop(&mut self) {
            // SAFETY: our own thread state; cleared and deleted while attached, then the interpreter is
            // returned to the pool for another thread.
            unsafe {
                if ffi::Py_IsInitialized() == 0 {
                    return;
                }
                ffi::PyEval_RestoreThread(self.ts);
                Python::attach(flush_stdio);
                ffi::PyThreadState_Clear(self.ts);
                ffi::PyThreadState_DeleteCurrent();
            }
            POOL.lock().unwrap().push((self.slot, self.interp as usize));
        }
    }

    thread_local! {
        /// 0 = not decided, 1 = main interpreter, 2 = bound to a sub-interpreter
        static STATE: Cell<u8> = const { Cell::new(0) };
        static BOUND: std::cell::RefCell<Option<Bound>> = const { std::cell::RefCell::new(None) };
    }

    fn flush_stdio(py: Python<'_>) {
        if let Ok(sys) = py.import("sys") {
            for f in ["stdout", "stderr"] {
                let _ = sys.getattr(f).and_then(|o| o.call_method0("flush"));
            }
        }
    }

    /// This thread's sub-interpreter thread state (created on first use), or None when the thread uses the
    /// main interpreter (it already has a main-interpreter thread state, e.g. the thread that started Python).
    pub(super) fn thread_state() -> Option<*mut ffi::PyThreadState> {
        match STATE.with(|c| c.get()) {
            1 => return None,
            2 => return BOUND.with(|b| b.borrow().as_ref().map(|b| b.ts)),
            _ => {}
        }
        // SAFETY: plain query of this thread's gilstate binding.
        if unsafe { ffi::PyGILState_GetThisThreadState() }.is_null() {
            let b = bind();
            let ts = b.ts;
            SLOT.with(|c| c.set(b.slot));
            BOUND.with(|x| *x.borrow_mut() = Some(b));
            STATE.with(|c| c.set(2));
            Some(ts)
        } else {
            STATE.with(|c| c.set(1));
            None
        }
    }

    fn bind() -> Bound {
        let pooled = POOL.lock().unwrap().pop();
        if let Some((slot, interp)) = pooled {
            let interp = interp as *mut ffi::PyInterpreterState;
            // SAFETY: a fresh thread (no gilstate binding): the new thread state becomes its binding.
            let ts = unsafe { ffi::PyThreadState_New(interp) };
            return Bound { ts, slot, interp };
        }
        // SAFETY: the sequence below follows CPython's rules: the main GIL is held (through a temporary main
        // thread state) while the sub-interpreter is created; the temporary state is deleted so that the
        // thread's gilstate binding becomes the sub-interpreter thread state created afterwards.
        unsafe {
            let tmp = ffi::PyThreadState_New(ffi::PyInterpreterState_Main());
            ffi::PyEval_RestoreThread(tmp);
            let mut ts0: *mut ffi::PyThreadState = std::ptr::null_mut();
            let cfg = ffi::_PyInterpreterConfig_INIT;
            let st = ffi::Py_NewInterpreterFromConfig(&mut ts0, &cfg);
            if ffi::PyStatus_Exception(st) != 0 || ts0.is_null() {
                eprintln!("ERROR - pythonMode=per-shard: creating a sub-interpreter failed");
                std::process::exit(1);
            }
            let interp = ffi::PyThreadState_GetInterpreter(ts0);
            ffi::PyEval_SaveThread(); // detach ts0 (sub GIL)
            ffi::PyEval_RestoreThread(tmp); // main GIL again to delete tmp
            ffi::PyThreadState_Clear(tmp);
            ffi::PyThreadState_DeleteCurrent();
            let ts = ffi::PyThreadState_New(interp); // binds this thread's gilstate
            ffi::PyEval_RestoreThread(ts0);
            ffi::PyThreadState_Clear(ts0);
            ffi::PyThreadState_DeleteCurrent();
            let slot = {
                let mut regs = REGS.lock().unwrap();
                regs.push(Registry::default());
                regs.len() - 1
            };
            SLOT.with(|c| c.set(slot));
            ffi::PyEval_RestoreThread(ts);
            // Python::attach (not assume_attached): pyo3 must count this thread as attached so that drops are
            // immediate decrefs, never queued in its process-wide deferred pool. PyGILState_Ensure finds `ts`
            // bound and current: no-op.
            Python::attach(load);
            ffi::PyEval_SaveThread();
            Bound { ts, slot, interp }
        }
    }

    /// Install the modules and run every script in this (new) sub-interpreter; registrations stay local.
    fn load(py: Python<'_>) {
        if let Err(e) = super::api::install_modules(py) {
            eprintln!("ERROR - pythonMode=per-shard: installing the arkime modules failed: {e}");
            std::process::exit(1);
        }
        let paths = SCRIPT_PATHS.lock().unwrap().clone();
        REPLAY.with(|c| c.set(true));
        for p in &paths {
            super::run_script(py, p);
        }
        REPLAY.with(|c| c.set(false));
    }
}
