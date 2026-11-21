//! Python heap accounting.
//!
//! The RAW domain allocator (plain `malloc` in CPython's default build) is wrapped and counted with
//! `malloc_usable_size`, and pymalloc's arena allocator (which backs the MEM and OBJ domains) is wrapped and
//! counted by arena size. pymalloc hands requests above 512 bytes to `PyMem_RawMalloc`, so together these two
//! hooks see every byte of the Python heap. Both wrappers are pure pass-throughs (no headers), so blocks
//! allocated before installation are freed correctly; they are installed before `Py_InitializeEx` anyway.
//! With `PYTHONMALLOC=malloc` the MEM and OBJ domains are plain `malloc` too and are wrapped the same way.

use std::ffi::c_void;
use std::sync::atomic::{AtomicI64, Ordering};

use pyo3::ffi;

static CUR: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicI64 = AtomicI64::new(0);

unsafe extern "C" {
    fn malloc_usable_size(p: *mut c_void) -> usize;
}

#[inline]
fn add(n: i64) {
    let v = CUR.fetch_add(n, Ordering::Relaxed) + n;
    if n > 0 && v > PEAK.load(Ordering::Relaxed) {
        PEAK.fetch_max(v, Ordering::Relaxed);
    }
}

#[inline]
fn usable(p: *mut c_void) -> i64 {
    if p.is_null() { 0 } else { unsafe { malloc_usable_size(p) as i64 } }
}

// One saved previous allocator per wrapped domain; `ctx` of our wrapper points at it.
static mut PREV: [ffi::PyMemAllocatorEx; 3] =
    [ffi::PyMemAllocatorEx { ctx: std::ptr::null_mut(), malloc: None, calloc: None, realloc: None, free: None }; 3];
static mut PREV_ARENA: ffi::PyObjectArenaAllocator = ffi::PyObjectArenaAllocator { ctx: std::ptr::null_mut(), alloc: None, free: None };

#[inline]
fn prev(ctx: *mut c_void) -> &'static ffi::PyMemAllocatorEx {
    unsafe { &*(ctx as *const ffi::PyMemAllocatorEx) }
}

extern "C" fn w_malloc(ctx: *mut c_void, n: usize) -> *mut c_void {
    let p = prev(ctx);
    let r = (p.malloc.unwrap())(p.ctx, n);
    add(usable(r));
    r
}

extern "C" fn w_calloc(ctx: *mut c_void, ne: usize, es: usize) -> *mut c_void {
    let p = prev(ctx);
    let r = (p.calloc.unwrap())(p.ctx, ne, es);
    add(usable(r));
    r
}

extern "C" fn w_realloc(ctx: *mut c_void, ptr: *mut c_void, n: usize) -> *mut c_void {
    let p = prev(ctx);
    let old = usable(ptr);
    let r = (p.realloc.unwrap())(p.ctx, ptr, n);
    if !r.is_null() {
        add(usable(r) - old);
    }
    r
}

extern "C" fn w_free(ctx: *mut c_void, ptr: *mut c_void) {
    let p = prev(ctx);
    add(-usable(ptr));
    (p.free.unwrap())(p.ctx, ptr)
}

extern "C" fn w_arena_alloc(ctx: *mut c_void, size: usize) -> *mut c_void {
    let p = unsafe { &*(ctx as *const ffi::PyObjectArenaAllocator) };
    let r = (p.alloc.unwrap())(p.ctx, size);
    if !r.is_null() {
        add(size as i64);
    }
    r
}

extern "C" fn w_arena_free(ctx: *mut c_void, ptr: *mut c_void, size: usize) {
    let p = unsafe { &*(ctx as *const ffi::PyObjectArenaAllocator) };
    if !ptr.is_null() {
        add(-(size as i64));
    }
    (p.free.unwrap())(p.ctx, ptr, size)
}

/// Install the counting wrappers. Must run once, before `Py_InitializeEx`.
pub fn install() {
    use ffi::PyMemAllocatorDomain::*;
    let all_malloc = std::env::var("PYTHONMALLOC").map(|v| v == "malloc").unwrap_or(false);
    let domains: &[(usize, ffi::PyMemAllocatorDomain)] =
        if all_malloc { &[(0, PYMEM_DOMAIN_RAW), (1, PYMEM_DOMAIN_MEM), (2, PYMEM_DOMAIN_OBJ)] } else { &[(0, PYMEM_DOMAIN_RAW)] };
    if let Ok(v) = std::env::var("PYTHONMALLOC")
        && v != "malloc"
    {
        eprintln!("WARNING - PYTHONMALLOC={v}: python heap accounting covers only the RAW domain");
    }
    unsafe {
        let prev_tab = &raw mut PREV;
        for &(i, d) in domains {
            let slot = (prev_tab as *mut ffi::PyMemAllocatorEx).add(i);
            ffi::PyMem_GetAllocator(d, slot);
            let mut w = ffi::PyMemAllocatorEx {
                ctx: slot as *mut c_void,
                malloc: Some(w_malloc),
                calloc: Some(w_calloc),
                realloc: Some(w_realloc),
                free: Some(w_free),
            };
            ffi::PyMem_SetAllocator(d, &mut w);
        }
        let pa = &raw mut PREV_ARENA;
        ffi::PyObject_GetArenaAllocator(pa);
        let mut w = ffi::PyObjectArenaAllocator { ctx: pa as *mut c_void, alloc: Some(w_arena_alloc), free: Some(w_arena_free) };
        ffi::PyObject_SetArenaAllocator(&mut w);
    }
}

/// Bytes currently allocated by the Python heap (RAW blocks + pymalloc arenas).
pub fn heap_bytes() -> u64 {
    CUR.load(Ordering::Relaxed).max(0) as u64
}

/// High-water mark of `heap_bytes`.
pub fn heap_peak_bytes() -> u64 {
    PEAK.load(Ordering::Relaxed).max(0) as u64
}
