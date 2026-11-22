//! Memory accounting (PLAN §4.6.1): a tracking global allocator with per-subsystem tags, process RSS,
//! the configured budget and the resulting pressure level.
//!
//! The binary installs [`Tracking`] as `#[global_allocator]`; library users (tests) that do not still get
//! RSS-based accounting. Every thread carries a subsystem tag ([`Tag`]); allocations and frees are charged
//! to the tag of the thread that performs them (a buffer allocated by a shard and freed by the output
//! thread moves its bytes from `Session` to `Output`, which is what we want to see). Counters are batched
//! per thread (flushed every [`FLUSH`] bytes), so the global totals are exact up to `FLUSH x threads`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed};

/// Subsystem tags (thread-local, set at stage boundaries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Tag {
    Other = 0,
    /// pcap reader buffers, decoder (frag table), dispatch batches.
    Reader,
    /// session shards: session cores, field values, reassembly buffers, parser state, timers.
    Session,
    /// spill I/O buffers (compression scratch).
    Spill,
    /// document channel, sinks, ES bulk in flight.
    Output,
}

pub const NTAGS: usize = 5;
pub const TAG_NAMES: [&str; NTAGS] = ["other", "reader", "session", "spill", "output"];

const FLUSH: i64 = 64 * 1024;

static ENABLED: AtomicBool = AtomicBool::new(false);
static TOTAL: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicI64 = AtomicI64::new(0);
static BY_TAG: [AtomicI64; NTAGS] = [const { AtomicI64::new(0) }; NTAGS];

thread_local! {
    static TAG: Cell<u8> = const { Cell::new(0) };
    static PENDING: [Cell<i64>; NTAGS] = const { [const { Cell::new(0) }; NTAGS] };
}

#[inline]
fn charge(delta: i64) {
    let tag = TAG.try_with(|t| t.get()).unwrap_or(0) as usize;
    let flushed = PENDING
        .try_with(|p| {
            let c = &p[tag];
            let v = c.get() + delta;
            if v >= FLUSH || v <= -FLUSH {
                c.set(0);
                Some(v)
            } else {
                c.set(v);
                None
            }
        })
        .unwrap_or(Some(delta));
    if let Some(v) = flushed {
        BY_TAG[tag].fetch_add(v, Relaxed);
        let t = TOTAL.fetch_add(v, Relaxed) + v;
        if v > 0 {
            PEAK.fetch_max(t, Relaxed);
        }
    }
}

/// Counting wrapper around the system allocator.
pub struct Tracking;

unsafe impl GlobalAlloc for Tracking {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            charge(l.size() as i64);
        }
        p
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            charge(l.size() as i64);
        }
        p
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        charge(-(l.size() as i64));
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() {
            charge(new as i64 - l.size() as i64);
        }
        q
    }
}

/// Called once by a binary that installed [`Tracking`].
pub fn mark_enabled() {
    ENABLED.store(true, Relaxed);
}

/// True when the tracking allocator is installed (heap numbers are meaningful).
pub fn enabled() -> bool {
    ENABLED.load(Relaxed)
}

/// Set this thread's subsystem tag; returns the previous one.
pub fn set_tag(t: Tag) -> Tag {
    let old = TAG.with(|c| c.replace(t as u8));
    match old {
        1 => Tag::Reader,
        2 => Tag::Session,
        3 => Tag::Spill,
        4 => Tag::Output,
        _ => Tag::Other,
    }
}

/// Live heap bytes (all tags).
pub fn heap() -> i64 {
    TOTAL.load(Relaxed)
}

static EXTERNAL: std::sync::OnceLock<fn() -> u64> = std::sync::OnceLock::new();

/// Register a heap that does not go through the Rust allocator (the embedded Python heap).
pub fn set_external_heap(f: fn() -> u64) {
    let _ = EXTERNAL.set(f);
}

/// Bytes of the external (Python) heap.
pub fn external_heap() -> i64 {
    EXTERNAL.get().map(|f| f() as i64).unwrap_or(0)
}

/// Rust heap + external heap.
fn heap_all() -> i64 {
    heap() + external_heap()
}

static BUDGET: std::sync::OnceLock<Budget> = std::sync::OnceLock::new();

/// Install the process budget (first call wins) and start the RSS sampler thread.
pub fn install_budget(limit: u64) -> &'static Budget {
    let b = BUDGET.get_or_init(|| Budget::new(limit));
    static SAMPLER: std::sync::Once = std::sync::Once::new();
    SAMPLER.call_once(|| {
        let _ = std::thread::Builder::new().name("mem-sampler".into()).spawn(|| {
            set_tag(Tag::Other);
            loop {
                if let Some(b) = BUDGET.get() {
                    b.sample();
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
    });
    b
}

/// The process budget (None before `install_budget`).
pub fn budget() -> Option<&'static Budget> {
    BUDGET.get()
}

/// Resolve a `memoryBudget` setting: absolute size, or a percentage of the cgroup limit (host RAM if none).
pub fn resolve_budget(setting: &str) -> u64 {
    let base = cgroup_limit().filter(|&l| l < host_ram()).unwrap_or_else(host_ram);
    parse_size(setting, base).unwrap_or(base / 10 * 8)
}

pub fn heap_peak() -> i64 {
    PEAK.load(Relaxed)
}

pub fn heap_by_tag() -> [i64; NTAGS] {
    std::array::from_fn(|i| BY_TAG[i].load(Relaxed))
}

/// Anonymous resident memory of the process in bytes (`/proc/self/statm` resident - shared): what the
/// budget controls. File-backed pages (mapped GeoIP databases, the binary) are reclaimable page cache.
pub fn rss() -> u64 {
    let Ok(s) = std::fs::read_to_string("/proc/self/statm") else { return 0 };
    let mut it = s.split_whitespace().skip(1).map(|x| x.parse::<u64>().unwrap_or(0));
    let (res, shared) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    res.saturating_sub(shared) * page_size()
}

/// Peak RSS (`VmHWM`) in bytes.
pub fn rss_peak() -> u64 {
    let Ok(s) = std::fs::read_to_string("/proc/self/status") else { return 0 };
    for l in s.lines() {
        if let Some(v) = l.strip_prefix("VmHWM:") {
            return v.trim().trim_end_matches("kB").trim().parse::<u64>().unwrap_or(0) * 1024;
        }
    }
    0
}

fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if p > 0 { p as u64 } else { 4096 }
}

/// Return freed heap memory to the OS (glibc `malloc_trim`).
pub fn trim() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim is thread safe.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Limit glibc malloc arenas (fewer arenas = less fragmentation with many threads).
pub fn limit_arenas(n: i32) {
    #[cfg(target_env = "gnu")]
    // SAFETY: mallopt is safe to call before threads allocate heavily.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, n);
    }
}

/// cgroup v2 `memory.max` of this process (None when unlimited or unknown).
pub fn cgroup_limit() -> Option<u64> {
    let cg = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = cg.lines().find_map(|l| l.strip_prefix("0::"))?.trim().to_string();
    // Walk up the hierarchy: the tightest limit wins.
    let mut best: Option<u64> = None;
    let mut p = std::path::PathBuf::from(format!("/sys/fs/cgroup{path}"));
    loop {
        if let Ok(v) = std::fs::read_to_string(p.join("memory.max"))
            && let Ok(n) = v.trim().parse::<u64>()
        {
            best = Some(best.map_or(n, |b| b.min(n)));
        }
        if !p.pop() || p.as_os_str().len() <= "/sys/fs/cgroup".len() {
            break;
        }
    }
    best
}

/// Physical memory of the host.
pub fn host_ram() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
    if pages > 0 { pages as u64 * page_size() } else { 8 << 30 }
}

/// Parse a size like `512M`, `2G`, `1.5g`, `80%` (of `base`), or plain bytes.
pub fn parse_size(s: &str, base: u64) -> Option<u64> {
    let s = s.trim();
    if let Some(p) = s.strip_suffix('%') {
        let f: f64 = p.trim().parse().ok()?;
        return Some((base as f64 * f / 100.0) as u64);
    }
    let (num, mul) = match s.chars().last()?.to_ascii_lowercase() {
        'k' => (&s[..s.len() - 1], 1u64 << 10),
        'm' => (&s[..s.len() - 1], 1 << 20),
        'g' => (&s[..s.len() - 1], 1 << 30),
        't' => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    let f: f64 = num.trim().parse().ok()?;
    Some((f * mul as f64) as u64)
}

/// Memory pressure levels (PLAN §4.6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pressure {
    /// < 70 %
    Normal,
    /// 70-90 %: spill idle sessions
    Spill,
    /// 90-100 %: also stop admitting input
    Block,
    /// > 100 %: hard block of producers, spill everything spillable
    Hard,
}

static RSS_MARGIN: AtomicU64 = AtomicU64::new(0);

/// `memoryRssMargin` (fraction of the budget, default 0.15): how far the process RSS may exceed the
/// counted bytes before RSS, not the counted bytes, determines the pressure (see [`Budget::used`]).
pub fn set_rss_margin(f: f64) {
    RSS_MARGIN.store(f.clamp(0.0, 10.0).to_bits(), Relaxed);
}

fn rss_margin() -> f64 {
    match RSS_MARGIN.load(Relaxed) {
        0 => 0.15,
        b => f64::from_bits(b),
    }
}

/// The process-wide budget and its current use.
pub struct Budget {
    pub limit: u64,
    /// Last RSS sample (refreshed by [`Budget::sample`]).
    rss: AtomicU64,
    /// Heap value at the time of the last RSS sample: RSS is extrapolated by the heap delta in between.
    rss_heap: AtomicI64,
    /// Resident memory that is not heap (data segments, thread stacks, allocator metadata), measured
    /// when the budget is installed.
    base: AtomicI64,
    pub spill_at: f64,
    pub block_at: f64,
}

impl Budget {
    pub fn new(limit: u64) -> Budget {
        let b = Budget { limit, rss: AtomicU64::new(0), rss_heap: AtomicI64::new(0), base: AtomicI64::new(0), spill_at: 0.70, block_at: 0.90 };
        b.sample();
        b.base.store((b.rss.load(Relaxed) as i64 - heap_all()).max(0), Relaxed);
        b
    }

    /// Estimated RSS now: the last sample plus heap growth since.
    pub fn rss_estimate(&self) -> u64 {
        let r = self.rss.load(Relaxed) as i64;
        if enabled() { (r + heap_all() - self.rss_heap.load(Relaxed)).max(0) as u64 } else { r as u64 }
    }

    /// True when RSS (allocator fragmentation) rather than the counted bytes drives the pressure.
    pub fn rss_bound(&self) -> bool {
        enabled() && self.rss_estimate() as i64 - self.margin() > self.counted()
    }

    fn margin(&self) -> i64 {
        (self.limit as f64 * rss_margin()) as i64
    }

    fn counted(&self) -> i64 {
        heap_all() + self.base.load(Relaxed)
    }

    /// Refresh the RSS sample (a /proc read; call every few ms, not per packet).
    pub fn sample(&self) {
        self.rss_heap.store(heap_all(), Relaxed);
        self.rss.store(rss(), Relaxed);
    }

    /// Bytes in use for the pressure levels. With the tracking allocator: the counted live bytes
    /// (heap + Python heap + the non-heap baseline), unless the RSS exceeds them by more than
    /// `memoryRssMargin` × budget (fragmentation: freed memory the allocator has not returned), then
    /// RSS minus that margin. Counted bytes go down as soon as sessions are spilled, so spilling stops
    /// at the target instead of chasing an RSS that frees slowly; the RSS term keeps the process
    /// under its cgroup limit (default budget 80% of it + 15% margin = 92%). Without the tracking
    /// allocator: RSS.
    pub fn used(&self) -> u64 {
        if !enabled() {
            return self.rss.load(Relaxed);
        }
        self.counted().max(self.rss_estimate() as i64 - self.margin()).max(0) as u64
    }

    pub fn ratio(&self) -> f64 {
        if self.limit == 0 { 0.0 } else { self.used() as f64 / self.limit as f64 }
    }

    pub fn pressure(&self) -> Pressure {
        let r = self.ratio();
        if r >= 1.0 {
            Pressure::Hard
        } else if r >= self.block_at {
            Pressure::Block
        } else if r >= self.spill_at {
            Pressure::Spill
        } else {
            Pressure::Normal
        }
    }

    /// Bytes above the spill threshold (what spilling should free).
    pub fn excess(&self, target: f64) -> u64 {
        let t = (self.limit as f64 * target) as u64;
        self.used().saturating_sub(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("2G", 0), Some(2 << 30));
        assert_eq!(parse_size("512m", 0), Some(512 << 20));
        assert_eq!(parse_size("80%", 1000), Some(800));
        assert_eq!(parse_size("1234", 0), Some(1234));
        assert_eq!(parse_size("x", 0), None);
    }
}
