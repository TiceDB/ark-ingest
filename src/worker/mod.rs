//! `ark-ingest worker`: the long-lived, lease-driven ingest process (PLAN §4.1, §4.3, §4.6.4, §4.10).
//!
//! The worker pulls stream leases from the coordinator (`/v1/lease`), processes each lease on its own
//! thread (`stream::run_lease`), heartbeats every ≤10 s with the lease generation (a 409 fences the
//! lease: the worker stops writing), and commits each batch with `complete` once every document is
//! acknowledged. Open sessions are held across files in checkpoints on the shared filesystem.
//! SIGTERM: stop admitting input, checkpoint, release the leases, exit.

pub mod ckptfile;
pub mod coord;
pub mod counters;
pub mod input;
pub mod metrics;
pub mod reenrich;
pub mod stream;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use coord::{CoordError, Coordinator};
use metrics::Metrics;
use stream::Ctx;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static METRICS: std::sync::OnceLock<Metrics> = std::sync::OnceLock::new();

extern "C" fn on_signal(_: libc::c_int) {
    SHUTDOWN.store(true, Relaxed);
}

fn usage() -> ! {
    eprintln!(
        "usage: ark-ingest worker -c <config.ini> --coordinator <url> [--class <name>] [--worker-id <id>]\n\
         \x20   [--memory-budget <bytes|NN%>] [--spill-dir <dir>] [--streams N] [--checkpoint-dir <dir>]\n\
         \x20   [--metrics-listen <host:port>] [--max-files N] [--exit-when-idle <seconds>] [-o key=value ...]\n\
         \n  Environment fallbacks: ARK_CONFIG, ARK_COORDINATOR_URL, ARK_WORKER_CLASS, ARK_WORKER_ID,\n\
         \x20 ARK_MEMORY_BUDGET, ARK_SPILL_DIR, ARK_STREAMS_PER_WORKER, ARK_CHECKPOINT_DIR, ARK_METRICS_LISTEN"
    );
    std::process::exit(2);
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

pub fn main(args: &[String]) -> i32 {
    let mut cfg_path = env("ARK_CONFIG");
    let mut coord_url = env("ARK_COORDINATOR_URL");
    let mut class = env("ARK_WORKER_CLASS").unwrap_or_else(|| "standard".into());
    let mut worker_id =
        env("ARK_WORKER_ID").or_else(|| env("HOSTNAME")).unwrap_or_else(|| format!("{}-{}", crate::esout::system_hostname(), std::process::id()));
    let mut budget = env("ARK_MEMORY_BUDGET");
    let mut spill_dir = env("ARK_SPILL_DIR");
    let mut streams: usize = env("ARK_STREAMS_PER_WORKER").and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut ckpt_dir = env("ARK_CHECKPOINT_DIR");
    let mut metrics_listen = env("ARK_METRICS_LISTEN").or_else(|| Some("0.0.0.0:9300".into()));
    let mut max_files: Option<u32> = None;
    let mut idle_exit: Option<u64> = None;
    let mut overrides: Vec<String> = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut val = || {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        match a {
            "-c" | "--config" => cfg_path = Some(val()),
            "--coordinator" => coord_url = Some(val()),
            "--class" => class = val(),
            "--worker-id" => worker_id = val(),
            "--memory-budget" => budget = Some(val()),
            "--spill-dir" => spill_dir = Some(val()),
            "--streams" => streams = val().parse().unwrap_or_else(|_| usage()),
            "--checkpoint-dir" => ckpt_dir = Some(val()),
            "--metrics-listen" => metrics_listen = Some(val()),
            "--no-metrics" => metrics_listen = None,
            "--max-files" => max_files = Some(val().parse().unwrap_or_else(|_| usage())),
            "--exit-when-idle" => idle_exit = Some(val().parse().unwrap_or_else(|_| usage())),
            "-o" | "--option" => overrides.push(val()),
            "-h" | "--help" => usage(),
            o => {
                eprintln!("unknown worker option {o}");
                usage();
            }
        }
        i += 1;
    }
    let (Some(cfg_path), Some(coord_url)) = (cfg_path, coord_url) else { usage() };
    let mut text = match std::fs::read_to_string(&cfg_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ERROR - can't read {cfg_path}: {e}");
            return 1;
        }
    };
    // worker settings go into [default]; the lease adds a [<node>] section after it
    let mut extra = String::new();
    if let Some(b) = &budget {
        extra.push_str(&format!("memoryBudget={b}\n"));
    }
    if let Some(d) = &spill_dir {
        extra.push_str(&format!("spillDir={d}\n"));
    }
    for o in &overrides {
        if !o.contains('=') {
            eprintln!("ERROR - -o requires key=value, got '{o}'");
            return 2;
        }
        extra.push_str(o);
        extra.push('\n');
    }
    if !extra.is_empty() {
        text.push_str("\n[default]\n");
        text.push_str(&extra);
    }
    let base = match crate::config::Config::from_text(&text, "ark-worker") {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR - {e}");
            return 1;
        }
    };
    let ckpt_root = ckpt_dir.or_else(|| base.raw.str("checkpointDir", None)).unwrap_or_else(|| "/data/arkime/checkpoints".into());
    if let Err(e) = std::fs::create_dir_all(&ckpt_root) {
        eprintln!("ERROR - checkpoint dir {ckpt_root}: {e}");
        return 1;
    }
    // global init once (fields, parsers, geo, WISE, rules) and the budget
    if let Err(e) = crate::engine::init_globals(&base) {
        eprintln!("ERROR - {e}");
        return 1;
    }
    if let Some(m) = base.raw.str("memoryRssMargin", None).and_then(|v| v.trim().parse::<f64>().ok()) {
        crate::mem::set_rss_margin(m);
    }
    crate::mem::install_budget(crate::mem::resolve_budget(&base.memory_budget));

    // SAFETY: installing async-signal-safe handlers that only store an atomic.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
    let metrics: &'static Metrics = METRICS.get_or_init(Metrics::default);
    if let Some(l) = &metrics_listen
        && let Err(e) = metrics::serve(l, metrics, worker_id.clone(), class.clone())
    {
        eprintln!("WARNING - metrics endpoint {l}: {e}");
    }
    let counters = match counters::CounterWriter::from_config(&base.raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ERROR - {e}");
            return 1;
        }
    };
    let pg_cluster = counters.is_some();
    let ctx = Arc::new(Ctx {
        coord: Coordinator::new(&coord_url, &worker_id),
        cfg_text: text,
        class: class.clone(),
        ckpt_root: ckpt_root.into(),
        metrics,
        shutdown: &SHUTDOWN,
        budget_released: Mutex::new(HashSet::new()),
        fields_done: Mutex::new(HashSet::new()),
        late_handed_back: Mutex::new(HashSet::new()),
        counters,
    });
    eprintln!("INFO - worker {worker_id} class {class} streams {streams} coordinator {coord_url}");
    let active = Arc::new(AtomicUsize::new(0));
    let mut handles: Vec<std::thread::JoinHandle<()>> = vec![];
    let mut idle_since = Instant::now();
    let mut backoff = Duration::from_millis(500);
    while !SHUTDOWN.load(Relaxed) {
        handles.retain(|h| !h.is_finished());
        let free = streams.saturating_sub(active.load(Relaxed));
        if free > 0 {
            let got = ctx.coord.lease(&class, free as u32, max_files, pg_cluster);
            if let (Ok((_, rows)), Some(cw)) = (&got, &ctx.counters)
                && !rows.is_empty()
            {
                let ids = cw.apply(rows);
                eprintln!("INFO - wrote {}/{} merged files doc counters handed out by the coordinator", ids.len(), rows.len());
                if !ids.is_empty()
                    && let Err(e) = ctx.coord.counters_applied(&ids)
                {
                    eprintln!("WARNING - acknowledging files doc counters: {e}");
                }
            }
            match got.map(|(l, _)| l) {
                Ok(leases) if !leases.is_empty() => {
                    backoff = Duration::from_millis(500);
                    for l in leases {
                        active.fetch_add(1, Relaxed);
                        let (ctx, active) = (ctx.clone(), active.clone());
                        let h = std::thread::Builder::new()
                            .name(format!("lease-{}", l.stream))
                            .spawn(move || {
                                stream::run_lease(&ctx, l);
                                active.fetch_sub(1, Relaxed);
                            })
                            .expect("lease thread");
                        handles.push(h);
                    }
                    continue;
                }
                Ok(_) => {}
                Err(CoordError::Transport(e)) | Err(CoordError::Status(_, e)) | Err(CoordError::Stale(e)) => {
                    eprintln!("WARNING - lease request failed: {e}");
                }
            }
        }
        if active.load(Relaxed) > 0 {
            idle_since = Instant::now();
        } else if idle_exit.is_some_and(|s| idle_since.elapsed().as_secs() >= s) {
            eprintln!("INFO - idle for {}s, exiting", idle_exit.unwrap());
            break;
        }
        let t0 = Instant::now();
        let busy = active.load(Relaxed);
        while t0.elapsed() < backoff && !SHUTDOWN.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
            if active.load(Relaxed) < busy {
                break; // a lease finished: ask for more work now
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(2));
    }
    if SHUTDOWN.load(Relaxed) {
        eprintln!("INFO - shutting down: checkpointing and releasing {} lease(s)", active.load(Relaxed));
    }
    for h in handles {
        let _ = h.join();
    }
    if let Some(line) = crate::engine::python_finish() {
        eprintln!("INFO - {line}");
    }
    0
}
