use std::process::exit;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use ark_ingest::config::Config;
use ark_ingest::db::{DocCtx, IdMode};
use ark_ingest::engine::{Engine, TestsSink};
use ark_ingest::esout::{self, DryrunSink, EsClient, EsDocSink, EsOptions, FilesTable, InputFile, LiveCounters, StatsThread};
use ark_ingest::field;
use ark_ingest::mem;
use ark_ingest::writer::{self, Storage};

#[global_allocator]
static ALLOC: mem::Tracking = mem::Tracking;

/// `--mem-report`: one line with heap/RSS numbers and bytes per open session at end of input.
fn mem_report(e: &Engine) {
    let (s, f) = (e.mem_start, e.mem_eof);
    let n = f.sessions.max(1) as f64;
    let mut tags: Vec<String> = mem::TAG_NAMES.iter().zip(mem::heap_by_tag()).map(|(n, v)| format!("{n}={v}")).collect();
    tags.push(format!("python={}", mem::external_heap()));
    let t = e.shard_totals();
    println!(
        "mem: slot={}B session={}B interned={} sessions_at_eof={} heap_start={} heap_eof={} heap_peak={} rss_start={} rss_eof={} rss_peak={} heap_per_session={:.1} rss_per_session={:.1} tags={{{}}} budget={} spill_writes={} spill_restores={} spilled_at_end={} unspillable={} unspillable_bytes={} unspillable_total={} blocked_ms={} shards={}",
        ark_ingest::shard::layout_sizes().0,
        ark_ingest::shard::layout_sizes().1,
        field::interned(),
        f.sessions,
        s.heap,
        f.heap,
        mem::heap_peak(),
        s.rss,
        f.rss,
        mem::rss_peak(),
        (f.heap - s.heap) as f64 / n,
        (f.rss as f64 - s.rss as f64) / n,
        tags.join(","),
        mem::budget().map_or(0, |b| b.limit),
        t.spill_writes,
        t.spill_restores,
        t.spilled,
        t.unspillable,
        t.unspillable_bytes,
        t.unspillable_total,
        e.blocked_ms,
        e.nshards
    );
}

fn usage() -> ! {
    eprintln!(
        "usage: ark-ingest worker ... (lease-driven worker, `ark-ingest worker --help`)\n       ark-ingest reenrich ... (WISE backfill job, `ark-ingest reenrich --help`)\n       ark-ingest [--tests | --dryrun] [--flows netflow|ipfix|sflow|nfcapd|auto] -c <arkime.ini> [-n <node>] [--stats-json <path>] [-o key=value ...] [--index-group N] -r <file> [-r <file> ...]\n\
         \n  default mode writes to Elasticsearch (config `elasticsearch`, `prefix`);\n\
         \x20 --tests   Arkime --tests JSON on stderr\n\
         \x20 --dryrun  build every document exactly like ES mode, send nothing\n\
         \x20 --threads N    session shards (packetThreads)\n\
         \x20 --spill-force  spill every session to disk after each of its packets (test)\n\
         \x20 --mem-report   print heap/RSS per session and spill counters at the end"
    );
    exit(2);
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    Tests,
    Dryrun,
    Es,
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("ERROR - {msg}");
    exit(1);
}

fn main() {
    mem::mark_enabled();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("worker") {
        exit(ark_ingest::worker::main(&args[1..]));
    }
    if args.first().map(|s| s.as_str()) == Some("reenrich") {
        exit(ark_ingest::worker::reenrich::main(&args[1..]));
    }
    let mut cfg_path = None;
    let mut node = "test".to_string();
    let mut files = Vec::new();
    let mut mode = Mode::Es;
    let mut stats_json: Option<String> = None;
    let mut mem_rep = false;
    let mut tags: Vec<String> = Vec::new();
    let mut ops: Vec<String> = Vec::new();
    let mut overrides: Vec<String> = Vec::new();
    let mut flows: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut val = || {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        match a {
            "--tests" => mode = Mode::Tests,
            "--dryrun" => mode = Mode::Dryrun,
            "-c" | "--config" => cfg_path = Some(val()),
            "-n" | "--node" => node = val(),
            "-r" | "--pcapfile" => files.push(val()),
            "-o" | "--option" => overrides.push(val()),
            "--stats-json" => stats_json = Some(val()),
            "--mem-report" => mem_rep = true,
            "--spill-force" => overrides.push("spillForce=true".into()),
            "--threads" => overrides.push(format!("packetThreads={}", val())),
            "--flows" => flows = Some(val()),
            // grouped index layout for a single worker (PLAN §4.11): `<prefix>g<NNN>_sessions3-*`
            "--index-group" => {
                let g = val();
                overrides.push("indexMode=grouped".into());
                overrides.push(format!("indexGroup={g}"));
            }
            "-t" | "--tag" | "--tags" => tags.push(val()),
            "--op" => ops.push(val()),
            // accepted for command-line compatibility with capture
            "--flush" | "--insecure" | "-q" | "--quiet" => {}
            "-h" | "--help" => usage(),
            o => {
                eprintln!("unknown option {o}");
                usage();
            }
        }
        i += 1;
    }
    let Some(cfg_path) = cfg_path else { usage() };
    if files.is_empty() {
        usage();
    }
    let mut text = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| die(format!("can't read {cfg_path}: {e}")));
    // `-o key=value` overrides everything (like Arkime): appended to the node section, which wins.
    if let Some(f) = &flows
        && f != "auto"
    {
        overrides.insert(0, format!("flowFormats={}", f.replace(',', ";")));
    }
    if !overrides.is_empty() {
        text.push_str(&format!("\n[{node}]\n"));
        for o in &overrides {
            if !o.contains('=') {
                die(format!("-o requires key=value, got '{o}'"));
            }
            text.push_str(o);
            text.push('\n');
        }
    }
    let mut cfg = Config::from_text(&text, &node).unwrap_or_else(|e| die(e));
    cfg.extra_tags.extend(tags);
    cfg.extra_ops.extend(ops);

    if flows.is_some() {
        use ark_ingest::flows::cli::{OutMode, run};
        let m = match mode {
            Mode::Tests => OutMode::Tests,
            Mode::Dryrun => OutMode::Dryrun,
            Mode::Es => OutMode::Es,
        };
        exit(run(cfg, &files, m, stats_json.as_deref()));
    }
    if mode == Mode::Tests {
        run_tests(cfg, &files, mem_rep);
        return;
    }
    exit(run_output(cfg, &files, mode, stats_json.as_deref(), mem_rep));
}

fn run_tests(cfg: Config, files: &[String], mem_rep: bool) {
    let mut engine = Engine::new(cfg).unwrap_or_else(|e| die(e));
    install_flow_tap(&mut engine);
    // Documents go to stderr in Arkime's --tests format; diagnostics are buffered to stdout.
    let stderr = std::io::BufWriter::with_capacity(1 << 20, std::io::stderr());
    let mut sink = TestsSink::new(stderr);
    for (idx, f) in files.iter().enumerate() {
        if let Err(e) = engine.file(f, idx as u32, &mut sink) {
            println!("ERROR - {e}");
        }
    }
    engine.finish(&mut sink);
    sink.finish();
    if let Some(line) = ark_ingest::engine::python_finish() {
        println!("{line}");
    }
    if mem_rep {
        mem_report(&engine);
    }
}

const RC_NAMES: [&str; 11] = [
    "do_process",
    "ip_dropped",
    "overload_dropped",
    "corrupt",
    "unknown_ether",
    "unknown_ip",
    "ipport_dropped",
    "dont_process",
    "dont_process_or_free",
    "duplicate_dropped",
    "frag",
];

/// A files doc close update: (bytes, packets, last packet time).
type SectionClose = (u64, u64, Option<(i64, i64)>);

/// ES and dry-run modes. Returns the process exit code.
fn run_output(cfg: Config, files: &[String], mode: Mode, stats_json: Option<&str>, mem_rep: bool) -> i32 {
    let t0 = std::time::Instant::now();
    let id_mode = match cfg.raw.str("idMode", Some("deterministic")).unwrap_or_default().as_str() {
        "deterministic" => IdMode::Deterministic,
        "arkime" | "random" => IdMode::Arkime,
        o => die(format!("idMode must be deterministic or arkime, not '{o}'")),
    };
    let by_path = match cfg.raw.str("idProvenance", Some("content")).unwrap_or_default().as_str() {
        "content" => false,
        "path" => true,
        o => die(format!("idProvenance must be content or path, not '{o}'")),
    };
    let opt = EsOptions::from_config(&cfg);
    let node = cfg.node_name.clone();

    // ---- ES startup (db.c arkime_db_init order): check, sequence, stats, fields
    let es: Option<Arc<EsClient>> = if mode == Mode::Es {
        let c = EsClient::new(&cfg, opt.clone()).unwrap_or_else(|e| die(e));
        let ver = c.check_db().unwrap_or_else(|e| die(e));
        eprintln!(
            "INFO - {} database version {ver}, sessions output {}",
            if c.pg.is_some() { ark_ingest::pgdb::redact_url(&c.opt.cluster_url) } else { c.opt.url.clone() },
            c.doc_output()
        );
        c.seed_sequence().unwrap_or_else(|e| die(e));
        let existing = c.load_fields().unwrap_or_else(|e| die(e));
        field::set_preloaded(existing);
        Some(Arc::new(c))
    } else {
        None
    };

    let table = Arc::new(Mutex::new(FilesTable::default()));
    let storage = Storage::new(&cfg, table.clone(), es.clone()).unwrap_or_else(|e| die(e));
    let mut engine = Engine::new(cfg).unwrap_or_else(|e| die(e));
    install_flow_tap(&mut engine);
    if let Some(c) = &es {
        let existing = field::preloaded().cloned().unwrap_or_default();
        match c.register_fields(&existing) {
            Ok((a, u)) => eprintln!("INFO - fields: {a} registered, {u} updated, {} already present", existing.len()),
            Err(e) => die(e),
        }
        // fields created later (WISE replies) go to the fields index too
        let c2 = Arc::downgrade(c);
        field::on_new_field(Box::new(move |i| {
            if let Some(c) = c2.upgrade() {
                c.register_runtime_field(i)
            }
        }));
    }

    engine.keep_oversize = storage.keeps_oversize();
    {
        let st = storage.clone();
        let wf: ark_ingest::engine::WriterFactory = Arc::new(move || Box::new(st.clone()));
        let mut ctx = DocCtx::new(id_mode, &node, true);
        ctx.packet_pos_hook = storage.packet_pos_hook();
        engine.set_output(Some(wf), ctx);
    }

    let live = Arc::new(LiveCounters::default());
    {
        let live = live.clone();
        let mut last = std::time::Instant::now();
        engine.tick = Some(Box::new(move |e: &Engine| {
            if last.elapsed().as_millis() < 500 {
                // cheap counters every tick; the session scan at most twice a second
                publish_counters(&live, e, false);
                return;
            }
            last = std::time::Instant::now();
            publish_counters(&live, e, true);
        }));
    }
    let stats = es.as_ref().map(|c| StatsThread::start(c.clone(), live.clone()).unwrap_or_else(|e| die(e)));

    let mut es_sink = es.as_ref().map(|c| EsDocSink { es: c.clone(), docs: 0 });
    let mut dry_sink = DryrunSink::default();
    let mut file_errors = 0u64;
    // file index of the next input (a multi-section pcapng uses one per section, Arkime 7)
    let mut next_idx = 0usize;
    for f in files.iter() {
        let idx = next_idx;
        let abs = std::fs::canonicalize(f).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| f.clone());
        let size = std::fs::metadata(&abs).map(|m| m.len()).unwrap_or(0);
        let prov = if by_path {
            esout::path_fingerprint(&abs, size)
        } else {
            esout::quick_fingerprint(&abs).unwrap_or_else(|_| esout::path_fingerprint(&abs, size))
        };
        let (info, sections) = writer::sniff_input_sections(&abs, es.as_ref().is_some_and(|c| c.arkime7_files()));
        // dev7: every pcapng section is its own files doc (slot) of the same file, read in place
        let nslots = sections.len().max(1);
        next_idx += nslots;
        {
            let mut t = table.lock().unwrap();
            if t.files.len() < idx + nslots {
                t.files.resize(idx + nslots, InputFile::default());
            }
            for k in 0..nslots {
                engine.add_provenance(prov);
                t.files[idx + k].name = abs.clone();
                t.files[idx + k].size = size;
                t.files[idx + k].interface_offsets = sections.get(k).map(|s| s.offsets.clone());
            }
        }
        for k in 0..nslots {
            storage.set_input((idx + k) as u32, info);
            if k > 0 {
                engine.set_input_name((idx + k) as u32, &abs);
            }
        }
        if sections.len() > 1 {
            engine.section_starts = sections.iter().map(|s| s.start).collect();
        }
        let res = match &mut es_sink {
            Some(s) => engine.file(&abs, idx as u32, s),
            None => engine.file(&abs, idx as u32, &mut dry_sink),
        };
        match res {
            Ok(r) => {
                // rewritten outputs of this input: shards drained, then flush + fsync + files close update
                // before it counts as done
                match &mut es_sink {
                    Some(s) => engine.sync(s),
                    None => engine.sync(&mut dry_sink),
                }
                for k in 0..nslots {
                    if let Err(e) = storage.finish_input((idx + k) as u32) {
                        eprintln!("ERROR - {e}");
                        file_errors += 1;
                    }
                }
                if let Some(c) = &es {
                    // per section: dev7's per-slot bytes (read chunks), packets and last packet time
                    let per: Vec<SectionClose> = if sections.len() > 1 {
                        let b = ark_ingest::reader::section_bytes(&sections, r.bytes);
                        r.sections.iter().zip(b).map(|(&(n, t), b)| (b, n, t)).collect()
                    } else {
                        vec![(r.bytes, r.records, r.last_ts)]
                    };
                    for (k, (bytes, recs, last)) in per.into_iter().enumerate() {
                        let fi = table.lock().unwrap().files[idx + k].clone();
                        if let Err(e) = c.update_file(&fi, bytes, recs, last) {
                            eprintln!("ERROR - {e}");
                            file_errors += 1;
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("ERROR - {e}");
                file_errors += 1;
            }
        }
    }
    match &mut es_sink {
        Some(s) => engine.finish(s),
        None => engine.finish(&mut dry_sink),
    }
    if let Some(line) = ark_ingest::engine::python_finish() {
        eprintln!("INFO - {line}");
    }
    // outputs reopened for late packets (fragments completed by a later input)
    if let Err(e) = storage.finish() {
        eprintln!("ERROR - {e}");
        file_errors += 1;
    }
    let rw = storage.stats();
    if rw.files > 0 {
        eprintln!("INFO - rewrite: {} file(s), {} packets, {} truncated to 65535", rw.files, rw.packets, rw.truncated);
    }
    publish_counters(&live, &engine, true);
    if mem_rep {
        mem_report(&engine);
    }

    // ---- drain: every doc acknowledged (or dead-lettered) before the final stats/refresh
    let sink_out = es.as_ref().map(|c| c.doc_output());
    let sink_stats = if let Some(c) = &es {
        c.flush_docs();
        while c.pending_docs() > 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if let Some(st) = stats {
            st.finish();
        }
        c.refresh();
        Some(c.doc_stats())
    } else {
        None
    };
    drop(es_sink);
    engine.release_writers();
    // the storage (and the writers it handed out) holds a client reference for the files docs
    drop(storage);
    if let Some(c) = es {
        match Arc::try_unwrap(c) {
            Ok(c) => {
                let _ = c.finish();
            }
            Err(_) => eprintln!("WARNING - ES client still referenced at exit"),
        }
    }
    let create_error = table.lock().unwrap().error.clone();

    // ---- accounting: packets_read = packets_in_sessions + sum(discards)
    let d = &engine.decoder.stats;
    let mut discards: Vec<(String, u64)> = Vec::new();
    for (k, &n) in d.discards.iter().enumerate() {
        if n > 0 {
            discards.push((RC_NAMES[k].to_string(), n));
        }
    }
    let decode_disc: u64 = d.discards.iter().sum();
    let frag_other = engine.totals.packets_read.saturating_sub(d.emitted + decode_disc);
    let frags_pending = engine.decoder.frags_pending();
    if frags_pending > 0 {
        discards.push(("ip_fragments_incomplete".into(), frags_pending));
    }
    if frag_other > frags_pending {
        // fragments merged into a reassembled datagram (counted once in sessions) or dropped by frag limits
        discards.push(("ip_fragments_merged_or_dropped".into(), frag_other - frags_pending));
    }
    let shard = &engine.shard_totals();
    // configured discards of the rules engine (_dontSaveSPI sessions, _dropBy* ops)
    for (k, n) in [("dont_save_spi", shard.dont_save_spi_packets), ("drop_by_rule", shard.drop_by_rule_packets)] {
        if n > 0 {
            discards.push((k.into(), n));
        }
    }
    let ruled = shard.dont_save_spi_packets + shard.drop_by_rule_packets;
    if d.emitted > shard.packets_in_sessions + ruled {
        discards.push(("no_session".into(), d.emitted - shard.packets_in_sessions - ruled));
    }
    let sum_disc: u64 = discards.iter().map(|x| x.1).sum();
    let balanced = engine.totals.packets_read == shard.packets_in_sessions + sum_disc;
    let tap_docs = engine.tap.as_ref().map(|t| t.docs().0).unwrap_or(0);
    if let Some(t) = &engine.tap {
        eprintln!("INFO - {}", t.summary());
    }
    let docs_built = shard.saved + tap_docs;
    let (ok, dup, dead) = match &sink_stats {
        Some(s) => (s.docs_ok, s.dup, s.dead_lettered),
        None => (0, 0, 0),
    };
    let mode_s = match (&mode, &sink_out) {
        (Mode::Es, Some(o)) => *o,
        (Mode::Es, None) => "es",
        _ => "dryrun",
    };
    let disc_s: Vec<String> = discards.iter().map(|(k, v)| format!("{k}={v}")).collect();
    if let Some((b, c, n, r)) = engine.strict_stats() {
        eprintln!(
            "INFO - timeoutMode=arkime-strict: {b} barriers for {n} packets ({:.2}%; maxStreams={} idle={} closing={} midsave={} timer={}), {c} sweep commands",
            100.0 * b as f64 / n.max(1) as f64,
            r[0],
            r[1],
            r[2],
            r[3],
            r[4]
        );
    }
    eprintln!(
        "ark-ingest: mode={mode_s} files={} packets_read={} packets_in_sessions={} discards={{{}}} balanced={} docs_built={} docs_ok={} docs_dup={} docs_dead_lettered={} elapsed={:.2}s",
        files.len(),
        engine.totals.packets_read,
        shard.packets_in_sessions,
        disc_s.join(","),
        balanced,
        docs_built,
        ok,
        dup,
        dead,
        t0.elapsed().as_secs_f64()
    );
    let mut rc = 0;
    if mode == Mode::Es && ok + dup + dead != docs_built {
        eprintln!("ERROR - accounting mismatch: {docs_built} docs built, {} resolved", ok + dup + dead);
        rc = 3;
    }
    if dead > 0 {
        eprintln!("ERROR - {dead} documents were dead-lettered");
        rc = 4;
    }
    if let Some(e) = &create_error {
        eprintln!("ERROR - files doc creation failed: {e}");
        rc = 5;
    }
    if file_errors > 0 && rc == 0 {
        rc = 6;
    }
    if let Some(p) = stats_json {
        let mut dj = serde_json::Map::new();
        for (k, v) in &discards {
            dj.insert(k.clone(), (*v).into());
        }
        let s = sink_stats.clone().unwrap_or_default();
        let j = serde_json::json!({
            "mode": mode_s,
            "node": node,
            "files": files.len(),
            "packets_read": engine.totals.packets_read,
            "bytes_read": engine.totals.bytes_read,
            "packets_in_sessions": shard.packets_in_sessions,
            "discards": dj,
            "balanced": balanced,
            "docs_built": docs_built,
            "doc_bytes": shard.saved_bytes,
            "docs_ok": ok,
            "docs_dup": dup,
            "docs_dead_lettered": dead,
            "bulks": s.bulks,
            "retries": s.retries,
            "bytes_sent_uncompressed": s.bytes_sent_uncompressed,
            "bytes_sent_compressed": s.bytes_sent_compressed,
            "file_errors": file_errors,
            "elapsed_s": t0.elapsed().as_secs_f64(),
            "exit_code": rc,
        });
        if let Err(e) = std::fs::write(p, format!("{j:#}\n")) {
            eprintln!("ERROR - can't write {p}: {e}");
            if rc == 0 {
                rc = 7;
            }
        }
    }
    rc
}

/// Flow export decoding inside pcap mode, only when `flowCollectorPorts` is configured.
fn install_flow_tap(engine: &mut Engine) {
    if let Some(t) = ark_ingest::flows::tap::FlowTap::from_config(&engine.cfg) {
        engine.tap = Some(Box::new(t));
    }
}

fn publish_counters(live: &LiveCounters, e: &Engine, scan: bool) {
    let r = Ordering::Relaxed;
    live.packets.store(e.totals.packets_read, r);
    live.bytes.store(e.totals.bytes_read, r);
    let t = e.shard_totals();
    live.written_bytes.store(t.written_bytes, r);
    live.sessions.store(t.saved, r);
    live.session_bytes.store(t.saved_bytes, r);
    live.frags_dropped.store(e.decoder.stats.dropped_frags, r);
    if scan {
        live.monitoring.store(t.sessions, r);
        live.frags.store(e.decoder.frags_pending(), r);
        for (a, c) in live.ses.iter().zip(t.ses) {
            a.store(c as u64, r);
        }
    }
}
