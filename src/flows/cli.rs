//! `ark-ingest --flows <format> -c cfg -n node -r file...`: flow sources only (no packet sessions).
//!
//! Inputs per `-r`: nfcapd files (detected by magic) or pcap/pcapng files of export datagrams
//! (UDP to `flowCollectorPorts`, default 2055;2056;4739;6343;9995;9996, `any` = every UDP datagram
//! that parses as an accepted format). Output like pcap mode: `--tests`, `--dryrun` or Elasticsearch.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::{Collector, nfcapd, transport_of, udp_of};
use crate::config::Config;
use crate::db::Doc;
use crate::decode::Decoder;
use crate::engine::{self, DocSink, TestsSink};
use crate::esout::{DryrunSink, EsClient, EsDocSink, EsOptions, LiveCounters, StatsThread};
use crate::field;
use crate::packet::Packet;
use crate::reader::PcapReader;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutMode {
    Tests,
    Dryrun,
    Es,
}

enum Sink {
    Tests(TestsSink<std::io::BufWriter<std::io::Stderr>>),
    Dry(DryrunSink),
    Es(EsDocSink),
}

impl DocSink for Sink {
    fn doc(&mut self, d: Doc) {
        match self {
            Sink::Tests(s) => s.doc(d),
            Sink::Dry(s) => s.doc(d),
            Sink::Es(s) => s.doc(d),
        }
    }
}

/// Diagnostics: stdout in `--tests` mode (stderr carries the documents), stderr otherwise.
fn note(mode: OutMode, s: String) {
    if mode == OutMode::Tests {
        println!("{s}");
    } else {
        eprintln!("{s}");
    }
}

/// Run the flow pipeline over `files`. `format`: netflow|v5|v9|ipfix|sflow|nfcapd|auto (comma list).
/// (`--flows <format>` is applied by the caller as `-o flowFormats=<format>`.)
pub fn run(cfg: Config, files: &[String], mode: OutMode, stats_json: Option<&str>) -> i32 {
    let t0 = std::time::Instant::now();
    if let Err(e) = engine::init_globals(&cfg) {
        eprintln!("ERROR - {e}");
        return 1;
    }
    let cfg = Arc::new(cfg);
    super::define_fields(&cfg);
    let es: Option<Arc<EsClient>> = if mode == OutMode::Es {
        let r = (|| -> Result<Arc<EsClient>, String> {
            let c = EsClient::new(&cfg, EsOptions::from_config(&cfg))?;
            let ver = c.check_db()?;
            eprintln!("INFO - {} database version {ver}", c.opt.url);
            c.seed_sequence()?;
            let existing = c.load_fields()?;
            field::set_preloaded(existing.clone());
            let (a, u) = c.register_fields(&existing)?;
            eprintln!("INFO - fields: {a} registered, {u} updated, {} already present", existing.len());
            Ok(Arc::new(c))
        })();
        match r {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("ERROR - {e}");
                return 1;
            }
        }
    } else {
        None
    };
    let live = Arc::new(LiveCounters::default());
    let stats = match &es {
        Some(c) => match StatsThread::start(c.clone(), live.clone()) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("ERROR - {e}");
                return 1;
            }
        },
        None => None,
    };
    let mut sink = match (&es, mode) {
        (Some(c), _) => Sink::Es(EsDocSink { es: c.clone(), docs: 0 }),
        (None, OutMode::Tests) => Sink::Tests(TestsSink::new(std::io::BufWriter::with_capacity(1 << 20, std::io::stderr()))),
        _ => Sink::Dry(DryrunSink::default()),
    };

    let mut col = Collector::new(cfg.clone());
    let mut dec = Decoder::new(cfg.clone());
    let (mut packets, mut bytes, mut not_udp, mut other_port, mut file_errors) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut nf_records = 0u64;
    for (idx, f) in files.iter().enumerate() {
        let mut head = [0u8; 4];
        let is_nf = std::fs::File::open(f).and_then(|mut h| std::io::Read::read_exact(&mut h, &mut head)).is_ok() && nfcapd::is_nfcapd(&head);
        if is_nf {
            let r = nfcapd::read(f, |recs| {
                nf_records += recs.len() as u64;
                let clock = recs.iter().map(|r| r.last_ms).max().unwrap_or(0);
                col.records(recs, clock, &mut sink);
            });
            match r {
                Ok(st) => note(
                    mode,
                    format!(
                        "INFO - {f}: nfcapd layout={} compression={}{} blocks={} records={} flow_records={} skipped={}",
                        st.layout,
                        st.compression,
                        if st.big_endian { " big-endian" } else { "" },
                        st.blocks,
                        st.records,
                        st.v3_records,
                        st.skipped_records
                    ),
                ),
                Err(e) => {
                    note(mode, format!("ERROR - {e}"));
                    file_errors += 1;
                }
            }
            continue;
        }
        let mut r = match PcapReader::open(f) {
            Ok(r) => r,
            Err(e) => {
                note(mode, format!("ERROR - {f}: {e}"));
                file_errors += 1;
                continue;
            }
        };
        let mut out = Vec::new();
        while let Some(rec) = r.next_record() {
            packets += 1;
            bytes += rec.data.len() as u64;
            dec.batch(Packet::new(rec.data, rec.ts_sec, rec.ts_usec, rec.pos, idx as u32, rec.dlt), &mut out);
            for p in out.drain(..) {
                match udp_of(&p) {
                    Some((src, _sp, dp, payload)) if col.wants_port(dp) => {
                        col.datagram(src, payload, p.ts_sec * 1000 + p.ts_usec / 1000, &mut sink);
                    }
                    Some(_) => other_port += 1,
                    None => match transport_of(&p) {
                        Some((src, dst, proto, dp, l4)) if col.wants_port(dp) => {
                            col.transport(src, dst, proto, l4, p.ts_sec * 1000 + p.ts_usec / 1000, &mut sink)
                        }
                        Some(_) => other_port += 1,
                        None => not_udp += 1,
                    },
                }
            }
            if packets & 0xfff == 0 {
                live.packets.store(packets, Ordering::Relaxed);
                live.bytes.store(bytes, Ordering::Relaxed);
                live.sessions.store(col.stats.docs, Ordering::Relaxed);
                live.session_bytes.store(col.stats.doc_bytes, Ordering::Relaxed);
            }
        }
        if let Some(e) = &r.stats.error {
            note(mode, format!("WARNING - {f}: {e}"));
            file_errors += 1;
        }
    }
    col.finish(&mut sink);
    live.packets.store(packets, Ordering::Relaxed);
    live.bytes.store(bytes, Ordering::Relaxed);
    live.sessions.store(col.stats.docs, Ordering::Relaxed);
    live.session_bytes.store(col.stats.doc_bytes, Ordering::Relaxed);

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
    if let Sink::Tests(t) = sink {
        t.finish();
    } else {
        drop(sink);
    }
    if let Some(c) = es
        && let Ok(c) = Arc::try_unwrap(c)
    {
        let _ = c.finish();
    }
    let decode_discards: u64 = dec.stats.discards.iter().sum();
    let (ok, dup, dead) = sink_stats.as_ref().map(|s| (s.docs_ok, s.dup, s.dead_lettered)).unwrap_or((0, 0, 0));
    let st = &col.stats;
    let mode_s = match mode {
        OutMode::Tests => "tests",
        OutMode::Dryrun => "dryrun",
        OutMode::Es => "es",
    };
    let line = format!(
        "ark-ingest flows: mode={mode_s} files={} packets_read={packets} not_udp={not_udp} other_port={other_port} decode_discards={decode_discards} nfcapd_records={nf_records} {} docs_ok={ok} docs_dup={dup} docs_dead_lettered={dead} elapsed={:.2}s",
        files.len(),
        st.line(),
        t0.elapsed().as_secs_f64()
    );
    if mode == OutMode::Tests {
        println!("{line}");
    } else {
        eprintln!("{line}");
    }
    let mut rc = 0;
    if mode == OutMode::Es && ok + dup + dead != st.docs {
        eprintln!("ERROR - accounting mismatch: {} docs built, {} resolved", st.docs, ok + dup + dead);
        rc = 3;
    }
    if dead > 0 {
        rc = 4;
    }
    if file_errors > 0 && rc == 0 {
        rc = 6;
    }
    if let Some(p) = stats_json {
        let j = serde_json::json!({
            "mode": mode_s, "files": files.len(), "packets_read": packets, "not_udp": not_udp,
            "other_port": other_port, "decode_discards": decode_discards, "nfcapd_records": nf_records,
            "datagrams": st.datagrams, "datagrams_unknown": st.datagrams_unknown,
            "datagrams_malformed": st.datagrams_malformed, "records": st.records, "records_no_ip": st.records_no_ip,
            "options_records": st.options_records, "templates": st.templates,
            "records_no_template": st.records_no_template, "orphan_bytes_dropped": st.orphan_bytes_dropped,
            "sflow_samples": st.sflow_samples, "sflow_counter_samples": st.sflow_counter_samples,
            "sflow_undecodable": st.sflow_undecodable,
            "sflow_unknown_records": st.sflow_unknown_records, "sflow_unknown_samples": st.sflow_unknown_samples,
            "tcp_sessions": st.tcp_sessions, "sctp_associations": st.sctp_associations,
            "stream_messages": st.stream_messages, "stream_resyncs": st.stream_resyncs,
            "stream_skipped_bytes": st.stream_skipped_bytes, "stream_unframed": st.stream_unframed, "merged": st.merged, "dedup_dropped": st.dedup_dropped,
            "docs_built": st.docs, "doc_bytes": st.doc_bytes, "docs_ok": ok, "docs_dup": dup,
            "docs_dead_lettered": dead, "file_errors": file_errors, "exit_code": rc,
            "elapsed_s": t0.elapsed().as_secs_f64(),
        });
        let _ = std::fs::write(p, format!("{j:#}\n"));
    }
    rc
}
