//! Wires reader -> decoder -> shard -> document sink.

use std::io::Write;
use std::sync::Arc;

use crate::config::Config;
use crate::corefields;
use crate::db::Doc;
use crate::decode::Decoder;
use crate::field::{self, FieldRegistry};
use crate::geo::{self, GeoDb};
use crate::packet::Packet;
use crate::parsers::{self, Classifiers, ParserInit};
use crate::reader::PcapReader;
use crate::shard::Shard;

/// Receives finished session documents.
pub trait DocSink {
    fn doc(&mut self, d: Doc);
}

/// Collects documents in memory (tests, embedding).
#[derive(Default)]
pub struct VecSink(pub Vec<Doc>);

impl DocSink for VecSink {
    fn doc(&mut self, d: Doc) {
        self.0.push(d);
    }
}

/// Arkime `--tests` output on a writer (stderr in the CLI).
pub struct TestsSink<W: Write> {
    w: W,
    n: usize,
}

impl<W: Write> TestsSink<W> {
    pub fn new(mut w: W) -> Self {
        let _ = w.write_all(b"{\"sessions3\": [\n");
        TestsSink { w, n: 0 }
    }
    pub fn finish(mut self) -> W {
        let _ = self.w.write_all(b"]}\n");
        let _ = self.w.flush();
        self.w
    }
}

impl<W: Write> DocSink for TestsSink<W> {
    fn doc(&mut self, d: Doc) {
        self.n += 1;
        let mut out = Vec::with_capacity(d.body.len() + 128);
        out.extend_from_slice(if self.n == 1 { b"  " } else { b"  ," });
        out.extend_from_slice(b"{\"header\":{\"index\":{\"_index\":\"");
        out.extend_from_slice(d.index.as_bytes());
        out.push(b'"');
        if let Some(id) = &d.id {
            out.extend_from_slice(b", \"_id\": \"");
            out.extend_from_slice(id.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"}},\n  \"body\":");
        out.extend_from_slice(&d.body);
        out.extend_from_slice(b"}\n");
        let _ = self.w.write_all(&out);
    }
}

/// One-time global initialisation (field registry, classifiers, geo). Idempotent.
pub fn init_globals(cfg: &Config) -> Result<(), String> {
    if field::try_registry().is_some() {
        return Ok(());
    }
    let mut reg = FieldRegistry::new();
    let core = corefields::define_pre_parsers(&mut reg);
    let mut cls = Classifiers::default();
    #[cfg(feature = "python")]
    crate::python::init(cfg);
    {
        let mut ctx = ParserInit { fields: &mut reg, cfg, classifiers: &mut cls };
        parsers::init_all(&mut ctx);
        #[cfg(feature = "python")]
        crate::python::load_parsers_dir(&mut ctx);
    }
    let custom: Vec<(String, String)> = cfg
        .raw
        .section_keys("custom-fields")
        .into_iter()
        .filter_map(|k| cfg.raw.section_str("custom-fields", &k).map(|v| (k, v)))
        .collect();
    corefields::define_post_parsers(&mut reg, core, &custom);
    #[cfg(feature = "python")]
    {
        let mut ctx = ParserInit { fields: &mut reg, cfg, classifiers: &mut cls };
        crate::python::load_plugins(&mut ctx);
    }
    reg.finalize();
    field::install(reg);
    parsers::install(cls);
    #[cfg(feature = "python")]
    crate::python::install_hooks();
    let g = GeoDb::load(&cfg.geo_country, &cfg.geo_asn, cfg.rir_file.as_deref(), cfg.oui_file.as_deref())?;
    geo::install(g);
    // plugins (WISE bootstraps its fields), extraOps/override/packet-drop tables, rules, then the remap table
    crate::wise::init(cfg)?;
    crate::ipconf::init(cfg, &cfg.extra_ops)?;
    crate::rules::init(cfg)?;
    crate::fieldops::load_remap(cfg);
    Ok(())
}

/// Bytes currently held by the embedded Python heap (0 without Python).
pub fn python_heap_bytes() -> u64 {
    #[cfg(feature = "python")]
    return crate::python::python_heap_bytes();
    #[cfg(not(feature = "python"))]
    0
}

/// One-line Python summary for the final stats (None when Python is off); flushes Python's stdio.
pub fn python_finish() -> Option<String> {
    #[cfg(feature = "python")]
    return crate::python::finish();
    #[cfg(not(feature = "python"))]
    None
}

/// Per input file results (Arkime `offlineInfo` lastPackets/lastBytes/lastPacketTime).
#[derive(Default, Debug, Clone)]
pub struct FileResult {
    pub records: u64,
    pub bytes: u64,
    pub last_ts: Option<(i64, i64)>,
}

/// Totals over the whole stream.
#[derive(Default, Debug, Clone)]
pub struct StreamTotals {
    pub packets_read: u64,
    pub bytes_read: u64,
    pub skipped_oversize: u64,
    pub truncated_tail_bytes: u64,
    pub read_errors: u64,
}

/// Observer of decoded packets that may emit its own documents (flow export decoding, `src/flows`).
pub trait PacketTap {
    fn packet(&mut self, p: &Packet, sink: &mut dyn DocSink);
    fn finish(&mut self, sink: &mut dyn DocSink);
    /// Documents emitted and their JSON bytes.
    fn docs(&self) -> (u64, u64);
    fn summary(&self) -> String;
}

pub struct Engine {
    /// Optional packet observer (None unless configured, e.g. `flowCollectorPorts`).
    pub tap: Option<Box<dyn PacketTap>>,
    pub cfg: Arc<Config>,
    pub decoder: Decoder,
    pub shard: Shard,
    pending: Vec<Packet>,
    pub totals: StreamTotals,
    /// Called every few thousand packets and at the end of each file (stats publishing).
    pub tick: Option<Box<dyn FnMut(&Engine)>>,
    /// Read records with caplen > 0xffff (cut to 0xffff) instead of skipping them (rewrite storage).
    pub keep_oversize: bool,
}

impl Engine {
    pub fn new(cfg: Config) -> Result<Engine, String> {
        init_globals(&cfg)?;
        let cfg = Arc::new(cfg);
        Ok(Engine {
            decoder: Decoder::new(cfg.clone()),
            shard: Shard::new(cfg.clone()),
            cfg,
            pending: Vec::new(),
            totals: StreamTotals::default(),
            tick: None,
            keep_oversize: false,
            tap: None,
        })
    }

    fn drain(&mut self, sink: &mut dyn DocSink) {
        for d in self.shard.docs.drain(..) {
            sink.doc(d);
        }
    }

    /// Feed one raw record.
    pub fn packet(&mut self, p: Packet, sink: &mut dyn DocSink) {
        self.decoder.batch(p, &mut self.pending);
        let pend = std::mem::take(&mut self.pending);
        for p in pend {
            if let Some(t) = &mut self.tap {
                t.packet(&p, sink);
            }
            self.shard.process_commands();
            self.shard.process_packet(p);
            self.drain(sink);
        }
    }

    /// Process a whole file as part of the current stream (sessions continue across files).
    pub fn file(&mut self, path: &str, file_idx: u32, sink: &mut dyn DocSink) -> Result<FileResult, String> {
        let mut r = PcapReader::open(path).map_err(|e| format!("{path}: {e}"))?;
        let mut res = self.stream(&mut r, file_idx, sink);
        let st = &r.stats;
        if let Some(e) = &st.error {
            eprintln!("WARNING - {path}: {e}");
            self.totals.read_errors += 1;
        }
        if st.truncated_tail_bytes > 0 {
            eprintln!("WARNING - {path}: dropped {} bytes of truncated tail", st.truncated_tail_bytes);
        }
        self.totals.skipped_oversize += st.skipped_oversize;
        self.totals.truncated_tail_bytes += st.truncated_tail_bytes;
        res.bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        self.run_tick();
        Ok(res)
    }

    fn run_tick(&mut self) {
        if let Some(mut t) = self.tick.take() {
            t(self);
            self.tick = Some(t);
        }
    }

    /// Process every record of an already opened reader.
    pub fn stream(&mut self, r: &mut PcapReader, file_idx: u32, sink: &mut dyn DocSink) -> FileResult {
        r.read_truncated_packets = self.cfg.read_truncated_packets;
        r.keep_oversize = self.keep_oversize;
        let mut res = FileResult::default();
        while let Some(rec) = r.next_record() {
            res.records += 1;
            res.last_ts = Some((rec.ts_sec, rec.ts_usec));
            self.totals.packets_read += 1;
            self.totals.bytes_read += rec.data.len() as u64;
            let mut p = Packet::new(rec.data, rec.ts_sec, rec.ts_usec, rec.pos, file_idx, rec.dlt);
            p.orig_len = rec.orig_len;
            p.oversize = rec.oversize;
            self.packet(p, sink);
            if res.records & 0xfff == 0 {
                self.run_tick();
            }
        }
        res
    }

    /// End of stream: save all sessions.
    pub fn finish(&mut self, sink: &mut dyn DocSink) {
        self.shard.flush();
        self.drain(sink);
        if let Some(t) = &mut self.tap {
            t.finish(sink);
        }
        self.run_tick();
    }
}
