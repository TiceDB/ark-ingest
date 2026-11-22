//! PCAP storage (PLAN §4.13): in-place (writer-inplace.c) or rewrite into Arkime `writer-simple`
//! files (writer-simple.c, via `crates/arkime-pcap`), chosen per input file.
//!
//! Config (`[default]` / node section):
//! * `pcapWriteMethod` (alias `pcapStorage`, which wins): `inplace` | `rewrite` | `auto` (default).
//!   Arkime's `simple`/`simple-nodirect` mean `rewrite`. `auto` = in place for uncompressed classic
//!   pcap, rewrite for pcapng, `.gz`/`.zst` inputs, and from the first record with caplen > 65535 on.
//! * `pcapDir` (first entry), `rewriteNodeDir` (default true: files go to `<pcapDir>/<node>/`).
//! * `simpleCompression` (`zstd` default | `gzip` | `none`), `simpleZstdLevel`, `simpleGzipLevel`,
//!   `simpleCompressionBlockSize` (64000).
//! * `simpleEncoding` (`aes-256-ctr`), `simpleKEKId` (%y %m %d %H %N expanded like Arkime), `[keks]`,
//!   `simpleDEKEncoding` (`aes-192-cbc` default like Arkime | `aes-256-gcm`).
//! * `maxFileSizeG` (12), `maxFileTimeM` (0 = off; packet time, see DEVIATIONS.md), `rewriteFsync` (true).
//!
//! One output file per (input file, linktype); rotation by size/time opens the next one.
//! Durability: an output is closed by `finish()` -> flush -> fsync(file) -> fsync(dir) -> files doc
//! close `_update` (filesize, packets, finishTimestamp, ...). `Storage::finish_input` does this for
//! every output of an input file before the caller counts the input as done. A crash leaves a files
//! doc without `finishTimestamp`/`packets`: the file is partial (zstd frames are complete up to the
//! last flushed block; the viewer can read every packet whose block reached the disk).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::sync::{Arc, Mutex};

use arkime_pcap::{
    Compression, DEFAULT_BLOCK_SIZE, DekEncoding, Encryption, FileDocParams, Kek, PcapWriter as SimpleWriter, WriterOptions, arkime_file_name,
    files_close_update, files_doc,
};

use crate::config::Config;
use crate::esout::{EsClient, InplaceWriter, SharedFiles};
use crate::packet::Packet;
use crate::reader;
use crate::shard::{PcapWriter, Written};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageMode {
    Inplace,
    Rewrite,
    Auto,
}

impl StorageMode {
    pub fn from_config(cfg: &Config) -> Result<StorageMode, String> {
        let v = cfg.raw.str("pcapStorage", None).or_else(|| cfg.raw.str("pcapWriteMethod", None)).unwrap_or_else(|| "auto".into());
        match v.as_str() {
            "inplace" | "in-place" => Ok(StorageMode::Inplace),
            "rewrite" | "simple" | "simple-nodirect" => Ok(StorageMode::Rewrite),
            "auto" => Ok(StorageMode::Auto),
            o => Err(format!("pcapWriteMethod/pcapStorage must be inplace, rewrite or auto, not '{o}'")),
        }
    }
}

/// Settings of rewritten files.
#[derive(Clone, Debug)]
pub struct RewriteOptions {
    pub dir: String,
    pub node: String,
    pub compression: Compression,
    pub block_size: u32,
    pub encryption: Option<Encryption>,
    pub max_file_size_b: u64,
    pub max_file_time_s: u64,
    pub gap0: bool,
    pub fsync: bool,
}

fn now_utc_parts() -> (u32, u32, u32, u32) {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // arkime_file_name renders <node>-YYMMDD-<num>; reuse it to get the date digits.
    let n = arkime_file_name("", "x", secs, 0, "");
    let d = &n[3..9];
    let p = |i: usize| d[i..i + 2].parse::<u32>().unwrap_or(0);
    (p(0), p(2), p(4), ((secs / 3600) % 24) as u32)
}

/// writer-simple.c writer_simple_get_kekId: %y %m %d %H %N expansion.
fn expand_kek_id(id: &str, node: &str) -> String {
    if !id.contains('%') {
        return id.to_string();
    }
    let (y, m, d, h) = now_utc_parts();
    let mut out = String::new();
    let mut it = id.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('y') => out.push_str(&format!("{y:02}")),
            Some('m') => out.push_str(&format!("{m:02}")),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('H') => out.push_str(&format!("{h:02}")),
            Some('N') => out.push_str(node),
            Some(o) => {
                out.push('%');
                out.push(o);
            }
            None => {}
        }
    }
    out
}

impl RewriteOptions {
    pub fn from_config(cfg: &Config) -> Result<RewriteOptions, String> {
        let raw = &cfg.raw;
        let node = cfg.node_name.clone();
        let base = raw.str_list("pcapDir", None).unwrap_or_default().into_iter().find(|d| !d.is_empty()).unwrap_or_default();
        let dir = if base.is_empty() {
            String::new()
        } else if raw.boolean("rewriteNodeDir", true) {
            format!("{}/{node}", base.trim_end_matches('/'))
        } else {
            base.trim_end_matches('/').to_string()
        };
        let lvl = |k: &str, d: i32| raw.str(k, None).and_then(|v| v.trim().parse::<i32>().ok()).unwrap_or(d);
        let compression = match raw.str("simpleCompression", Some("zstd")).unwrap_or_default().as_str() {
            "zstd" => Compression::Zstd { level: lvl("simpleZstdLevel", 0) },
            "gzip" => Compression::Gzip { level: lvl("simpleGzipLevel", 3) },
            "none" | "" => Compression::None,
            o => return Err(format!("Unknown simpleCompression value {o}")),
        };
        let block_size = raw.int("simpleCompressionBlockSize", DEFAULT_BLOCK_SIZE, 8191, 0xfffff);
        let encryption = match raw.str("simpleEncoding", None).unwrap_or_default().as_str() {
            "" | "none" => None,
            "aes-256-ctr" => {
                let id = raw.str("simpleKEKId", None).filter(|s| !s.is_empty()).ok_or("simpleKEKId must be set")?;
                let id = expand_kek_id(&id, &node);
                let passphrase = raw.section_str("keks", &id).ok_or_else(|| format!("No kek with id '{id}' found in keks config section"))?;
                let de = raw.str("simpleDEKEncoding", Some("aes-192-cbc")).unwrap_or_default();
                let dek_encoding =
                    DekEncoding::parse(&de).ok_or_else(|| format!("Unknown simpleDEKEncoding '{de}', must be 'aes-256-gcm' or 'aes-192-cbc'"))?;
                Some(Encryption { kek: Kek { id, passphrase }, dek_encoding, material: None })
            }
            o => return Err(format!("Unknown/unsupported simpleEncoding '{o}' (aes-256-ctr only)")),
        };
        let gb = raw.str("maxFileSizeG", Some("12")).unwrap_or_default().trim().parse::<f64>().unwrap_or(12.0);
        let mut max_file_size_b = (gb * 1024.0 * 1024.0 * 1024.0) as u64;
        if encryption.is_some() {
            max_file_size_b = max_file_size_b.min(64 << 30);
        }
        if max_file_size_b == 0 {
            max_file_size_b = u64::MAX;
        }
        Ok(RewriteOptions {
            dir,
            node,
            compression,
            block_size,
            encryption,
            max_file_size_b,
            max_file_time_s: raw.int("maxFileTimeM", 0, 0, 0xffffff) as u64 * 60,
            gap0: cfg.gap_packet_pos,
            fsync: raw.boolean("rewriteFsync", true),
        })
    }

    fn extension(&self) -> &'static str {
        match (&self.encryption, self.compression) {
            (Some(_), _) => ".arkime",
            (None, Compression::Gzip { .. }) => ".pcap.gz",
            (None, Compression::Zstd { .. }) => ".pcap.zst",
            _ => ".pcap",
        }
    }
}

/// What an input file looks like before it is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputInfo {
    pub compressed: bool,
    pub pcapng: bool,
    /// Uncompressed pcapng the Arkime 7 viewer reads in place (db schema >= 88, files doc with
    /// `interfaceOffsets`, see `sniff_input_arkime7`).
    pub pcapng_inplace: bool,
}

/// Sniff an input: gzip/zstd container and pcapng magic (after decompression).
pub fn sniff_input(path: &str) -> InputInfo {
    let mut raw = [0u8; 4];
    let n = File::open(path).and_then(|mut f| f.read(&mut raw)).unwrap_or(0);
    let compressed = (n >= 2 && raw[..2] == [0x1f, 0x8b]) || (n >= 4 && raw == [0x28, 0xb5, 0x2f, 0xfd]);
    let mut m = [0u8; 4];
    let got = reader::open_input(path).and_then(|mut r| r.read(&mut m)).unwrap_or(0);
    InputInfo { compressed, pcapng: got == 4 && m == [0x0a, 0x0d, 0x0d, 0x0a], pcapng_inplace: false }
}

/// `sniff_input` for a cluster at Arkime 7 schema (>= 88) when `arkime7`: an uncompressed pcapng that
/// the Arkime 7 viewer can read in place (`reader::pcapng_interface_offsets`) stays in place in `auto`
/// mode, and its files doc gets the returned `interfaceOffsets`.
pub fn sniff_input_arkime7(path: &str, arkime7: bool) -> (InputInfo, Option<Vec<u64>>) {
    let mut info = sniff_input(path);
    let offs = if arkime7 && info.pcapng && !info.compressed { reader::pcapng_interface_offsets(path) } else { None };
    info.pcapng_inplace = offs.is_some();
    (info, offs)
}

enum Out {
    File(BufWriter<File>),
    Null,
}

impl Write for Out {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Out::File(f) => f.write(b),
            Out::Null => Ok(b.len()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Out::File(f) => f.flush(),
            Out::Null => Ok(()),
        }
    }
}

struct Output {
    num: u32,
    name: String,
    w: SimpleWriter<Out>,
    first_sec: i64,
    sessions_started: u32,
    sessions_present: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct InputState {
    info: InputInfo,
    rewrite: bool,
}

#[derive(Clone, Copy)]
enum Target {
    Inplace,
    Out((u32, u32)),
}

/// A finished rewritten file (for logs/tests).
#[derive(Clone, Debug)]
pub struct ClosedFile {
    pub num: u32,
    pub name: String,
    pub input_idx: u32,
    pub packets: u32,
    pub filesize: u64,
}

/// Totals of the rewrite path.
#[derive(Clone, Debug, Default)]
pub struct RewriteStats {
    pub packets: u64,
    pub truncated: u64,
    pub files: u64,
}

struct State {
    mode: StorageMode,
    opts: Option<RewriteOptions>,
    opts_err: Option<String>,
    es: Option<Arc<EsClient>>,
    files: SharedFiles,
    inplace: InplaceWriter,
    inputs: Vec<InputState>,
    open: HashMap<(u32, u32), Output>,
    last: Target,
    dir_ready: bool,
    write_files: bool,
    pub closed: Vec<ClosedFile>,
    error: Option<String>,
    stats: RewriteStats,
    /// Caller-provided file numbers (lease worker: numbers recorded in the ledger before use).
    num_alloc: Option<NumAlloc>,
}

/// `(input idx) -> Some(file number)` to use instead of a fresh `fn-<node>` sequence number.
pub type NumAlloc = Box<dyn FnMut(u32) -> Option<u32> + Send>;

/// The `PcapWriter` of ES / dry-run modes. Cheap to clone (shared state): one handle goes into the
/// shard, the caller keeps one for `set_input` / `finish_input` / `finish`.
#[derive(Clone)]
pub struct Storage(Arc<Mutex<State>>);

impl Storage {
    /// `es` None = dry run: numbers from `files.next_local`, packets compressed/encrypted into a
    /// null sink (positions identical to a real run), no files written.
    pub fn new(cfg: &Config, files: SharedFiles, es: Option<Arc<EsClient>>) -> Result<Storage, String> {
        let mode = StorageMode::from_config(cfg)?;
        let (opts, opts_err) = match RewriteOptions::from_config(cfg) {
            Ok(o) => (Some(o), None),
            Err(e) if mode == StorageMode::Inplace => (None, Some(e)),
            Err(e) => return Err(e),
        };
        let write_files = es.is_some();
        Ok(Storage(Arc::new(Mutex::new(State {
            mode,
            opts,
            opts_err,
            inplace: InplaceWriter::new(files.clone(), es.clone()),
            es,
            files,
            inputs: Vec::new(),
            open: HashMap::new(),
            last: Target::Inplace,
            dir_ready: false,
            write_files,
            closed: Vec::new(),
            error: None,
            stats: RewriteStats::default(),
            num_alloc: None,
        }))))
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Dry run only: write the rewritten files anyway (tests; default off without ES).
    pub fn set_write_files(&self, on: bool) {
        self.st().write_files = on;
    }

    /// Numbers for rewritten outputs: asked first with the input index (None = next sequence number).
    pub fn set_num_allocator(&self, f: NumAlloc) {
        self.st().num_alloc = Some(f);
    }

    /// Is input `idx` currently rewritten (from the start, or since an oversize record)?
    pub fn input_rewritten(&self, idx: u32) -> bool {
        self.st().inputs.get(idx as usize).is_some_and(|i| i.rewrite)
    }

    pub fn mode(&self) -> StorageMode {
        self.st().mode
    }

    /// Readers must keep records with caplen > 65535 (cut) unless storage is strictly in place.
    pub fn keeps_oversize(&self) -> bool {
        self.st().mode != StorageMode::Inplace
    }

    /// Register input `idx` before it is read; returns whether it is rewritten from the start.
    pub fn set_input(&self, idx: u32, info: InputInfo) -> bool {
        let mut st = self.st();
        let rewrite = match st.mode {
            StorageMode::Inplace => false,
            StorageMode::Rewrite => true,
            StorageMode::Auto => info.compressed || (info.pcapng && !info.pcapng_inplace),
        };
        if st.mode == StorageMode::Inplace && (info.compressed || (info.pcapng && !info.pcapng_inplace)) {
            eprintln!(
                "WARNING - input {idx} is {} but pcapWriteMethod=inplace: the viewer can't read its packets",
                if info.pcapng { "pcapng" } else { "compressed" }
            );
        }
        let i = idx as usize;
        if st.inputs.len() <= i {
            st.inputs.resize(i + 1, InputState::default());
        }
        st.inputs[i] = InputState { info, rewrite };
        rewrite
    }

    /// Close (flush, fsync, close update) every output of input `idx`. Call when the input is done.
    pub fn finish_input(&self, idx: u32) -> Result<(), String> {
        let mut st = self.st();
        let keys: Vec<_> = st.open.keys().filter(|k| k.0 == idx).copied().collect();
        let mut res = Ok(());
        for k in keys {
            if let Err(e) = st.close(k) {
                res = Err(e);
            }
        }
        if let Some(e) = &st.error {
            return Err(e.clone());
        }
        res
    }

    /// Close every remaining output (end of stream).
    pub fn finish(&self) -> Result<(), String> {
        let mut st = self.st();
        let mut keys: Vec<_> = st.open.keys().copied().collect();
        keys.sort();
        let mut res = Ok(());
        for k in keys {
            if let Err(e) = st.close(k) {
                res = Err(e);
            }
        }
        if let Some(e) = &st.error {
            return Err(e.clone());
        }
        res
    }

    pub fn closed(&self) -> Vec<ClosedFile> {
        self.st().closed.clone()
    }

    pub fn stats(&self) -> RewriteStats {
        self.st().stats.clone()
    }

    pub fn error(&self) -> Option<String> {
        self.st().error.clone()
    }
}

impl State {
    fn next_num(&mut self, idx: u32) -> Result<u32, String> {
        if let Some(n) = self.num_alloc.as_mut().and_then(|f| f(idx)) {
            return Ok(n);
        }
        match &self.es {
            Some(es) => es.next_file_num(),
            None => {
                let mut t = self.files.lock().unwrap_or_else(|e| e.into_inner());
                t.next_local += 1;
                Ok(t.next_local)
            }
        }
    }

    fn open_output(&mut self, key: (u32, u32), p: &Packet) -> Result<(), String> {
        let o = match &self.opts {
            Some(o) => o.clone(),
            None => return Err(self.opts_err.clone().unwrap_or_else(|| "rewrite not configured".into())),
        };
        if o.dir.is_empty() {
            return Err("pcapDir must be set to rewrite pcap files".into());
        }
        let num = self.next_num(key.0)?;
        let first_sec = p.ts_sec.max(0) as u64;
        let name = arkime_file_name(&o.dir, &o.node, first_sec, num, o.extension());
        let out = if self.write_files {
            if !self.dir_ready {
                std::fs::create_dir_all(&o.dir).map_err(|e| format!("can't create {}: {e}", o.dir))?;
                self.dir_ready = true;
            }
            let _ = std::fs::remove_file(&name); // writer-simple unlink()s before open
            let f = File::create(&name).map_err(|e| format!("pcap open failed - couldn't open file '{name}': {e}"))?;
            Out::File(BufWriter::with_capacity(1 << 20, f))
        } else {
            Out::Null
        };
        let wo =
            WriterOptions { linktype: key.1, snaplen: 65535, compression: o.compression, block_size: o.block_size, encryption: o.encryption.clone() };
        let w = SimpleWriter::new(out, wo).map_err(|e| format!("{name}: {e}"))?;
        if let Some(es) = &self.es {
            let doc = files_doc(
                &FileDocParams {
                    num,
                    name: &name,
                    node: &o.node,
                    first_sec,
                    first_usec: p.ts_usec.max(0) as u32,
                    locked: false,
                    filesize: None,
                    packet_pos_encoding: o.gap0.then_some("gap0"),
                    start_timestamp_ms: None,
                },
                w.meta(),
            );
            es.create_files_doc(num, &doc)?;
        }
        self.stats.files += 1;
        self.open.insert(key, Output { num, name, w, first_sec: p.ts_sec, sessions_started: 0, sessions_present: 0 });
        Ok(())
    }

    /// finish -> flush -> fsync -> close update.
    fn close(&mut self, key: (u32, u32)) -> Result<(), String> {
        let Some(o) = self.open.remove(&key) else { return Ok(()) };
        let fsync = self.opts.as_ref().map(|x| x.fsync).unwrap_or(true);
        let (out, stats) = o.w.finish().map_err(|e| format!("{}: {e}", o.name))?;
        if let Out::File(bw) = out {
            let f = bw.into_inner().map_err(|e| format!("{}: {e}", o.name))?;
            if fsync {
                f.sync_all().map_err(|e| format!("fsync {}: {e}", o.name))?;
                if let Some(dir) = std::path::Path::new(&o.name).parent()
                    && let Ok(d) = File::open(dir)
                {
                    let _ = d.sync_all();
                }
            }
        }
        if let Some(es) = &self.es {
            es.update_files_doc(o.num, &files_close_update(&stats, o.sessions_started, o.sessions_present, None))?;
        }
        self.closed.push(ClosedFile { num: o.num, name: o.name, input_idx: key.0, packets: stats.packets, filesize: stats.filesize });
        Ok(())
    }

    fn fail(&mut self, e: String) -> Written {
        eprintln!("ERROR - {e}");
        self.error.get_or_insert(e);
        Written { num: u32::MAX, pos: 0, truncated: false }
    }

    fn write(&mut self, p: &Packet) -> Written {
        let idx = p.file_idx as usize;
        if self.inputs.len() <= idx {
            let rewrite = self.mode == StorageMode::Rewrite;
            self.inputs.resize(idx + 1, InputState { info: InputInfo::default(), rewrite });
        }
        if p.oversize && !self.inputs[idx].rewrite && self.mode == StorageMode::Auto {
            eprintln!("INFO - input {idx}: record with caplen > 65535, rewriting the rest of this file");
            self.inputs[idx].rewrite = true;
        }
        if !self.inputs[idx].rewrite {
            self.last = Target::Inplace;
            let num = self.inplace.file_num(p.file_idx, p.ts_sec, p.ts_usec);
            return Written { num, pos: p.file_pos, truncated: false };
        }
        let linktype = if self.inputs[idx].info.pcapng { reader::dlt_to_linktype(p.dlt) } else { p.dlt };
        let key = (p.file_idx, linktype);
        if let Some(o) = self.open.get(&key) {
            let max_t = self.opts.as_ref().map(|x| x.max_file_time_s).unwrap_or(0);
            let max_b = self.opts.as_ref().map(|x| x.max_file_size_b).unwrap_or(u64::MAX);
            if (o.w.packet_bytes_written() >= max_b || (max_t > 0 && p.ts_sec - o.first_sec >= max_t as i64))
                && let Err(e) = self.close(key)
            {
                return self.fail(e);
            }
        }
        if !self.open.contains_key(&key)
            && let Err(e) = self.open_output(key, p)
        {
            return self.fail(e);
        }
        let o = self.open.get_mut(&key).expect("open output");
        match o.w.write_packet(p.ts_sec as u32, p.ts_usec as u32, &p.buf, p.orig_len) {
            Ok(w) => {
                let num = o.num;
                self.last = Target::Out(key);
                self.stats.packets += 1;
                let truncated = p.oversize || w.truncated;
                if truncated {
                    self.stats.truncated += 1;
                }
                Written { num, pos: w.pos, truncated }
            }
            Err(e) => {
                let e = format!("write {}: {e}", o.name);
                self.fail(e)
            }
        }
    }
}

impl PcapWriter for Storage {
    /// Called by the engine's dispatcher at an input's first packet (stream-order numbering of
    /// in-place files). Inputs rewritten from the start get no in-place files doc.
    fn file_num(&mut self, file_idx: u32, ts_sec: i64, ts_usec: i64) -> u32 {
        let mut st = self.st();
        let rewrite = st.inputs.get(file_idx as usize).map(|i| i.rewrite).unwrap_or(st.mode == StorageMode::Rewrite);
        if rewrite {
            return 0;
        }
        st.inplace.file_num(file_idx, ts_sec, ts_usec)
    }
    fn write(&mut self, p: &Packet) -> Written {
        self.st().write(p)
    }
    fn session_started(&mut self, file_idx: u32) {
        let mut st = self.st();
        match st.last {
            Target::Inplace => st.inplace.session_started(file_idx),
            Target::Out(k) => {
                if let Some(o) = st.open.get_mut(&k) {
                    o.sessions_started += 1;
                }
            }
        }
    }
    fn session_present(&mut self, file_idx: u32) {
        let mut st = self.st();
        match st.last {
            Target::Inplace => st.inplace.session_present(file_idx),
            Target::Out(k) => {
                if let Some(o) = st.open.get_mut(&k) {
                    o.sessions_present += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kek_id_expansion() {
        assert_eq!(expand_kek_id("plain", "n1"), "plain");
        let e = expand_kek_id("k-%N-%y", "n1");
        assert!(e.starts_with("k-n1-") && e.len() == 7, "{e}");
    }
}
