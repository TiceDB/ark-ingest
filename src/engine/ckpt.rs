//! Engine-level checkpoint support (PLAN §4.6.4) for the lease worker: barriers, running code on every
//! shard, exporting/importing the whole stream state (dispatcher clock and sequence, decoder fragment
//! table, per-shard sessions and counters).

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::*;
use crate::decode::DecoderState;
use crate::shard::{ExportInfo, ImportAcc, SesRec, ShardScalars};

/// Dispatcher/decoder part of a checkpoint.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct EngineState {
    pub seq: u64,
    pub wm: i64,
    /// packets_read, bytes_read, skipped_oversize, truncated_tail_bytes, read_errors
    pub totals: [u64; 5],
    pub file_seen: Vec<bool>,
    pub provenance: Vec<[u8; 32]>,
    pub decoder: DecoderState,
    /// Scalars of every exporting shard.
    pub shards: Vec<ShardScalars>,
    /// `Engine::part_skipped` (partition leases; 0 otherwise).
    pub part_skipped: u64,
}

type Reply = Box<dyn FnOnce() + Send>;

impl Engine {
    /// Run `f` on every shard after all packets dispatched so far (a barrier); documents produced on
    /// the way go to `sink`. Results in shard order.
    pub fn on_shards<R: Send + 'static>(&mut self, sink: &mut dyn DocSink, f: impl Fn(usize, &mut Shard) -> R + Send + Sync + 'static) -> Vec<R> {
        if let Some(sh) = self.inline.as_mut() {
            let r = f(0, sh);
            self.drain_inline(sink);
            return vec![r];
        }
        self.start_workers();
        let f = Arc::new(f);
        let (rtx, rrx) = crossbeam_channel::unbounded::<(usize, R)>();
        for k in 0..self.workers.len() {
            let (f, rtx) = (f.clone(), rtx.clone());
            let call: Box<dyn FnOnce(&mut Shard) -> Reply + Send> = Box::new(move |sh: &mut Shard| {
                let r = f(k, sh);
                Box::new(move || {
                    let _ = rtx.send((k, r));
                }) as Reply
            });
            self.workers[k].batch.push(Msg::Call(call));
            self.send(k, sink);
        }
        let n = self.workers.len();
        let mut out: Vec<Option<R>> = (0..n).map(|_| None).collect();
        let mut got = 0;
        while got < n {
            let orx = self.out_rx.clone().unwrap();
            crossbeam_channel::select! {
                recv(rrx) -> m => {
                    let (k, r) = m.expect("shard reply");
                    out[k] = Some(r);
                    got += 1;
                }
                recv(orx) -> o => {
                    if let Ok(o) = o {
                        self.handle_out(o, sink);
                    }
                }
            }
        }
        self.drain_out(sink);
        out.into_iter().map(|r| r.unwrap()).collect()
    }

    /// Barrier: every dispatched packet is processed and its documents are in `sink`; counters published.
    pub fn barrier(&mut self, sink: &mut dyn DocSink) {
        self.on_shards(sink, |_, sh| sh.publish());
    }

    /// Export the stream state. Session records go to `part(k)` per shard (called on the shard's thread).
    pub fn ckpt_export(
        &mut self,
        sink: &mut dyn DocSink,
        part: impl Fn(usize) -> Box<dyn FnMut(SesRec) -> std::io::Result<()> + Send> + Send + Sync + 'static,
    ) -> Result<(EngineState, ExportInfo), String> {
        let res = self.on_shards(sink, move |k, sh| {
            let mut w = part(k);
            sh.ckpt_export(k as u16, &mut *w).map_err(|e| e.to_string())
        });
        let mut st = EngineState {
            seq: self.seq,
            wm: self.wm,
            totals: [
                self.totals.packets_read,
                self.totals.bytes_read,
                self.totals.skipped_oversize,
                self.totals.truncated_tail_bytes,
                self.totals.read_errors,
            ],
            file_seen: self.file_seen.clone(),
            provenance: self.provenance.read().unwrap().clone(),
            decoder: self.decoder.ckpt_export(),
            shards: vec![],
            part_skipped: self.part_skipped,
        };
        let mut info = ExportInfo::default();
        for r in res {
            let (sc, i) = r?;
            st.shards.push(sc);
            info.sessions += i.sessions;
            info.closed_unspillable += i.closed_unspillable;
        }
        Ok((st, info))
    }

    /// Restore dispatcher/decoder state and shard scalars (call on a fresh engine before any packet,
    /// after `set_output`), then feed sessions with `ckpt_import_sessions`.
    pub fn ckpt_restore(&mut self, sink: &mut dyn DocSink, st: &EngineState) {
        self.seq = st.seq;
        self.wm = st.wm;
        let t = &mut self.totals;
        [t.packets_read, t.bytes_read, t.skipped_oversize, t.truncated_tail_bytes, t.read_errors] = st.totals;
        self.file_seen = st.file_seen.clone();
        self.part_skipped = st.part_skipped;
        *self.provenance.write().unwrap() = st.provenance.clone();
        self.decoder.ckpt_import(&st.decoder);
        let mut all = ShardScalars::default();
        for s in &st.shards {
            all.merge(s);
        }
        self.on_shards(sink, move |k, sh| sh.ckpt_set_scalars(&all, k == 0));
    }

    /// Import session records (any order of old shards; routed by fingerprint like packets).
    pub fn ckpt_import_sessions(&mut self, sink: &mut dyn DocSink, recs: &mut dyn Iterator<Item = Result<SesRec, String>>) -> Result<u64, String> {
        if let Some(sh) = self.inline.as_mut() {
            let mut acc = ImportAcc::default();
            for r in recs {
                sh.ckpt_import_rec(&mut acc, r?)?;
            }
            let n = acc.sessions;
            sh.ckpt_import_finish(acc);
            self.drain_inline(sink);
            return Ok(n);
        }
        self.start_workers();
        let n = self.workers.len();
        let accs: Vec<Arc<Mutex<ImportAcc>>> = (0..n).map(|_| Arc::new(Mutex::new(ImportAcc::default()))).collect();
        let err: Arc<Mutex<Option<String>>> = Arc::default();
        let mut bufs: Vec<Vec<SesRec>> = (0..n).map(|_| Vec::new()).collect();
        let flush = |e: &mut Engine, k: usize, b: Vec<SesRec>, sink: &mut dyn DocSink| {
            let (acc, err) = (accs[k].clone(), err.clone());
            let call: Box<dyn FnOnce(&mut Shard) -> Reply + Send> = Box::new(move |sh: &mut Shard| {
                let mut a = acc.lock().unwrap();
                for r in b {
                    if let Err(x) = sh.ckpt_import_rec(&mut a, r) {
                        err.lock().unwrap().get_or_insert(x);
                    }
                }
                Box::new(|| {}) as Reply
            });
            e.workers[k].batch.push(Msg::Call(call));
            e.send(k, sink);
        };
        for r in recs {
            let r = r?;
            let k = (r.fp[1] % n as u64) as usize;
            bufs[k].push(r);
            if bufs[k].len() >= 256 {
                let b = std::mem::take(&mut bufs[k]);
                flush(self, k, b, sink);
            }
        }
        for (k, b) in bufs.into_iter().enumerate() {
            if !b.is_empty() {
                flush(self, k, b, sink);
            }
        }
        let accs2 = accs.clone();
        let counts = self.on_shards(sink, move |k, sh| {
            let a = std::mem::take(&mut *accs2[k].lock().unwrap());
            let c = a.sessions;
            sh.ckpt_import_finish(a);
            c
        });
        if let Some(e) = err.lock().unwrap().take() {
            return Err(e);
        }
        Ok(counts.iter().sum())
    }

    /// Hand partial packet batches to the shard threads (end of an input file).
    pub fn flush_batches(&mut self, sink: &mut dyn DocSink) {
        for k in 0..self.workers.len() {
            self.send(k, sink);
        }
    }

    /// Draft documents of sessions whose first packet is at or before `older_than` (see `Shard::ckpt_drafts`).
    pub fn drafts(&mut self, sink: &mut dyn DocSink, older_than: i64) -> Vec<Doc> {
        self.on_shards(sink, move |_, sh| sh.ckpt_drafts(older_than)).into_iter().flatten().collect()
    }

    /// Mid-save every open session (`fileBoundaryPolicy=midsave`).
    pub fn midsave_all(&mut self, sink: &mut dyn DocSink) {
        self.on_shards(sink, |_, sh| sh.ckpt_midsave_all());
    }

    /// Stream clock (second of the last dispatched packet).
    pub fn watermark(&self) -> i64 {
        self.wm
    }
}
