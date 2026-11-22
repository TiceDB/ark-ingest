//! ark-spool: turns live streams into rolling, atomically published classic pcap files (PLAN §4.2.3).
//!
//! Inputs (`--input kind,interface,address`, repeatable):
//! - `poip-server,IF,ADDR:PORT`  listen; every TCP connection carries one PCAP-over-IP stream (a classic
//!   pcap global header followed by records, like `tcpdump -w - | nc host port`); one file series per
//!   connection, records copied byte for byte.
//! - `poip-client,IF,HOST:PORT`  connect to a PCAP-over-IP server (e.g. `tcpdump -w - | nc -l PORT`),
//!   reconnect with backoff.
//! - `tzsp,IF,ADDR:PORT`         TZSP over UDP (default port 37008); the encapsulated frame is written
//!   with the receive time and the linktype of the TZSP encapsulation.
//! - `flow,IF,ADDR:PORT`         raw flow export UDP (NetFlow/IPFIX/sFlow); each datagram is written as an
//!   IPv4/IPv6+UDP packet (linktype RAW) from the exporter to the listener, ready for `ark-ingest --flows`.
//! - `flow-tcp,IF,ADDR:PORT`     IPFIX over TCP (RFC 7011 §10.4), `flow-sctp,IF,ADDR:PORT` IPFIX / NetFlow
//!   v9 over SCTP (kernel SCTP socket): one file series per connection, written as synthetic TCP / SCTP
//!   packets that `ark-ingest --flows` reassembles; templates are replayed at the start of every later
//!   file (see `flowstream.rs`).
//!
//! Files: `DIR/IF/IF-<open epoch ms>-<conn>-<seq>.pcap`, written as `.pcap.tmp`, then flushed, fsynced,
//! renamed and the directory fsynced. Rotation every `--rotate-secs` (also while idle) or `--rotate-bytes`.
//! Bounded memory: one record buffer per input, streamed to disk. Disk full (`--min-free-mb` or ENOSPC):
//! the input stops reading (TCP back-pressure reaches the sender; UDP is dropped by the kernel and shows
//! in the kernel's counters) and retries; nothing already received is dropped.
//! Leftover `.pcap.tmp` files (crash, kill -9) are salvaged at startup: truncated to the last complete
//! record and published, or deleted when empty (`--discard-tmp` deletes them instead).
//! Finished files are optionally registered with the coordinator (`POST /v1/files`), retried until it
//! answers, and/or marked with a `.done` sidecar.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod flowstream;
#[path = "../../../src/flows/v9frame.rs"]
mod v9frame;

static STOP: AtomicBool = AtomicBool::new(false);
const MAX_RECORD: usize = 256 * 1024;

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Relaxed);
}

#[derive(Clone, Debug)]
struct Opts {
    dir: PathBuf,
    rotate_secs: u64,
    rotate_bytes: u64,
    min_free: u64,
    coordinator: Option<String>,
    done_marker: bool,
    discard_tmp: bool,
    udp_rcvbuf: usize,
    max_conns: usize,
    fsync: bool,
}

#[derive(Default)]
struct Counters {
    packets: AtomicU64,
    bytes: AtomicU64,
    files: AtomicU64,
    file_bytes: AtomicU64,
    connections: AtomicU64,
    stream_errors: AtomicU64,
    truncated_tail_bytes: AtomicU64,
    /// Flow export over TCP: bytes discarded (NetFlow v9 packets that cannot be framed, resyncs).
    stream_discarded_bytes: AtomicU64,
    stream_resyncs: AtomicU64,
    v9_unframed: AtomicU64,
    backpressure_waits: AtomicU64,
    write_retries: AtomicU64,
    udp_malformed: AtomicU64,
    registered: AtomicU64,
    register_retries: AtomicU64,
    tmp_salvaged: AtomicU64,
    tmp_deleted: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> Vec<(&'static str, u64)> {
        vec![
            ("packets", self.packets.load(Relaxed)),
            ("bytes", self.bytes.load(Relaxed)),
            ("files", self.files.load(Relaxed)),
            ("file_bytes", self.file_bytes.load(Relaxed)),
            ("connections", self.connections.load(Relaxed)),
            ("stream_errors", self.stream_errors.load(Relaxed)),
            ("truncated_tail_bytes", self.truncated_tail_bytes.load(Relaxed)),
            ("stream_discarded_bytes", self.stream_discarded_bytes.load(Relaxed)),
            ("stream_resyncs", self.stream_resyncs.load(Relaxed)),
            ("v9_unframed", self.v9_unframed.load(Relaxed)),
            ("backpressure_waits", self.backpressure_waits.load(Relaxed)),
            ("write_retries", self.write_retries.load(Relaxed)),
            ("udp_malformed", self.udp_malformed.load(Relaxed)),
            ("registered", self.registered.load(Relaxed)),
            ("register_retries", self.register_retries.load(Relaxed)),
            ("tmp_salvaged", self.tmp_salvaged.load(Relaxed)),
            ("tmp_deleted", self.tmp_deleted.load(Relaxed)),
        ]
    }
}

type AllCounters = Arc<Mutex<BTreeMap<String, Arc<Counters>>>>;

fn now_us() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as i64).unwrap_or(0)
}

fn log(msg: impl std::fmt::Display) {
    eprintln!("{} ark-spool: {msg}", now_us() / 1_000_000);
}

fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    // statvfs field types differ between targets (u32 on some 32-bit libcs).
    #[allow(clippy::unnecessary_cast)]
    let free = s.f_bavail as u64 * s.f_frsize as u64;
    Some(free)
}

fn fsync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

/// A finished file for the coordinator.
struct Reg {
    interface: String,
    path: PathBuf,
    first_ts: Option<i64>,
    last_ts: Option<i64>,
    ctr: Arc<Counters>,
}

// ----------------------------------------------------------------------------- pcap global header

#[derive(Clone, Copy, PartialEq, Eq)]
struct PcapFmt {
    swap: bool,
}

impl PcapFmt {
    fn parse(h: &[u8]) -> Option<PcapFmt> {
        match &h[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => Some(PcapFmt { swap: cfg!(target_endian = "big") }),
            [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => Some(PcapFmt { swap: cfg!(target_endian = "little") }),
            _ => None,
        }
    }
    fn u32(&self, b: &[u8]) -> u32 {
        let v = u32::from_ne_bytes(b[..4].try_into().unwrap());
        if self.swap { v.swap_bytes() } else { v }
    }
}

fn native_header(linktype: u32) -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&0xa1b2c3d4u32.to_ne_bytes());
    h[4..6].copy_from_slice(&2u16.to_ne_bytes());
    h[6..8].copy_from_slice(&4u16.to_ne_bytes());
    h[16..20].copy_from_slice(&(MAX_RECORD as u32).to_ne_bytes());
    h[20..24].copy_from_slice(&linktype.to_ne_bytes());
    h
}

fn native_record(ts_us: i64, data: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(&((ts_us / 1_000_000) as u32).to_ne_bytes());
    out.extend_from_slice(&((ts_us % 1_000_000) as u32).to_ne_bytes());
    out.extend_from_slice(&(data.len() as u32).to_ne_bytes());
    out.extend_from_slice(&(data.len() as u32).to_ne_bytes());
    out.extend_from_slice(data);
}

// ----------------------------------------------------------------------------- spool writer

struct Cur {
    f: File,
    tmp: PathBuf,
    path: PathBuf,
    size: u64,
    opened: Instant,
    buf: Vec<u8>,
    first_ts: Option<i64>,
    last_ts: Option<i64>,
}

struct Spool {
    opts: Arc<Opts>,
    iface: String,
    dir: PathBuf,
    conn: u64,
    seq: u64,
    header: Option<[u8; 24]>,
    cur: Option<Cur>,
    ctr: Arc<Counters>,
    reg: Option<Sender<Reg>>,
    /// Suppress size/age rotation (a template replay and the message after it share a file).
    hold: bool,
}

impl Spool {
    fn new(opts: Arc<Opts>, iface: &str, conn: u64, ctr: Arc<Counters>, reg: Option<Sender<Reg>>) -> io::Result<Spool> {
        let dir = opts.dir.join(iface);
        fs::create_dir_all(&dir)?;
        Ok(Spool { opts, iface: iface.to_string(), dir, conn, seq: 0, header: None, cur: None, ctr, reg, hold: false })
    }

    /// Wait (blocking the input) until there is room on disk.
    fn wait_space(&self, need: u64) {
        let mut waited = false;
        while !STOP.load(Relaxed) {
            match free_bytes(&self.dir) {
                Some(f) if f < self.opts.min_free + need => {
                    if !waited {
                        log(format!("{}: disk below --min-free-mb, pausing input", self.iface));
                        self.ctr.backpressure_waits.fetch_add(1, Relaxed);
                        waited = true;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                _ => break,
            }
        }
        if waited {
            log(format!("{}: disk space available again, resuming", self.iface));
        }
    }

    /// Exact write: retries ENOSPC (and other transient errors) without losing or duplicating bytes.
    /// After a stop request it keeps retrying for 30 s, then gives up (the file stays a `.tmp`).
    fn write_exact(&self, f: &mut File, mut b: &[u8]) -> io::Result<()> {
        let mut retries_after_stop = 0;
        while !b.is_empty() {
            match f.write(b) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write returned 0")),
                Ok(n) => b = &b[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.raw_os_error() == Some(libc::ENOSPC) || e.raw_os_error() == Some(libc::EDQUOT) => {
                    self.ctr.write_retries.fetch_add(1, Relaxed);
                    if STOP.load(Relaxed) {
                        retries_after_stop += 1;
                        if retries_after_stop > 30 {
                            return Err(e);
                        }
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn open(&mut self) -> io::Result<()> {
        self.seq += 1;
        let name = format!("{}-{}-{}-{:06}.pcap", self.iface, now_us() / 1000, self.conn, self.seq);
        let path = self.dir.join(&name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let h = self.header.expect("header set before open");
        self.write_exact(&mut f, &h)?;
        self.cur = Some(Cur { f, tmp, path, size: 24, opened: Instant::now(), buf: Vec::with_capacity(1 << 20), first_ts: None, last_ts: None });
        Ok(())
    }

    /// Set the stream's global header; a different header starts a new file.
    fn set_header(&mut self, h: [u8; 24]) -> io::Result<()> {
        if self.header != Some(h) {
            self.finish()?;
            self.header = Some(h);
        }
        Ok(())
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        let Some(mut c) = self.cur.take() else { return Ok(()) };
        let r = if c.buf.is_empty() { Ok(()) } else { self.write_exact(&mut c.f, &c.buf) };
        if r.is_ok() {
            c.buf.clear();
        }
        self.cur = Some(c);
        r
    }

    /// Would a record of `n` bytes start a new file?
    fn will_open(&self, n: usize) -> bool {
        match &self.cur {
            None => true,
            Some(c) => c.size > 24 && (c.size + n as u64 > self.opts.rotate_bytes || c.opened.elapsed().as_secs() >= self.opts.rotate_secs),
        }
    }

    /// Append one complete record (16-byte header + data, already in the stream's byte order).
    fn record(&mut self, rec: &[u8], ts_sec: i64) -> io::Result<()> {
        if !self.hold && self.cur.is_some() && self.will_open(rec.len()) {
            self.finish()?;
        }
        if self.cur.is_none() {
            self.wait_space(1 << 20);
            self.open()?;
        }
        if self.cur.as_ref().unwrap().buf.len() + rec.len() > (1 << 20) {
            self.wait_space(1 << 20);
            self.flush_buf()?;
        }
        let c = self.cur.as_mut().unwrap();
        c.buf.extend_from_slice(rec);
        c.size += rec.len() as u64;
        c.first_ts.get_or_insert(ts_sec);
        c.last_ts = Some(ts_sec);
        self.ctr.packets.fetch_add(1, Relaxed);
        self.ctr.bytes.fetch_add(rec.len() as u64, Relaxed);
        Ok(())
    }

    /// Time-based rotation while idle.
    fn tick(&mut self) -> io::Result<()> {
        if self.hold {
            return Ok(());
        }
        if let Some(c) = &self.cur
            && c.opened.elapsed().as_secs() >= self.opts.rotate_secs
        {
            self.finish()?;
        }
        Ok(())
    }

    /// Publish the current file: flush, fsync, rename, fsync dir, register.
    fn finish(&mut self) -> io::Result<()> {
        if self.cur.is_none() {
            return Ok(());
        }
        if let Err(e) = self.flush_buf() {
            // never publish a file with missing records: leave the .tmp (salvaged to its complete
            // records at the next start) and report what could not be written
            let c = self.cur.take().unwrap();
            self.ctr.stream_errors.fetch_add(1, Relaxed);
            log(format!("{}: {} left unpublished, {} buffered bytes not written: {e}", self.iface, c.tmp.display(), c.buf.len()));
            return Err(e);
        }
        let c = self.cur.take().unwrap();
        if c.size <= 24 {
            drop(c.f);
            let _ = fs::remove_file(&c.tmp);
            return Ok(());
        }
        if self.opts.fsync {
            c.f.sync_all()?;
        }
        drop(c.f);
        fs::rename(&c.tmp, &c.path)?;
        if self.opts.done_marker {
            File::create(c.path.with_extension("pcap.done"))?;
        }
        if self.opts.fsync {
            fsync_dir(&self.dir);
        }
        self.ctr.files.fetch_add(1, Relaxed);
        self.ctr.file_bytes.fetch_add(c.size, Relaxed);
        if let Some(r) = &self.reg {
            let _ =
                r.send(Reg { interface: self.iface.clone(), path: c.path.clone(), first_ts: c.first_ts, last_ts: c.last_ts, ctr: self.ctr.clone() });
        }
        Ok(())
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        if let Err(e) = self.finish() {
            log(format!("{}: finishing file failed: {e}", self.iface));
        }
    }
}

// ----------------------------------------------------------------------------- tmp salvage

/// Truncate a leftover .tmp to its last complete record and publish it (or delete it if empty).
fn salvage_dir(dir: &Path, discard: bool, ctr: &Counters) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
        if !name.ends_with(".pcap.tmp") {
            continue;
        }
        let keep = if discard { 0 } else { complete_prefix(&p).unwrap_or(0) };
        if keep <= 24 {
            let _ = fs::remove_file(&p);
            ctr.tmp_deleted.fetch_add(1, Relaxed);
            log(format!("deleted incomplete {}", p.display()));
            continue;
        }
        let ok = fs::OpenOptions::new().write(true).open(&p).and_then(|f| {
            f.set_len(keep)?;
            f.sync_all()
        });
        let fin = p.with_file_name(name.trim_end_matches(".tmp"));
        if ok.is_ok() && fs::rename(&p, &fin).is_ok() {
            ctr.tmp_salvaged.fetch_add(1, Relaxed);
            log(format!("salvaged {} ({} bytes of complete records)", fin.display(), keep));
        }
    }
    fsync_dir(dir);
}

fn complete_prefix(p: &Path) -> io::Result<u64> {
    let mut f = io::BufReader::new(File::open(p)?);
    let mut h = [0u8; 24];
    f.read_exact(&mut h)?;
    let Some(fmt) = PcapFmt::parse(&h) else { return Ok(0) };
    let mut off = 24u64;
    let mut rh = [0u8; 16];
    let mut skip = vec![0u8; MAX_RECORD];
    loop {
        if f.read_exact(&mut rh).is_err() {
            return Ok(off);
        }
        let incl = fmt.u32(&rh[8..12]) as usize;
        if incl > MAX_RECORD || f.read_exact(&mut skip[..incl]).is_err() {
            return Ok(off);
        }
        off += 16 + incl as u64;
    }
}

// ----------------------------------------------------------------------------- PCAP-over-IP

/// Copy one PCAP-over-IP stream into the spool. Returns at EOF, on a corrupt stream or on stop.
fn pump_pcap(mut s: TcpStream, sp: &mut Spool) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut buf: Vec<u8> = Vec::with_capacity(2 * MAX_RECORD);
    let mut chunk = vec![0u8; 64 * 1024];
    let mut fmt: Option<PcapFmt> = None;
    loop {
        // parse what we have
        let mut o = 0;
        loop {
            if fmt.is_none() {
                if buf.len() - o < 24 {
                    break;
                }
                let h: [u8; 24] = buf[o..o + 24].try_into().unwrap();
                let Some(f) = PcapFmt::parse(&h) else {
                    sp.ctr.stream_errors.fetch_add(1, Relaxed);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "not a classic pcap stream"));
                };
                fmt = Some(f);
                sp.set_header(h)?;
                o += 24;
                continue;
            }
            let f = fmt.unwrap();
            if buf.len() - o < 16 {
                break;
            }
            let incl = f.u32(&buf[o + 8..o + 12]) as usize;
            if incl > MAX_RECORD {
                sp.ctr.stream_errors.fetch_add(1, Relaxed);
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("record length {incl} > {MAX_RECORD}")));
            }
            if buf.len() - o < 16 + incl {
                break;
            }
            let ts = f.u32(&buf[o..o + 4]) as i64;
            sp.record(&buf[o..o + 16 + incl], ts)?;
            o += 16 + incl;
        }
        buf.drain(..o);
        if STOP.load(Relaxed) {
            sp.ctr.truncated_tail_bytes.fetch_add(buf.len() as u64, Relaxed);
            return Ok(());
        }
        match s.read(&mut chunk) {
            Ok(0) => {
                sp.ctr.truncated_tail_bytes.fetch_add(buf.len() as u64, Relaxed);
                return Ok(());
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => sp.tick()?,
            Err(e) => {
                sp.ctr.truncated_tail_bytes.fetch_add(buf.len() as u64, Relaxed);
                sp.ctr.stream_errors.fetch_add(1, Relaxed);
                return Err(e);
            }
        }
    }
}

fn poip_server(opts: Arc<Opts>, iface: String, addr: String, ctr: Arc<Counters>, reg: Option<Sender<Reg>>) {
    let l = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            log(format!("{iface}: bind {addr}: {e}"));
            STOP.store(true, Relaxed);
            return;
        }
    };
    log(format!("{iface}: PCAP-over-IP server on {}", l.local_addr().map(|a| a.to_string()).unwrap_or(addr)));
    let _ = l.set_nonblocking(true);
    let active = Arc::new(AtomicU64::new(0));
    let mut conn = 0u64;
    let mut handles = Vec::new();
    while !STOP.load(Relaxed) {
        match l.accept() {
            Ok((s, peer)) => {
                if active.load(Relaxed) as usize >= opts.max_conns {
                    log(format!("{iface}: refusing {peer}: --max-conns reached"));
                    continue; // closes the socket; the sender sees the refusal
                }
                let _ = s.set_nonblocking(false);
                conn += 1;
                ctr.connections.fetch_add(1, Relaxed);
                active.fetch_add(1, Relaxed);
                let (opts, iface, ctr, reg, active) = (opts.clone(), iface.clone(), ctr.clone(), reg.clone(), active.clone());
                handles.push(thread::spawn(move || {
                    log(format!("{iface}: connection {conn} from {peer}"));
                    match Spool::new(opts, &iface, conn, ctr, reg) {
                        Ok(mut sp) => {
                            if let Err(e) = pump_pcap(s, &mut sp) {
                                log(format!("{iface}: connection {conn}: {e}"));
                            }
                        }
                        Err(e) => log(format!("{iface}: {e}")),
                    }
                    log(format!("{iface}: connection {conn} closed"));
                    active.fetch_sub(1, Relaxed);
                }));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(100)),
            Err(e) => {
                log(format!("{iface}: accept: {e}"));
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
    for h in handles {
        let _ = h.join();
    }
}

fn poip_client(opts: Arc<Opts>, iface: String, addr: String, ctr: Arc<Counters>, reg: Option<Sender<Reg>>) {
    let mut sp = match Spool::new(opts, &iface, 0, ctr.clone(), reg) {
        Ok(s) => s,
        Err(e) => {
            log(format!("{iface}: {e}"));
            return;
        }
    };
    let mut backoff = 1u64;
    while !STOP.load(Relaxed) {
        match TcpStream::connect(&addr) {
            Ok(s) => {
                backoff = 1;
                ctr.connections.fetch_add(1, Relaxed);
                log(format!("{iface}: connected to {addr}"));
                sp.header = sp.header.take(); // a new stream sends a new global header
                if let Err(e) = pump_pcap(s, &mut sp) {
                    log(format!("{iface}: {e}"));
                }
            }
            Err(e) => log(format!("{iface}: connect {addr}: {e} (retry in {backoff}s)")),
        }
        for _ in 0..backoff * 10 {
            if STOP.load(Relaxed) {
                break;
            }
            let _ = sp.tick();
            thread::sleep(Duration::from_millis(100));
        }
        backoff = (backoff * 2).min(30);
    }
}

// ----------------------------------------------------------------------------- UDP inputs

fn set_rcvbuf(s: &UdpSocket, n: usize) {
    use std::os::fd::AsRawFd;
    let v = n as libc::c_int;
    unsafe {
        libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, &v as *const _ as *const libc::c_void, std::mem::size_of_val(&v) as u32);
    }
}

/// TZSP: version 1, type 0 (received), encapsulation, tagged fields until END (1).
fn tzsp_frame(p: &[u8]) -> Option<(u16, &[u8])> {
    if p.len() < 4 || p[0] != 1 || p[1] != 0 {
        return None;
    }
    let encap = u16::from_be_bytes([p[2], p[3]]);
    let mut o = 4;
    loop {
        match *p.get(o)? {
            0 => o += 1,
            1 => {
                o += 1;
                break;
            }
            _ => o += 2 + *p.get(o + 1)? as usize,
        }
    }
    Some((encap, p.get(o..)?))
}

fn tzsp_linktype(encap: u16) -> u32 {
    match encap {
        1 => 1,     // Ethernet
        18 => 105,  // IEEE 802.11
        119 => 119, // Prism
        127 => 127, // radiotap
        o => o as u32,
    }
}

/// Wrap a flow export datagram into an IP/UDP packet (exporter -> collector).
fn flow_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8], out: &mut Vec<u8>) {
    let ulen = (8 + payload.len()) as u16;
    ip_header(src, dst, 17, ulen, out);
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(&ulen.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
}

/// IPv4 (with checksum) or IPv6 header for `l4len` bytes of protocol `proto` (clears `out`).
fn ip_header(src: SocketAddr, dst: SocketAddr, proto: u8, ulen: u16, out: &mut Vec<u8>) {
    out.clear();
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), d) => {
            let d = match d {
                IpAddr::V4(d) => d,
                IpAddr::V6(d) => d.to_ipv4_mapped().unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
            };
            let tl = 20 + ulen;
            let mut h = [0x45u8, 0, (tl >> 8) as u8, tl as u8, 0, 0, 0x40, 0, 64, proto, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            h[12..16].copy_from_slice(&s.octets());
            h[16..20].copy_from_slice(&d.octets());
            let mut sum: u32 = h.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let cs = !(sum as u16);
            h[10..12].copy_from_slice(&cs.to_be_bytes());
            out.extend_from_slice(&h);
        }
        (IpAddr::V6(s), d) => {
            let d = match d {
                IpAddr::V6(d) => d,
                IpAddr::V4(d) => d.to_ipv6_mapped(),
            };
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&ulen.to_be_bytes());
            out.extend_from_slice(&[proto, 64]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
    }
}

fn udp_input(opts: Arc<Opts>, iface: String, addr: String, tzsp: bool, ctr: Arc<Counters>, reg: Option<Sender<Reg>>) {
    let s = match UdpSocket::bind(&addr) {
        Ok(s) => s,
        Err(e) => {
            log(format!("{iface}: bind {addr}: {e}"));
            STOP.store(true, Relaxed);
            return;
        }
    };
    set_rcvbuf(&s, opts.udp_rcvbuf);
    let local = s.local_addr().unwrap();
    log(format!("{iface}: {} on udp {local}", if tzsp { "TZSP" } else { "flow export" }));
    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
    let mut sp = match Spool::new(opts, &iface, 0, ctr.clone(), reg) {
        Ok(s) => s,
        Err(e) => {
            log(format!("{iface}: {e}"));
            return;
        }
    };
    let mut buf = vec![0u8; 65536];
    let (mut pkt, mut rec) = (Vec::with_capacity(65600), Vec::with_capacity(65600));
    while !STOP.load(Relaxed) {
        match s.recv_from(&mut buf) {
            Ok((n, from)) => {
                let ts = now_us();
                let r = if tzsp {
                    match tzsp_frame(&buf[..n]) {
                        Some((encap, frame)) => sp.set_header(native_header(tzsp_linktype(encap))).and_then(|_| {
                            native_record(ts, frame, &mut rec);
                            sp.record(&rec, ts / 1_000_000)
                        }),
                        None => {
                            ctr.udp_malformed.fetch_add(1, Relaxed);
                            Ok(())
                        }
                    }
                } else {
                    flow_packet(from, local, &buf[..n], &mut pkt);
                    sp.set_header(native_header(101)).and_then(|_| {
                        native_record(ts, &pkt, &mut rec);
                        sp.record(&rec, ts / 1_000_000)
                    })
                };
                if let Err(e) = r {
                    log(format!("{iface}: write: {e}"));
                    ctr.stream_errors.fetch_add(1, Relaxed);
                    thread::sleep(Duration::from_secs(1));
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {
                let _ = sp.tick();
            }
            Err(e) => {
                log(format!("{iface}: recv: {e}"));
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

// ----------------------------------------------------------------------------- coordinator registration

fn http_post(url: &str, path: &str, body: &str) -> Result<u16, String> {
    let rest = url.strip_prefix("http://").ok_or("only http:// coordinator URLs are supported")?;
    let (host, base) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let mut s = TcpStream::connect(host).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let req = format!(
        "POST {base}{path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    let code = resp.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("bad HTTP response")?;
    Ok(code)
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn registrar(url: String, rx: Receiver<Reg>) {
    for r in rx {
        let abs = fs::canonicalize(&r.path).unwrap_or(r.path.clone());
        let mut body = format!("{{\"interface\":{},\"path\":{},\"final\":true", json_str(&r.interface), json_str(&abs.to_string_lossy()));
        if let Some(t) = r.first_ts {
            body.push_str(&format!(",\"first_ts\":{t}"));
        }
        if let Some(t) = r.last_ts {
            body.push_str(&format!(",\"last_ts\":{t}"));
        }
        body.push_str(",\"meta\":{\"source\":\"ark-spool\"}}");
        let mut backoff = 1;
        loop {
            match http_post(&url, "/v1/files", &body) {
                Ok(200 | 201) => {
                    r.ctr.registered.fetch_add(1, Relaxed);
                    break;
                }
                Ok(c) if (400..500).contains(&c) && c != 429 => {
                    log(format!("coordinator rejected {} (HTTP {c}); not retrying", abs.display()));
                    break;
                }
                res => {
                    r.ctr.register_retries.fetch_add(1, Relaxed);
                    log(format!("register {}: {res:?}, retry in {backoff}s", abs.display()));
                    thread::sleep(Duration::from_secs(backoff));
                    backoff = (backoff * 2).min(60);
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------- metrics

fn metrics_text(all: &AllCounters) -> String {
    let mut o = String::new();
    for (input, c) in all.lock().unwrap().iter() {
        for (k, v) in c.snapshot() {
            o.push_str(&format!("ark_spool_{k}_total{{input=\"{input}\"}} {v}\n"));
        }
    }
    o
}

fn metrics_json(all: &AllCounters) -> String {
    let mut parts = Vec::new();
    for (input, c) in all.lock().unwrap().iter() {
        let kv: Vec<String> = c.snapshot().iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        parts.push(format!("{}:{{{}}}", json_str(input), kv.join(",")));
    }
    format!("{{{}}}\n", parts.join(","))
}

fn metrics_server(addr: String, all: AllCounters) {
    let Ok(l) = TcpListener::bind(&addr) else {
        log(format!("metrics: cannot bind {addr}"));
        return;
    };
    let _ = l.set_nonblocking(true);
    while !STOP.load(Relaxed) {
        match l.accept() {
            Ok((mut s, _)) => {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = [0u8; 1024];
                let n = s.read(&mut req).unwrap_or(0);
                let json = String::from_utf8_lossy(&req[..n]).starts_with("GET /stats");
                let (ct, body) = if json { ("application/json", metrics_json(&all)) } else { ("text/plain; version=0.0.4", metrics_text(&all)) };
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

// ----------------------------------------------------------------------------- main

fn usage() -> ! {
    eprintln!(
        "usage: ark-spool --dir DIR --input KIND,IFACE,ADDR:PORT [--input ...]\n\
         \x20 KIND: poip-server | poip-client | tzsp | flow (UDP) | flow-tcp (IPFIX/TCP) | flow-sctp (IPFIX, v9/SCTP)\n\
         \x20 [--rotate-secs 60] [--rotate-mb 1024] [--min-free-mb 1024] [--coordinator http://host:port]\n\
         \x20 [--done-marker] [--discard-tmp] [--no-fsync] [--udp-rcvbuf-mb 32] [--max-conns 64]\n\
         \x20 [--metrics ADDR:PORT] (GET /metrics Prometheus text, GET /stats JSON) [--stats-json PATH]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = Opts {
        dir: PathBuf::new(),
        rotate_secs: 60,
        rotate_bytes: 1 << 30,
        min_free: 1 << 30,
        coordinator: None,
        done_marker: false,
        discard_tmp: false,
        udp_rcvbuf: 32 << 20,
        max_conns: 64,
        fsync: true,
    };
    let mut inputs: Vec<(String, String, String)> = Vec::new();
    let mut metrics = None;
    let mut stats_json: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].clone();
        let mut val = || {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        let num = |s: String| s.parse::<u64>().unwrap_or_else(|_| usage());
        match a.as_str() {
            "--dir" => opts.dir = PathBuf::from(val()),
            "--rotate-secs" => opts.rotate_secs = num(val()).max(1),
            "--rotate-mb" => opts.rotate_bytes = num(val()).max(1) << 20,
            "--rotate-bytes" => opts.rotate_bytes = num(val()).max(1024),
            "--min-free-mb" => opts.min_free = num(val()) << 20,
            "--coordinator" => opts.coordinator = Some(val()),
            "--done-marker" => opts.done_marker = true,
            "--discard-tmp" => opts.discard_tmp = true,
            "--no-fsync" => opts.fsync = false,
            "--udp-rcvbuf-mb" => opts.udp_rcvbuf = (num(val()) << 20) as usize,
            "--max-conns" => opts.max_conns = num(val()) as usize,
            "--metrics" => metrics = Some(val()),
            "--stats-json" => stats_json = Some(PathBuf::from(val())),
            "--input" => {
                let v = val();
                let mut p = v.splitn(3, ',');
                let (Some(k), Some(f), Some(a)) = (p.next(), p.next(), p.next()) else { usage() };
                if !matches!(k, "poip-server" | "poip-client" | "tzsp" | "flow" | "flow-tcp" | "flow-sctp")
                    || f.is_empty()
                    || f.contains('/')
                    || f.starts_with('.')
                {
                    usage();
                }
                inputs.push((k.into(), f.into(), a.into()));
            }
            _ => usage(),
        }
        i += 1;
    }
    if opts.dir.as_os_str().is_empty() || inputs.is_empty() {
        usage();
    }
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let opts = Arc::new(opts);
    let all: AllCounters = Arc::new(Mutex::new(BTreeMap::new()));
    let reg_tx = opts.coordinator.clone().map(|url| {
        let (tx, rx) = channel();
        thread::spawn(move || registrar(url, rx));
        tx
    });
    let mut threads = Vec::new();
    for (k, f, a) in inputs {
        let ctr = Arc::new(Counters::default());
        all.lock().unwrap().insert(format!("{k}:{f}"), ctr.clone());
        let dir = opts.dir.join(&f);
        if let Err(e) = fs::create_dir_all(&dir) {
            log(format!("{}: {e}", dir.display()));
            std::process::exit(1);
        }
        salvage_dir(&dir, opts.discard_tmp, &ctr);
        let (o, r) = (opts.clone(), reg_tx.clone());
        threads.push(thread::spawn(move || match k.as_str() {
            "poip-server" => poip_server(o, f, a, ctr, r),
            "poip-client" => poip_client(o, f, a, ctr, r),
            "tzsp" => udp_input(o, f, a, true, ctr, r),
            "flow-tcp" => flowstream::flow_stream_server(o, f, a, flowstream::Proto::Tcp, ctr, r),
            "flow-sctp" => flowstream::flow_stream_server(o, f, a, flowstream::Proto::Sctp, ctr, r),
            _ => udp_input(o, f, a, false, ctr, r),
        }));
    }
    if let Some(m) = metrics {
        let all = all.clone();
        thread::spawn(move || metrics_server(m, all));
    }
    while !STOP.load(Relaxed) {
        thread::sleep(Duration::from_millis(200));
        if let Some(p) = &stats_json {
            let tmp = p.with_extension("tmp");
            if fs::write(&tmp, metrics_json(&all)).is_ok() {
                let _ = fs::rename(&tmp, p);
            }
        }
    }
    log("stopping: finishing open files");
    for t in threads {
        let _ = t.join();
    }
    drop(reg_tx);
    if let Some(p) = &stats_json {
        let _ = fs::write(p, metrics_json(&all));
    }
    // give the registrar a moment to drain (it retries forever; files stay on disk regardless)
    thread::sleep(Duration::from_millis(300));
    eprint!("{}", metrics_text(&all));
}
