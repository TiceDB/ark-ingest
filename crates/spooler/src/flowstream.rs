//! Flow export over TCP (IPFIX, RFC 7011 §10.4) and SCTP (IPFIX / NetFlow v9, kernel SCTP sockets).
//!
//! Every connection / association is written as synthetic packets (linktype RAW, exporter ->
//! listener) that `ark-ingest` reassembles like captured export traffic (`src/flows/stream.rs`):
//! TCP: a SYN, one data segment per IPFIX message (split above 65000 bytes), FIN at the end (RST on a
//! framing error); SCTP: an INIT chunk, one DATA chunk per user message with its stream id (fragmented
//! above 65000 bytes), SHUTDOWN at the end. The spooler frames TCP itself, so every segment starts at a
//! message boundary.
//!
//! Template lifetime is the transport session, and exporters send templates only once on TCP/SCTP.
//! So that every spooled file can be ingested on its own, the templates and options templates seen so
//! far on a connection, plus the last options data set of each options template (sampling interval,
//! systemInitTimeMilliseconds, ...), are replayed (as one extra IPFIX message per observation domain)
//! at the start of every file after the first.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

use crate::{Counters, Opts, Reg, STOP, Spool, ip_header, log, native_header, native_record, now_us};

const MAX_CHUNK: usize = 65000;

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

/// IPFIX (set id 2) and options (set id 3) template records seen on one transport session,
/// per (observation domain, set id, template id).
#[derive(Default)]
pub struct TplCache {
    recs: BTreeMap<(u32, u16, u16), Vec<u8>>,
    /// Last options data set per (domain, options template id): sampling, systemInitTime, ...
    opt_data: BTreeMap<(u32, u16), Vec<u8>>,
}

impl TplCache {
    /// Learn the template sets of one IPFIX message (withdrawals remove).
    pub fn learn(&mut self, m: &[u8]) {
        if m.len() < 16 || be16(m, 0) != 10 {
            return;
        }
        let len = (be16(m, 2) as usize).min(m.len());
        let dom = u32::from_be_bytes([m[12], m[13], m[14], m[15]]);
        let mut o = 16;
        while o + 4 <= len {
            let (sid, slen) = (be16(m, o), be16(m, o + 2) as usize);
            if slen < 4 || o + slen > len {
                return;
            }
            if sid >= 256 && self.recs.contains_key(&(dom, 3, sid)) {
                self.opt_data.insert((dom, sid), m[o..o + slen].to_vec());
            }
            if sid == 2 || sid == 3 {
                let set = &m[o + 4..o + slen];
                let hl = if sid == 2 { 4 } else { 6 };
                let mut r = 0;
                while r + 4 <= set.len() {
                    let (tid, cnt) = (be16(set, r), be16(set, r + 2) as usize);
                    if cnt == 0 {
                        // withdrawal: one template, or all of this set type (tid == set id)
                        if tid == sid {
                            self.recs.retain(|k, _| !(k.0 == dom && k.1 == sid));
                            if sid == 3 {
                                self.opt_data.retain(|k, _| k.0 != dom);
                            }
                        } else {
                            self.recs.remove(&(dom, sid, tid));
                            self.opt_data.remove(&(dom, tid));
                        }
                        r += 4;
                        continue;
                    }
                    if r + hl > set.len() {
                        break;
                    }
                    let mut e = r + hl;
                    let mut ok = true;
                    for _ in 0..cnt {
                        if e + 4 > set.len() {
                            ok = false;
                            break;
                        }
                        e += if set[e] & 0x80 != 0 { 8 } else { 4 };
                    }
                    if !ok || e > set.len() {
                        break;
                    }
                    self.recs.insert((dom, sid, tid), set[r..e].to_vec());
                    r = e;
                }
            }
            o += slen;
        }
    }

    /// One IPFIX message per observation domain carrying all known template records.
    pub fn replay(&self, export_secs: u32) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut doms: Vec<u32> = self.recs.keys().map(|k| k.0).collect();
        doms.dedup();
        for d in doms {
            let mut m = vec![0, 10, 0, 0];
            m.extend_from_slice(&export_secs.to_be_bytes());
            m.extend_from_slice(&0u32.to_be_bytes());
            m.extend_from_slice(&d.to_be_bytes());
            for sid in [2u16, 3] {
                let recs: Vec<&Vec<u8>> = self.recs.iter().filter(|(k, _)| k.0 == d && k.1 == sid).map(|(_, v)| v).collect();
                if recs.is_empty() {
                    continue;
                }
                let n: usize = 4 + recs.iter().map(|r| r.len()).sum::<usize>();
                if m.len() + n > 65535 {
                    break; // cannot happen with real template counts; never write an oversized message
                }
                m.extend_from_slice(&sid.to_be_bytes());
                m.extend_from_slice(&(n as u16).to_be_bytes());
                for r in recs {
                    m.extend_from_slice(r);
                }
            }
            for (_, set) in self.opt_data.range((d, 0)..=(d, u16::MAX)) {
                if m.len() + set.len() <= 65535 {
                    m.extend_from_slice(set);
                }
            }
            let l = m.len() as u16;
            m[2..4].copy_from_slice(&l.to_be_bytes());
            if m.len() > 16 {
                out.push(m);
            }
        }
        out
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Proto {
    Tcp,
    Sctp,
}

/// Writes one connection / association as synthetic packets.
struct Conn {
    sp: Spool,
    src: SocketAddr,
    dst: SocketAddr,
    proto: Proto,
    seq: u32,
    tsn: u32,
    ssn: BTreeMap<u16, u16>,
    tpl: TplCache,
    pkt: Vec<u8>,
    rec: Vec<u8>,
}

impl Conn {
    fn new(sp: Spool, src: SocketAddr, dst: SocketAddr, proto: Proto, conn: u64) -> Conn {
        let isn = (conn as u32).wrapping_mul(0x9e37_79b9);
        Conn {
            sp,
            src,
            dst,
            proto,
            seq: isn,
            tsn: isn,
            ssn: BTreeMap::new(),
            tpl: TplCache::default(),
            pkt: Vec::new(),
            rec: Vec::new(),
        }
    }

    fn write_pkt(&mut self) -> io::Result<()> {
        let ts = now_us();
        self.sp.set_header(native_header(101))?;
        native_record(ts, &self.pkt, &mut self.rec);
        self.sp.record(&self.rec, ts / 1_000_000)
    }

    fn tcp(&mut self, flags: u8, data: &[u8]) -> io::Result<()> {
        ip_header(self.src, self.dst, 6, (20 + data.len()) as u16, &mut self.pkt);
        self.pkt.extend_from_slice(&self.src.port().to_be_bytes());
        self.pkt.extend_from_slice(&self.dst.port().to_be_bytes());
        self.pkt.extend_from_slice(&self.seq.to_be_bytes());
        self.pkt.extend_from_slice(&[0, 0, 0, 0, 5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
        self.pkt.extend_from_slice(data);
        self.seq = self.seq.wrapping_add(data.len() as u32 + (flags & 3 != 0) as u32);
        self.write_pkt()
    }

    fn sctp(&mut self, chunk: &[u8]) -> io::Result<()> {
        let pad = (4 - chunk.len() % 4) % 4;
        ip_header(self.src, self.dst, 132, (12 + chunk.len() + pad) as u16, &mut self.pkt);
        self.pkt.extend_from_slice(&self.src.port().to_be_bytes());
        self.pkt.extend_from_slice(&self.dst.port().to_be_bytes());
        self.pkt.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]); // verification tag, checksum (not computed)
        self.pkt.extend_from_slice(chunk);
        self.pkt.extend(std::iter::repeat_n(0, pad));
        self.write_pkt()
    }

    fn start(&mut self) -> io::Result<()> {
        match self.proto {
            Proto::Tcp => self.tcp(0x02, &[]),
            // INIT: initiate tag, a_rwnd, outbound / inbound streams, initial TSN
            Proto::Sctp => {
                let mut c = vec![1, 0, 0, 20];
                c.extend_from_slice(&1u32.to_be_bytes());
                c.extend_from_slice(&65536u32.to_be_bytes());
                c.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
                c.extend_from_slice(&self.tsn.to_be_bytes());
                self.sctp(&c)
            }
        }
    }

    fn end(&mut self, abort: bool) -> io::Result<()> {
        match (self.proto, abort) {
            (Proto::Tcp, false) => self.tcp(0x11, &[]),
            (Proto::Tcp, true) => self.tcp(0x04, &[]),
            (Proto::Sctp, false) => {
                let mut c = vec![7, 0, 0, 8];
                c.extend_from_slice(&self.tsn.wrapping_sub(1).to_be_bytes());
                self.sctp(&c)
            }
            (Proto::Sctp, true) => self.sctp(&[6, 0, 0, 4]),
        }
    }

    fn put(&mut self, sid: u16, m: &[u8]) -> io::Result<()> {
        match self.proto {
            Proto::Tcp => {
                for c in m.chunks(MAX_CHUNK) {
                    self.tcp(0x18, c)?;
                }
            }
            Proto::Sctp => {
                let ssn = *self.ssn.entry(sid).and_modify(|x| *x = x.wrapping_add(1)).or_insert(0);
                let n = m.len().div_ceil(MAX_CHUNK).max(1);
                let pieces: Vec<&[u8]> = if m.is_empty() { vec![&[][..]] } else { m.chunks(MAX_CHUNK).collect() };
                for (i, c) in pieces.into_iter().enumerate() {
                    let flags = (if i == 0 { 2 } else { 0 }) | (if i + 1 == n { 1 } else { 0 });
                    let mut ch = vec![0u8, flags, 0, 0];
                    ch.extend_from_slice(&self.tsn.to_be_bytes());
                    ch.extend_from_slice(&sid.to_be_bytes());
                    ch.extend_from_slice(&ssn.to_be_bytes());
                    ch.extend_from_slice(&0u32.to_be_bytes());
                    ch.extend_from_slice(c);
                    let l = ch.len() as u16;
                    ch[2..4].copy_from_slice(&l.to_be_bytes());
                    self.tsn = self.tsn.wrapping_add(1);
                    self.sctp(&ch)?;
                }
            }
        }
        Ok(())
    }

    /// One export message; a new file starts with the template replay.
    fn message(&mut self, sid: u16, m: &[u8]) -> io::Result<()> {
        if self.sp.will_open(m.len() + 64) {
            self.sp.finish()?;
            self.sp.hold = true;
            let r = (|| {
                for t in self.tpl.replay((now_us() / 1_000_000) as u32) {
                    self.put(0, &t)?;
                }
                self.put(sid, m)
            })();
            self.sp.hold = false;
            r?;
        } else {
            self.put(sid, m)?;
        }
        self.tpl.learn(m);
        Ok(())
    }
}

/// Split a TCP byte stream into IPFIX messages.
fn pump_tcp(mut s: TcpStream, c: &mut Conn) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut buf: Vec<u8> = Vec::with_capacity(1 << 17);
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let mut o = 0;
        while buf.len() - o >= 4 {
            let (ver, len) = (be16(&buf, o), be16(&buf, o + 2) as usize);
            if ver != 10 || len < 16 {
                c.sp.ctr.stream_errors.fetch_add(1, Relaxed);
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("not an IPFIX message (version {ver}, length {len})")));
            }
            if buf.len() - o < len {
                break;
            }
            let m = buf[o..o + len].to_vec();
            c.message(0, &m)?;
            o += len;
        }
        buf.drain(..o);
        if STOP.load(Relaxed) {
            c.sp.ctr.truncated_tail_bytes.fetch_add(buf.len() as u64, Relaxed);
            return Ok(());
        }
        match s.read(&mut chunk) {
            Ok(0) => {
                c.sp.ctr.truncated_tail_bytes.fetch_add(buf.len() as u64, Relaxed);
                return Ok(());
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {
                if !c.sp.hold {
                    c.sp.tick()?;
                }
            }
            Err(e) => {
                c.sp.ctr.stream_errors.fetch_add(1, Relaxed);
                return Err(e);
            }
        }
    }
}

const SOL_SCTP: libc::c_int = 132;
const SCTP_RECVRCVINFO: libc::c_int = 32;
const SCTP_RCVINFO: libc::c_int = 3;

fn sockaddr_of(a: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match a {
        SocketAddr::V4(v) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v.ip().octets()) },
                sin_zero: [0; 8],
            };
            unsafe { std::ptr::write(&mut ss as *mut _ as *mut libc::sockaddr_in, sin) };
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: v.ip().octets() },
                sin6_scope_id: v.scope_id(),
            };
            unsafe { std::ptr::write(&mut ss as *mut _ as *mut libc::sockaddr_in6, sin6) };
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (ss, len as libc::socklen_t)
}

fn addr_of(ss: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            let s = unsafe { &*(ss as *const _ as *const libc::sockaddr_in) };
            Some(SocketAddr::from((s.sin_addr.s_addr.to_ne_bytes(), u16::from_be(s.sin_port))))
        }
        libc::AF_INET6 => {
            let s = unsafe { &*(ss as *const _ as *const libc::sockaddr_in6) };
            Some(SocketAddr::from((s.sin6_addr.s6_addr, u16::from_be(s.sin6_port))))
        }
        _ => None,
    }
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// One-to-one style SCTP listener (`SOCK_STREAM`, `IPPROTO_SCTP`) with per-message stream ids.
fn sctp_listen(addr: SocketAddr) -> io::Result<(OwnedFd, SocketAddr)> {
    let fam = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let fd = cvt(unsafe { libc::socket(fam, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, libc::IPPROTO_SCTP) })?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    let sz = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    cvt(unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, &one as *const _ as *const libc::c_void, sz) })?;
    cvt(unsafe { libc::setsockopt(fd.as_raw_fd(), SOL_SCTP, SCTP_RECVRCVINFO, &one as *const _ as *const libc::c_void, sz) })?;
    let (ss, len) = sockaddr_of(&addr);
    cvt(unsafe { libc::bind(fd.as_raw_fd(), &ss as *const _ as *const libc::sockaddr, len) })?;
    cvt(unsafe { libc::listen(fd.as_raw_fd(), 64) })?;
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    cvt(unsafe { libc::getsockname(fd.as_raw_fd(), &mut ss as *mut _ as *mut libc::sockaddr, &mut len) })?;
    let local = addr_of(&ss).unwrap_or(addr);
    Ok((fd, local))
}

/// Receive SCTP user messages (reassembling partial deliveries) until the association ends.
fn pump_sctp(fd: OwnedFd, c: &mut Conn) -> io::Result<()> {
    let tv = libc::timeval { tv_sec: 0, tv_usec: 500_000 };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    let mut data = vec![0u8; 1 << 17];
    let mut cbuf = [0u64; 32];
    let mut msg: Vec<u8> = Vec::new();
    let mut sid = 0u16;
    while !STOP.load(Relaxed) {
        let mut iov = libc::iovec { iov_base: data.as_mut_ptr() as *mut libc::c_void, iov_len: data.len() };
        let mut mh: libc::msghdr = unsafe { std::mem::zeroed() };
        mh.msg_iov = &mut iov;
        mh.msg_iovlen = 1;
        mh.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        mh.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut mh, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) {
                if !c.sp.hold {
                    c.sp.tick()?;
                }
                continue;
            }
            c.sp.ctr.stream_errors.fetch_add(1, Relaxed);
            return Err(e);
        }
        if n == 0 {
            c.sp.ctr.truncated_tail_bytes.fetch_add(msg.len() as u64, Relaxed);
            return Ok(());
        }
        // stream id from the SCTP_RCVINFO control message (struct sctp_rcvinfo: rcv_sid first)
        let mut cm = unsafe { libc::CMSG_FIRSTHDR(&mh) };
        while !cm.is_null() {
            let h = unsafe { &*cm };
            if h.cmsg_level == SOL_SCTP && h.cmsg_type == SCTP_RCVINFO {
                let p = unsafe { libc::CMSG_DATA(cm) };
                sid = u16::from_ne_bytes(unsafe { [*p, *p.add(1)] });
            }
            cm = unsafe { libc::CMSG_NXTHDR(&mh, cm) };
        }
        if mh.msg_flags & 0x8000 != 0 {
            continue; // MSG_NOTIFICATION (not subscribed, but be safe)
        }
        msg.extend_from_slice(&data[..n as usize]);
        if mh.msg_flags & libc::MSG_EOR != 0 {
            if msg.len() <= 65535 {
                c.message(sid, &msg)?;
            } else {
                c.sp.ctr.udp_malformed.fetch_add(1, Relaxed);
            }
            msg.clear();
        } else if msg.len() > 1 << 20 {
            c.sp.ctr.stream_errors.fetch_add(1, Relaxed);
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SCTP message larger than 1 MiB"));
        }
    }
    Ok(())
}

enum Listener {
    Tcp(TcpListener),
    Sctp(OwnedFd),
}

enum Accepted {
    Tcp(TcpStream),
    Sctp(OwnedFd),
}

/// `flow-tcp` / `flow-sctp` input: accept exporters, one file series per connection.
pub fn flow_stream_server(opts: Arc<Opts>, iface: String, addr: String, proto: Proto, ctr: Arc<Counters>, reg: Option<Sender<Reg>>) {
    let r: io::Result<(Listener, SocketAddr)> = (|| {
        let sa: SocketAddr =
            std::net::ToSocketAddrs::to_socket_addrs(&addr)?.next().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address"))?;
        Ok(match proto {
            Proto::Tcp => {
                let l = TcpListener::bind(sa)?;
                l.set_nonblocking(true)?;
                let a = l.local_addr()?;
                (Listener::Tcp(l), a)
            }
            Proto::Sctp => {
                let (fd, a) = sctp_listen(sa)?;
                unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
                (Listener::Sctp(fd), a)
            }
        })
    })();
    let (l, local) = match r {
        Ok(x) => x,
        Err(e) => {
            log(format!("{iface}: listen {addr} ({}): {e}", if proto == Proto::Tcp { "tcp" } else { "sctp" }));
            crate::STOP.store(true, Relaxed);
            return;
        }
    };
    log(format!("{iface}: flow export over {} on {local}", if proto == Proto::Tcp { "TCP (IPFIX)" } else { "SCTP" }));
    let active = Arc::new(AtomicU64::new(0));
    let mut conn = 0u64;
    let mut handles = Vec::new();
    while !STOP.load(Relaxed) {
        let acc: io::Result<(Accepted, SocketAddr)> = match &l {
            Listener::Tcp(l) => l.accept().map(|(s, p)| (Accepted::Tcp(s), p)),
            Listener::Sctp(fd) => {
                let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                match cvt(unsafe { libc::accept4(fd.as_raw_fd(), &mut ss as *mut _ as *mut libc::sockaddr, &mut len, libc::SOCK_CLOEXEC) }) {
                    Ok(n) => {
                        let peer = addr_of(&ss).unwrap_or(local);
                        Ok((Accepted::Sctp(unsafe { OwnedFd::from_raw_fd(n) }), peer))
                    }
                    Err(e) => Err(e),
                }
            }
        };
        match acc {
            Ok((s, peer)) => {
                if active.load(Relaxed) as usize >= opts.max_conns {
                    log(format!("{iface}: refusing {peer}: --max-conns reached"));
                    continue;
                }
                conn += 1;
                ctr.connections.fetch_add(1, Relaxed);
                active.fetch_add(1, Relaxed);
                let (opts, iface, ctr, reg, active) = (opts.clone(), iface.clone(), ctr.clone(), reg.clone(), active.clone());
                // the listener's local address is the collector side of every synthetic packet
                let dst = local;
                handles.push(thread::spawn(move || {
                    log(format!("{iface}: exporter connection {conn} from {peer}"));
                    match Spool::new(opts, &iface, conn, ctr, reg) {
                        Ok(sp) => {
                            let mut c = Conn::new(sp, peer, dst, proto, conn);
                            let r = c.start().and_then(|_| match s {
                                Accepted::Tcp(s) => {
                                    let _ = s.set_nonblocking(false);
                                    pump_tcp(s, &mut c)
                                }
                                Accepted::Sctp(fd) => pump_sctp(fd, &mut c),
                            });
                            if let Err(e) = &r {
                                log(format!("{iface}: connection {conn}: {e}"));
                            }
                            if let Err(e) = c.end(r.is_err()) {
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

#[cfg(test)]
mod tests {
    use super::TplCache;

    #[test]
    fn template_cache_learn_replay_withdraw() {
        // IPFIX message, domain 7: template 256 (2 fields, one enterprise) + options template 257
        let mut m = vec![0, 10, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7];
        let t = [0x01, 0x00, 0, 2, 0, 8, 0, 4, 0x80, 1, 0, 4, 0, 0, 0, 9];
        m.extend_from_slice(&[0, 2, 0, 4 + t.len() as u8]);
        m.extend_from_slice(&t);
        let o = [0x01, 0x01, 0, 2, 0, 1, 0, 149, 0, 4, 0, 160, 0, 8];
        m.extend_from_slice(&[0, 3, 0, 4 + o.len() as u8]);
        m.extend_from_slice(&o);
        m.extend_from_slice(&[0, 0]); // padding
        let l = m.len() as u8;
        m[3] = l;
        let mut c = TplCache::default();
        c.learn(&m);
        let r = c.replay(5);
        assert_eq!(r.len(), 1);
        let mut c2 = TplCache::default();
        c2.learn(&r[0]);
        assert_eq!(c2.recs, c.recs);
        assert_eq!(c.recs.len(), 2);
        // withdraw template 256
        let w = [0, 10, 0, 24, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7, 0, 2, 0, 8, 1, 0, 0, 0];
        c.learn(&w);
        assert_eq!(c.recs.len(), 1);
    }
}
