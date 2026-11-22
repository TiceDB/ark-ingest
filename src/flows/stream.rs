//! Export traffic over TCP and SCTP, reassembled from packets (pcaps of export traffic, files spooled
//! by `ark-spool` `flow-tcp` / `flow-sctp` inputs):
//!
//! * **TCP** (IPFIX, RFC 7011 §10.4): messages back to back in the byte stream, framed by the
//!   message length. NetFlow v9 packets (RFC 3954 has no TCP mapping, but exporters write them back
//!   to back the same way) carry no length and are framed by parsing ([`super::v9frame`]): a packet
//!   whose data FlowSet has no known template cannot be framed and is skipped (counted in
//!   `stream_unframed` / `stream_skipped_bytes`). Segments are ordered by sequence number (retransmissions/overlaps trimmed,
//!   out-of-order data buffered up to 4 MiB per connection, a hole that never fills is skipped and the
//!   framing re-synchronised on the next plausible message header). A connection picked up mid-stream
//!   (no SYN, e.g. a capture or spool file that starts later) is re-synchronised the same way.
//! * **SCTP** (IPFIX RFC 7011 §10.2, NetFlow v9 RFC 3954): one export message per SCTP user message on
//!   any stream; fragmented user messages (B/E flags, consecutive TSNs per stream) are reassembled,
//!   retransmitted TSNs are ignored.
//!
//! Template lifetime = transport session: a SYN / INIT starts a new session (templates of the previous
//! one on the same 4-tuple are dropped), FIN/RST / SHUTDOWN/ABORT end it. Templates are kept per
//! association (not per SCTP stream), so exporters sending templates on stream 0 and data on others work.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use super::FlowStats;
use super::v9frame::{V9, V9Framer};

/// Exporter address, exporter port, collector address, collector port.
type Key = ([u8; 16], u16, [u8; 16], u16);

/// What the transport layer hands to the decoders.
#[derive(Debug, PartialEq)]
pub enum Ev {
    /// One complete export message of transport session `session` (never 0; 0 = UDP).
    Msg { exporter: [u8; 16], session: u64, data: Vec<u8> },
    /// The session ended: its templates are no longer valid.
    End { exporter: [u8; 16], session: u64 },
}

const MAX_OOO: usize = 4 << 20;
const MAX_CONNS: usize = 65536;
/// A connection that never shows a plausible IPFIX header within this many bytes is ignored.
const MAX_JUNK: u64 = 64 << 10;

struct Tcp {
    session: u64,
    /// Absolute stream offset of the next expected byte, and its sequence number.
    next_abs: u64,
    next_seq: u32,
    buf: Vec<u8>,
    ooo: BTreeMap<u64, Vec<u8>>,
    ooo_bytes: usize,
    synced: bool,
    ever_synced: bool,
    junk: u64,
    dead: bool,
    /// Export protocol version of the connection (9 or 10), set by the first framed message.
    ver: Option<u16>,
    v9: V9Framer,
}

struct Sctp {
    session: u64,
    /// Per stream: next TSN of a fragmented message and its data so far.
    frag: HashMap<u16, (u32, Vec<u8>)>,
    seen: HashSet<u32>,
    seen_q: VecDeque<u32>,
}

#[derive(Default)]
pub struct Streams {
    tcp: HashMap<Key, Tcp>,
    sctp: HashMap<Key, Sctp>,
    next_id: u64,
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Plausible IPFIX message start at `b[0..]` (version 10, sane length, first set header fits).
fn plausible(b: &[u8]) -> Option<bool> {
    if b.len() < 4 {
        return None;
    }
    if be16(b, 0) != 10 {
        return Some(false);
    }
    let len = be16(b, 2) as usize;
    if len < 16 {
        return Some(false);
    }
    if len == 16 {
        return Some(true);
    }
    if b.len() < 20 {
        return None;
    }
    let (sid, slen) = (be16(b, 16), be16(b, 18) as usize);
    Some((sid == 2 || sid == 3 || sid >= 256) && slen >= 4 && slen <= len - 16)
}

impl Streams {
    fn new_session(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Open sessions (TCP connections + SCTP associations).
    pub fn open(&self) -> usize {
        self.tcp.len() + self.sctp.len()
    }

    /// One TCP segment (`l4` = TCP header + payload) from `src` to the collector `dst`.
    pub fn tcp(&mut self, src: [u8; 16], dst: [u8; 16], l4: &[u8], out: &mut Vec<Ev>, st: &mut FlowStats) {
        if l4.len() < 20 {
            return;
        }
        let doff = (l4[12] >> 4) as usize * 4;
        if doff < 20 || doff > l4.len() {
            return;
        }
        let key = (src, be16(l4, 0), dst, be16(l4, 2));
        let seq = be32(l4, 4);
        let flags = l4[13];
        let (syn, fin, rst) = (flags & 2 != 0, flags & 1 != 0, flags & 4 != 0);
        let mut data = &l4[doff..];
        if syn && let Some(old) = self.tcp.remove(&key) {
            out.push(Ev::End { exporter: src, session: old.session });
        }
        if !self.tcp.contains_key(&key) {
            if (data.is_empty() && !syn) || self.tcp.len() >= MAX_CONNS {
                return;
            }
            let session = self.new_session();
            st.tcp_sessions += 1;
            let start = if syn { seq.wrapping_add(1) } else { seq };
            self.tcp.insert(
                key,
                Tcp {
                    session,
                    next_abs: 0,
                    next_seq: start,
                    buf: Vec::new(),
                    ooo: BTreeMap::new(),
                    ooo_bytes: 0,
                    synced: syn,
                    ever_synced: false,
                    junk: 0,
                    dead: false,
                    ver: None,
                    v9: V9Framer::default(),
                },
            );
        }
        let c = self.tcp.get_mut(&key).unwrap();
        if syn {
            data = &[]; // data on a SYN is not used by exporters
        }
        if !data.is_empty() && !c.dead {
            let abs = c.next_abs as i64 + (seq.wrapping_sub(c.next_seq) as i32) as i64;
            if abs <= c.next_abs as i64 {
                let skip = (c.next_abs as i64 - abs) as usize;
                if skip < data.len() {
                    c.push(&data[skip..]);
                }
            } else if c.ooo_bytes + data.len() <= MAX_OOO {
                let e = c.ooo.entry(abs as u64).or_default();
                if data.len() > e.len() {
                    c.ooo_bytes += data.len() - e.len();
                    *e = data.to_vec();
                }
            } else {
                // a hole that does not fill: skip to the first buffered segment, resync the framing
                let first = c.ooo.keys().next().copied().unwrap_or(abs as u64);
                st.stream_skipped_bytes += first - c.next_abs + c.buf.len() as u64;
                st.stream_resyncs += 1;
                c.next_seq = c.next_seq.wrapping_add((first - c.next_abs) as u32);
                c.next_abs = first;
                c.buf.clear();
                c.synced = false;
                c.ooo_bytes += data.len();
                if let Some(old) = c.ooo.insert(abs as u64, data.to_vec()) {
                    c.ooo_bytes -= old.len();
                }
            }
            c.pull_ooo();
            c.frame(src, out, st);
        }
        if fin || rst {
            let c = self.tcp.remove(&key).unwrap();
            st.stream_skipped_bytes += c.buf.len() as u64 + c.ooo_bytes as u64;
            out.push(Ev::End { exporter: src, session: c.session });
        }
    }

    /// One SCTP packet (`l4` = common header + chunks) from `src` to the collector `dst`.
    pub fn sctp(&mut self, src: [u8; 16], dst: [u8; 16], l4: &[u8], out: &mut Vec<Ev>, st: &mut FlowStats) {
        if l4.len() < 12 {
            return;
        }
        let key = (src, be16(l4, 0), dst, be16(l4, 2));
        let mut o = 12;
        while o + 4 <= l4.len() {
            let (typ, flags, clen) = (l4[o], l4[o + 1], be16(l4, o + 2) as usize);
            if clen < 4 || o + clen > l4.len() {
                break;
            }
            let v = &l4[o + 4..o + clen];
            o += (clen + 3) & !3;
            match typ {
                // INIT: a new association
                1 => {
                    if let Some(old) = self.sctp.remove(&key) {
                        out.push(Ev::End { exporter: src, session: old.session });
                    }
                    self.sctp_assoc(key, st);
                }
                // DATA: TSN, stream id, stream seq, PPID, user data
                0 if v.len() >= 12 => {
                    if !self.sctp.contains_key(&key) && !self.sctp_assoc(key, st) {
                        continue;
                    }
                    let a = self.sctp.get_mut(&key).unwrap();
                    let (tsn, sid) = (be32(v, 0), be16(v, 4));
                    let d = &v[12..];
                    if !a.seen.insert(tsn) {
                        continue; // retransmission
                    }
                    a.seen_q.push_back(tsn);
                    if a.seen_q.len() > 8192 {
                        let t = a.seen_q.pop_front().unwrap();
                        a.seen.remove(&t);
                    }
                    let (b, e) = (flags & 2 != 0, flags & 1 != 0);
                    let msg = if b && e {
                        Some(d.to_vec())
                    } else if b {
                        if let Some((_, old)) = a.frag.insert(sid, (tsn.wrapping_add(1), d.to_vec())) {
                            st.stream_skipped_bytes += old.len() as u64;
                        }
                        None
                    } else {
                        match a.frag.get_mut(&sid) {
                            Some((next, buf)) if *next == tsn && buf.len() + d.len() <= 1 << 20 => {
                                buf.extend_from_slice(d);
                                *next = tsn.wrapping_add(1);
                                if e { a.frag.remove(&sid).map(|x| x.1) } else { None }
                            }
                            _ => {
                                st.stream_skipped_bytes += d.len() as u64;
                                if let Some((_, old)) = a.frag.remove(&sid) {
                                    st.stream_skipped_bytes += old.len() as u64;
                                }
                                None
                            }
                        }
                    };
                    if let Some(data) = msg {
                        st.stream_messages += 1;
                        out.push(Ev::Msg { exporter: src, session: a.session, data });
                    }
                }
                // ABORT, SHUTDOWN, SHUTDOWN ACK, SHUTDOWN COMPLETE: the association ends
                6 | 7 | 8 | 14 => {
                    if let Some(old) = self.sctp.remove(&key) {
                        out.push(Ev::End { exporter: src, session: old.session });
                    }
                }
                _ => {}
            }
        }
    }

    fn sctp_assoc(&mut self, key: Key, st: &mut FlowStats) -> bool {
        if self.sctp.len() >= MAX_CONNS {
            return false;
        }
        let session = self.new_session();
        st.sctp_associations += 1;
        self.sctp.insert(key, Sctp { session, frag: HashMap::new(), seen: HashSet::new(), seen_q: VecDeque::new() });
        true
    }
}

impl Tcp {
    fn push(&mut self, d: &[u8]) {
        self.buf.extend_from_slice(d);
        self.next_abs += d.len() as u64;
        self.next_seq = self.next_seq.wrapping_add(d.len() as u32);
    }

    fn pull_ooo(&mut self) {
        while let Some((&abs, _)) = self.ooo.first_key_value() {
            if abs > self.next_abs {
                break;
            }
            let d = self.ooo.remove(&abs).unwrap();
            self.ooo_bytes -= d.len();
            let skip = (self.next_abs - abs) as usize;
            if skip < d.len() {
                self.push(&d[skip..]);
            }
        }
    }

    /// Plausible message start (IPFIX or NetFlow v9, the connection's version once known).
    fn plausible(&self, b: &[u8]) -> Option<bool> {
        match self.ver {
            Some(10) => plausible(b),
            Some(_) => self.v9.plausible(b),
            None => match plausible(b) {
                Some(false) => self.v9.plausible(b),
                x => x,
            },
        }
    }

    fn frame(&mut self, exporter: [u8; 16], out: &mut Vec<Ev>, st: &mut FlowStats) {
        let mut pos = 0;
        loop {
            let b = &self.buf[pos..];
            if !self.synced {
                let mut found = None;
                let mut i = 0;
                while i + 4 <= b.len() {
                    match self.plausible(&b[i..]) {
                        Some(true) => {
                            found = Some(i);
                            break;
                        }
                        None => break, // need more data to decide
                        Some(false) => i += 1,
                    }
                }
                st.stream_skipped_bytes += i as u64;
                self.junk += i as u64;
                pos += i;
                if found.is_none() {
                    if !self.ever_synced && self.junk > MAX_JUNK {
                        self.dead = true;
                        self.buf.clear();
                        return;
                    }
                    break;
                }
                self.synced = true;
                continue;
            }
            if b.len() < 4 {
                break;
            }
            let ver = be16(b, 0);
            let len = match ver {
                10 if self.ver != Some(9) => {
                    let len = be16(b, 2) as usize;
                    if len < 16 {
                        st.stream_resyncs += 1;
                        self.synced = false;
                        continue;
                    }
                    if b.len() < len {
                        break;
                    }
                    len
                }
                9 if self.ver != Some(10) => match self.v9.frame(b) {
                    V9::Need => break,
                    V9::Packet(n) => n,
                    V9::Skip(n) => {
                        st.stream_unframed += 1;
                        st.stream_skipped_bytes += n as u64;
                        pos += n;
                        continue;
                    }
                    V9::Bad => {
                        st.stream_resyncs += 1;
                        st.stream_skipped_bytes += 1;
                        pos += 1;
                        self.synced = false;
                        continue;
                    }
                },
                _ => {
                    st.stream_resyncs += 1;
                    self.synced = false;
                    continue;
                }
            };
            self.ever_synced = true;
            self.ver = Some(ver);
            st.stream_messages += 1;
            out.push(Ev::Msg { exporter, session: self.session, data: b[..len].to_vec() });
            pos += len;
        }
        self.buf.drain(..pos);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 20];
        h[0..2].copy_from_slice(&50000u16.to_be_bytes());
        h[2..4].copy_from_slice(&4739u16.to_be_bytes());
        h[4..8].copy_from_slice(&seq.to_be_bytes());
        h[12] = 5 << 4;
        h[13] = flags;
        h.extend_from_slice(data);
        h
    }

    fn msg(n: u8) -> Vec<u8> {
        // IPFIX header + one data set of 4 bytes
        let mut m = vec![0, 10, 0, 24, 0, 0, 0, 0, 0, 0, 0, n, 0, 0, 0, 1];
        m.extend_from_slice(&[1, 0, 0, 8, n, n, n, n]);
        m
    }

    #[test]
    fn tcp_reorder_retransmit_resync() {
        let mut s = Streams::default();
        let mut st = FlowStats::default();
        let mut out = Vec::new();
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let stream: Vec<u8> = (1..=4).flat_map(msg).collect();
        s.tcp(a, b, &seg(99, 2, &[]), &mut out, &mut st);
        // segments split mid-message, out of order, with a retransmission
        s.tcp(a, b, &seg(100 + 30, 0x18, &stream[30..70]), &mut out, &mut st);
        s.tcp(a, b, &seg(100, 0x18, &stream[..30]), &mut out, &mut st);
        s.tcp(a, b, &seg(100, 0x18, &stream[..50]), &mut out, &mut st);
        s.tcp(a, b, &seg(100 + 70, 0x19, &stream[70..]), &mut out, &mut st);
        let msgs: Vec<_> = out.iter().filter_map(|e| if let Ev::Msg { data, .. } = e { Some(data.clone()) } else { None }).collect();
        assert_eq!(msgs, (1..=4).map(msg).collect::<Vec<_>>());
        assert!(matches!(out.last(), Some(Ev::End { session: 1, .. })));
        // mid-stream pickup with garbage in front: resynchronised
        out.clear();
        let mut d = vec![0xee; 7];
        d.extend(msg(9));
        s.tcp(a, b, &seg(5000, 0x18, &d), &mut out, &mut st);
        assert_eq!(out, vec![Ev::Msg { exporter: a, session: 2, data: msg(9) }]);
        assert_eq!(st.tcp_sessions, 2);
        // garbage never panics
        for n in 0..60 {
            let g: Vec<u8> = (0..n).map(|i| (i * 37 % 251) as u8).collect();
            s.tcp(a, b, &g, &mut out, &mut st);
            s.sctp(a, b, &g, &mut out, &mut st);
        }
    }

    /// NetFlow v9 packet: source id 3, template 256 (one 4-byte field) when `tpl`, `n` data records.
    fn v9(seq: u32, tpl: bool, n: usize) -> Vec<u8> {
        let mut m = vec![0, 9, 0, (n + tpl as usize) as u8, 0, 0, 0, 1, 0x65, 0, 0, 0];
        m.extend_from_slice(&seq.to_be_bytes());
        m.extend_from_slice(&3u32.to_be_bytes());
        if tpl {
            m.extend_from_slice(&[0, 0, 0, 12, 1, 0, 0, 1, 0, 8, 0, 4]);
        }
        m.extend_from_slice(&[1, 0, 0, 4 + 4 * n as u8]);
        m.extend((0..4 * n).map(|i| i as u8));
        m
    }

    #[test]
    fn tcp_netflow_v9_framing() {
        let mut s = Streams::default();
        let mut st = FlowStats::default();
        let mut out = Vec::new();
        let (a, b) = ([1u8; 16], [2u8; 16]);
        // data before its template (skipped), template + data, then data cut across segments
        let pk = [v9(0, false, 2), v9(1, true, 3), v9(2, false, 1), v9(3, false, 5)];
        let stream: Vec<u8> = pk.concat();
        s.tcp(a, b, &seg(99, 2, &[]), &mut out, &mut st);
        for (i, c) in stream.chunks(7).enumerate() {
            s.tcp(a, b, &seg(100 + 7 * i as u32, 0x18, c), &mut out, &mut st);
        }
        s.tcp(a, b, &seg(100 + stream.len() as u32, 0x11, &[]), &mut out, &mut st);
        let msgs: Vec<_> = out.iter().filter_map(|e| if let Ev::Msg { data, .. } = e { Some(data.clone()) } else { None }).collect();
        assert_eq!(msgs, pk[1..].to_vec());
        assert_eq!((st.stream_unframed, st.stream_skipped_bytes, st.stream_resyncs), (1, pk[0].len() as u64, 0));
        // mid-stream pickup (no SYN) starting inside a packet: re-synchronised on the next header
        out.clear();
        let d: Vec<u8> = [&v9(7, false, 2)[9..], &v9(8, true, 1)[..], &v9(9, false, 2)[..]].concat();
        s.tcp(a, b, &seg(1, 0x18, &d), &mut out, &mut st);
        assert_eq!(out, vec![Ev::Msg { exporter: a, session: 2, data: v9(8, true, 1) }, Ev::Msg { exporter: a, session: 2, data: v9(9, false, 2) }]);
    }

    #[test]
    fn sctp_fragments_and_shutdown() {
        let mut s = Streams::default();
        let mut st = FlowStats::default();
        let mut out = Vec::new();
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let chunk = |typ: u8, flags: u8, tsn: u32, sid: u16, d: &[u8]| {
            let mut c = vec![typ, flags, 0, 0];
            c.extend_from_slice(&tsn.to_be_bytes());
            c.extend_from_slice(&sid.to_be_bytes());
            c.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            c.extend_from_slice(d);
            let l = c.len() as u16;
            c[2..4].copy_from_slice(&l.to_be_bytes());
            while !c.len().is_multiple_of(4) {
                c.push(0);
            }
            c
        };
        let pkt = |chunks: Vec<Vec<u8>>| {
            let mut p = vec![0xc3, 0x50, 0x12, 0x83, 0, 0, 0, 1, 0, 0, 0, 0];
            for c in chunks {
                p.extend(c);
            }
            p
        };
        let m = msg(1);
        s.sctp(a, b, &pkt(vec![vec![1, 0, 0, 4]]), &mut out, &mut st);
        s.sctp(a, b, &pkt(vec![chunk(0, 2, 10, 1, &m[..10]), chunk(0, 3, 20, 0, &msg(2))]), &mut out, &mut st);
        s.sctp(a, b, &pkt(vec![chunk(0, 1, 11, 1, &m[10..])]), &mut out, &mut st);
        s.sctp(a, b, &pkt(vec![chunk(0, 3, 20, 0, &msg(2))]), &mut out, &mut st); // retransmission
        s.sctp(a, b, &pkt(vec![vec![7, 0, 0, 8, 0, 0, 0, 11]]), &mut out, &mut st);
        assert_eq!(
            out,
            vec![
                Ev::Msg { exporter: a, session: 1, data: msg(2) },
                Ev::Msg { exporter: a, session: 1, data: m },
                Ev::End { exporter: a, session: 1 }
            ]
        );
    }
}
