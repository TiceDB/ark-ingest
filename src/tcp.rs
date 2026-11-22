//! TCP session handling (parsers/tcp.c): flags, handshake validation, reassembly.

use crate::config::Config;
use crate::packet::Packet;
use crate::parsers::classify_tcp;
use crate::session::{Session, TcpSeg, tcpflag as F};

const TH_FIN: u8 = 0x01;
const TH_SYN: u8 = 0x02;
const TH_RST: u8 = 0x04;
const TH_PUSH: u8 = 0x08;
const TH_ACK: u8 = 0x10;
const TH_URG: u8 = 0x20;
const TH_ECE: u8 = 0x40;
const TH_CWR: u8 = 0x80;
const STATE_FIN: u8 = 1;
const STATE_FIN_ACK: u8 = 2;

pub fn seq_diff(a: i64, b: i64) -> i64 {
    if a > 0xc000_0000 && b < 0x4000_0000 {
        return b + 0x1_0000_0000 - a;
    }
    if b > 0xc000_0000 && a < 0x4000_0000 {
        return b - a - 0x1_0000_0000;
    }
    b - a
}

#[inline]
fn d(a: u32, b: u32) -> i64 {
    seq_diff(a as i64, b as i64)
}

struct Hdr {
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    off: u8,
    flags: u8,
    res1: u8,
    win: u16,
}

fn hdr(p: &Packet) -> Hdr {
    let o = p.m.payload_offset as usize;
    Hdr {
        sport: p.be16(o),
        dport: p.be16(o + 2),
        seq: p.be32(o + 4),
        ack: p.be32(o + 8),
        off: p.at(o + 12) >> 4,
        res1: p.at(o + 12) & 0x0f,
        flags: p.at(o + 13),
        win: p.be16(o + 14),
    }
}

/// `tcp_pre_process`: returns true when the old session must be closed and a new one created.
pub fn pre_process(s: &mut Session, p: &mut Packet, is_new: bool) -> bool {
    let h = hdr(p);
    if !is_new && h.flags & TH_SYN != 0 && h.flags & TH_ACK == 0 && h.seq != s.tcp.syn_seq[0] {
        if s.close_validated != 0 {
            return true;
        }
        s.tcp.src_isn_cnt = s.tcp.src_isn_cnt.saturating_add(1);
    }
    if is_new {
        if h.flags & TH_SYN != 0 && h.flags & TH_ACK != 0 {
            std::mem::swap(&mut s.addr1, &mut s.addr2);
            s.port1 = h.dport;
            s.port2 = h.sport;
        } else {
            s.port1 = h.sport;
            s.port2 = h.dport;
        }
        s.add_protocol("tcp");
    }
    let ipo = p.m.ip_offset as usize;
    let dir = if p.at(ipo) >> 4 == 4 {
        s.addr1[12..16] == p.bytes(ipo + 12, 4)[..] && s.addr2[12..16] == p.bytes(ipo + 16, 4)[..]
    } else {
        s.addr1[..] == p.bytes(ipo + 8, 16)[..] && s.addr2[..] == p.bytes(ipo + 24, 16)[..]
    };
    p.m.direction = if dir && s.port1 == h.sport && s.port2 == h.dport { 0 } else { 1 };
    s.tcp_flags |= h.flags;
    false
}

fn rel_ms(p: &Packet, s: &Session) -> u32 {
    ((p.ts_sec - s.first_packet.sec) * 1000 + (p.ts_usec - s.first_packet.usec) / 1000 + 1) as u32
}

fn close_check(s: &mut Session, dir: usize, seq: u32) {
    if s.syn_set & (1 << dir) == 0 || s.out_of_order & (1 << dir) != 0 || s.acked_unseen_segment & (1 << (dir ^ 1)) != 0 {
        s.close_validated |= 1 << dir;
        return;
    }
    let diff = d(seq, s.tcp.tcp_seq[dir]);
    if (-0x100000..=0x100000).contains(&diff) {
        s.close_validated |= 1 << dir;
    }
}

/// `tcp_packet_process`
fn packet_process(cfg: &Config, s: &mut Session, p: &Packet) {
    let h = hdr(p);
    let dir = p.m.direction as usize;
    let len = p.m.payload_len as i32 - 4 * h.off as i32;
    let seq = h.seq;
    let fc = &mut s.tcp.flag_cnt;
    if h.win == 0 && h.flags & TH_RST == 0 {
        fc[F::SRC_ZERO + dir] = fc[F::SRC_ZERO + dir].wrapping_add(1);
    }
    if len < 0 {
        return;
    }
    if h.flags & TH_URG != 0 {
        fc[F::URG] = fc[F::URG].wrapping_add(1);
    }
    if h.flags & TH_ECE != 0 {
        fc[F::ECE] = fc[F::ECE].wrapping_add(1);
    }
    if h.flags & TH_CWR != 0 {
        fc[F::CWR] = fc[F::CWR].wrapping_add(1);
    }
    if h.res1 & 0x01 != 0 {
        fc[F::AE] = fc[F::AE].wrapping_add(1);
    }
    s.want_tcpq = true;

    if h.flags & TH_SYN != 0 {
        if h.flags & TH_ACK != 0 {
            s.tcp.flag_cnt[F::SYN_ACK] = s.tcp.flag_cnt[F::SYN_ACK].wrapping_add(1);
            if s.tcp.syn_ack_seen & (1 << dir) == 0 {
                s.tcp.syn_ack_seq[dir] = seq.wrapping_add(1);
                s.tcp.syn_ack_seen |= 1 << dir;
                let other = (dir + 1) & 1;
                if s.tcp.syn_seen & (1 << other) != 0 && h.ack == s.tcp.syn_isn[other].wrapping_add(1) {
                    s.tcp.syn_validated |= 1 << other;
                }
            }
            if !s.have_tcp_session {
                s.tcp.tcp_seq[(dir + 1) % 2] = h.ack;
                s.tcp.syn_seq[1] = seq;
                s.tcp.syn_seq[0] = h.ack.wrapping_sub(1);
            }
        } else {
            s.tcp.flag_cnt[F::SYN] = s.tcp.flag_cnt[F::SYN].wrapping_add(1);
            if s.tcp.syn_seen & (1 << dir) == 0 {
                s.tcp.syn_isn[dir] = seq;
                s.tcp.syn_seen |= 1 << dir;
            }
            let other = (dir + 1) & 1;
            if s.tcp.syn_ack_seen & (1 << other) != 0 && seq == s.tcp.syn_seq[0] {
                s.tcp.syn_validated |= 1 << dir;
            }
            if s.tcp.syn_time == 0 {
                s.tcp.syn_seq[0] = seq;
                s.tcp.src_isn_cnt = 1;
                s.tcp.syn_time = rel_ms(p, s);
                s.tcp.ack_time = 0;
            }
        }
        s.have_tcp_session = true;
        if s.syn_set & (1 << dir) == 0 {
            s.tcp.tcp_seq[dir] = seq.wrapping_add(1);
            s.syn_set |= 1 << dir;
        }
        return;
    }

    if h.flags & (TH_RST | TH_FIN) != 0 {
        close_check(s, dir, seq);
    }
    if h.flags & TH_RST != 0 {
        s.tcp.flag_cnt[F::RST] = s.tcp.flag_cnt[F::RST].wrapping_add(1);
        let diff = d(seq, s.tcp.tcp_seq[dir]);
        if diff <= 0 {
            if diff == 0 && !s.closing_q {
                s.mark_for_close();
            }
            return;
        }
        s.tcp.tcp_state[dir] = STATE_FIN_ACK;
    }
    if h.flags & TH_FIN != 0 {
        s.tcp.flag_cnt[F::FIN] = s.tcp.flag_cnt[F::FIN].wrapping_add(1);
        s.tcp.tcp_state[dir] = STATE_FIN;
    }
    if h.flags & (TH_FIN | TH_RST | TH_PUSH | TH_SYN | TH_ACK) == TH_ACK {
        s.tcp.flag_cnt[F::ACK] = s.tcp.flag_cnt[F::ACK].wrapping_add(1);
        s.icmp_info[dir] = s.icmp_info[dir].saturating_add(1);
        if s.tcp.ack_time == 0 {
            s.tcp.ack_time = rel_ms(p, s);
        }
    }
    if h.flags & TH_PUSH != 0 {
        s.tcp.flag_cnt[F::PSH] = s.tcp.flag_cnt[F::PSH].wrapping_add(1);
    }
    if h.flags & TH_ACK != 0 && h.flags & (TH_SYN | TH_RST) == 0 {
        let other = (dir + 1) & 1;
        if s.tcp.syn_ack_validated & (1 << dir) == 0 && s.tcp.syn_ack_seen & (1 << other) != 0 {
            let ack = h.ack;
            let ack_ok = d(ack, s.tcp.syn_ack_seq[other]) <= 0 && d(ack, s.tcp.tcp_seq[other]) >= 0;
            let mut seq_ok = true;
            if s.tcp.syn_seen & (1 << dir) != 0 {
                seq_ok = d(seq, s.tcp.syn_isn[dir].wrapping_add(1)) <= 0 && d(seq, s.tcp.tcp_seq[dir]) >= 0;
            }
            if ack_ok && seq_ok {
                s.tcp.syn_ack_validated |= 1 << dir;
            }
        }
    }
    if s.stop_tcp {
        return;
    }
    if s.have_tcp_session && s.tcp.flag_cnt[F::SYN_ACK] == 0 && s.tcp.tcp_seq[dir] == 0 {
        // dev7: a session started by sync_no_syn didn't see a syn either
        if !crate::config::arkime7() || s.syn_set != 0 {
            s.add_tag("no-syn-ack");
        }
        s.tcp.tcp_seq[dir] = seq;
    }
    if s.tcp.segs.len() as u32 > cfg.max_tcp_ooo {
        session_free(s);
        s.add_tag("incomplete-tcp");
        s.stop_tcp = true;
        return;
    }
    if h.flags & (TH_ACK | TH_RST) != 0 {
        let owhich = (dir + 1) & 1;
        if s.tcp.tcp_state[owhich] == STATE_FIN {
            s.tcp.tcp_state[owhich] = STATE_FIN_ACK;
            if s.tcp.tcp_state[dir] == STATE_FIN_ACK {
                if !s.closing_q {
                    s.mark_for_close();
                }
                return;
            }
        }
    }
    if h.flags & TH_ACK != 0 {
        let o = (dir + 1) % 2;
        if s.have_tcp_session && s.acked_unseen_segment & (1 << dir) == 0 && s.tcp.tcp_seq[o] != 0 && d(s.tcp.tcp_seq[o], h.ack) > 1 {
            s.add_tag(if dir == 0 { "acked-unseen-segment-src" } else { "acked-unseen-segment-dst" });
            s.acked_unseen_segment |= 1 << dir;
        }
    }
    if len <= 0 || h.flags & TH_RST != 0 {
        return;
    }
    let diff = d(s.tcp.tcp_seq[dir], seq.wrapping_add(len as u32));
    if s.have_tcp_session && diff <= 0 {
        return;
    }
    let doff = p.m.payload_offset as usize + 4 * h.off as usize;
    let data = p.bytes(doff, len as usize);
    let td = TcpSeg { dir: dir as u8, seq, ack: h.ack, data };
    let segs = &mut s.tcp.segs;
    if segs.is_empty() {
        segs.push(td);
    } else {
        let mut placed = false;
        let mut i = segs.len();
        while i > 0 {
            i -= 1;
            let f = &segs[i];
            let sort_b = if f.dir as usize == dir { f.seq } else { f.ack };
            let diff = d(sort_b, seq);
            if diff == 0 {
                if f.dir as usize == dir {
                    if td.data.len() > f.data.len() {
                        segs[i] = td.clone();
                    } else {
                        return;
                    }
                    placed = true;
                    break;
                } else if d(h.ack, f.seq) < 0 {
                    segs.insert(i + 1, td.clone());
                    placed = true;
                    break;
                }
            } else if diff > 0 {
                segs.insert(i + 1, td.clone());
                placed = true;
                break;
            }
        }
        if !placed {
            segs.insert(0, td);
        }
        if s.have_tcp_session && s.out_of_order & (1 << dir) == 0 {
            s.add_tag(if dir == 0 { "out-of-order-src" } else { "out-of-order-dst" });
            s.out_of_order |= 1 << dir;
        }
    }
    // dev7: without a syn or syn-ack nothing drains, so only hold enough to catch a reordered handshake
    if crate::config::arkime7() && !s.have_tcp_session && s.tcp.segs.len() as u32 > cfg.max_tcp_ooo / 8 {
        sync_no_syn(s);
    }
}

/// dev7 tcp_sync_no_syn: never saw the handshake, start each direction at its lowest queued seq.
fn sync_no_syn(s: &mut Session) {
    let mut have = 0u8;
    for i in 0..s.tcp.segs.len() {
        let (w, seq) = (s.tcp.segs[i].dir as usize, s.tcp.segs[i].seq);
        if have & (1 << w) == 0 || d(s.tcp.tcp_seq[w], seq) < 0 {
            s.tcp.tcp_seq[w] = seq;
            have |= 1 << w;
        }
    }
    s.have_tcp_session = true;
}

/// `tcp_packet_finish`: deliver in-order data to classifiers and parsers.
fn packet_finish(s: &mut Session) {
    let mut i = 0;
    while i < s.tcp.segs.len() {
        let which = s.tcp.segs[i].dir as usize;
        let tcp_seq = s.tcp.tcp_seq[which];
        let fseq = s.tcp.segs[i].seq;
        let flen = s.tcp.segs[i].data.len();
        if tcp_seq >= fseq {
            if d(tcp_seq, fseq.wrapping_add(flen as u32)) <= 0 {
                s.tcp.segs.remove(i);
                continue;
            }
            let od = d(fseq, tcp_seq);
            if od < 0 || od >= flen as i64 {
                i += 1;
                continue;
            }
            let seg = s.tcp.segs.remove(i);
            let data = &seg.data[od as usize..];
            let len = data.len();
            if s.first_bytes_len[which] < 8 {
                let fl = s.first_bytes_len[which] as usize;
                let copy = (8 - fl).min(len);
                s.first_bytes[which][fl..fl + copy].copy_from_slice(&data[..copy]);
                s.first_bytes_len[which] += copy as u8;
            }
            if s.total_databytes[which] == s.consumed[which] as u64 {
                classify_tcp(s, data, which);
            }
            s.process_data(data, which);
            s.tcp.tcp_seq[which] = s.tcp.tcp_seq[which].wrapping_add(len as u32);
            s.databytes[which] += len as u64;
            s.total_databytes[which] += len as u64;
        } else {
            return;
        }
    }
}

/// `tcp_process`
pub fn process(cfg: &Config, s: &mut Session, p: &Packet) {
    packet_process(cfg, s, p);
    packet_finish(s);
}

/// `tcp_session_free` (sFree): flush a lone pushed segment through the parsers.
pub fn session_free(s: &mut Session) {
    if crate::config::arkime7() && !s.have_tcp_session && !s.tcp.segs.is_empty() {
        sync_no_syn(s);
        packet_finish(s);
    } else if s.tcp.segs.len() == 1 && s.tcp.flag_cnt[F::PSH] == 1 {
        let seg = s.tcp.segs[0].clone();
        let which = seg.dir as usize;
        classify_tcp(s, &seg.data, which);
        s.process_data(&seg.data, which);
    }
    s.tcp.segs.clear();
}

/// `tcp_mid_save`
pub fn mid_save(s: &mut Session) {
    let t = &mut s.tcp;
    t.ack_time = 0;
    t.syn_time = 0;
    t.syn_ack_seq = [0; 2];
    t.syn_seen = 0;
    t.syn_ack_seen = 0;
    t.syn_validated = 0;
    t.syn_ack_validated = 0;
    t.src_isn_cnt = 0;
    s.close_validated = 0;
    t.flag_cnt = [0; F::MAX];
}
