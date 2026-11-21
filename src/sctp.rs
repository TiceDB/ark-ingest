//! SCTP session handling (parsers/sctp.c).

use crate::config::Config;
use crate::corefields::core;
use crate::packet::Packet;
use crate::parsers::classify_sctp;
use crate::session::{SctpChunk, Session};

const FLAG_E: u8 = 0x01;
const FLAG_B: u8 = 0x02;
const FLAG_U: u8 = 0x04;

fn send_now(f: u8) -> bool {
    f & FLAG_U != 0 || f & 0x03 == 0x03
}

fn tsn_diff(a: u32, b: u32) -> i64 {
    crate::tcp::seq_diff(a as i64, b as i64)
}

pub fn pre_process(s: &mut Session, p: &mut Packet, is_new: bool) {
    let o = p.m.payload_offset as usize;
    let sport = p.be16(o);
    let dport = p.be16(o + 2);
    if is_new {
        s.port1 = sport;
        s.port2 = dport;
        s.add_protocol("sctp");
    }
    let ipo = p.m.ip_offset as usize;
    let dir = if p.at(ipo) >> 4 == 4 {
        s.addr1[12..16] == p.bytes(ipo + 12, 4)[..] && s.addr2[12..16] == p.bytes(ipo + 16, 4)[..]
    } else {
        s.addr1[..] == p.bytes(ipo + 8, 16)[..] && s.addr2[..] == p.bytes(ipo + 24, 16)[..]
    };
    p.m.direction = if dir && s.port1 == sport && s.port2 == dport { 0 } else { 1 };
    s.databytes[p.m.direction as usize] = s.databytes[p.m.direction as usize].wrapping_add((p.m.payload_len as i64 - 12) as u64);
}

fn add_data(s: &mut Session, tsn: u32, which: u32, data: &[u8], flags: u8, proto_id: u32) {
    let mut before = None;
    for (i, c) in s.sctp.chunks.iter().enumerate() {
        if tsn == c.tsn && which == c.which {
            return;
        }
        if tsn_diff(tsn, c.tsn) > 0 {
            before = Some(i);
            break;
        }
    }
    let c = SctpChunk { data: data.to_vec(), which, tsn, proto_id, flags };
    match before {
        Some(i) => s.sctp.chunks.insert(i, c),
        None => s.sctp.chunks.push(c),
    }
}

fn send_data(s: &mut Session, data: &[u8], proto_id: u32, which: u32) {
    let dir = (which & 1) as usize;
    if s.first_bytes_len[dir] == 0 {
        let n = data.len().min(8);
        s.first_bytes_len[dir] = n as u8;
        s.first_bytes[dir][..n].copy_from_slice(&data[..n]);
        classify_sctp(s, proto_id, data, dir);
        s.add_int(core().sctp_proto_id, proto_id as i32);
    }
    s.process_data(data, dir);
}

fn maybe_send(s: &mut Session, which: u32) {
    let dir = (which & 1) as usize;
    for i in 0..s.sctp.chunks.len() {
        let c = &s.sctp.chunks[i];
        if (c.which & 1) as usize != dir {
            continue;
        }
        if c.tsn == s.sctp.tsn[dir] {
            s.sctp.tsn[dir] = s.sctp.tsn[dir].wrapping_add(1);
        } else if tsn_diff(s.sctp.tsn[dir], c.tsn) > 0 {
            break;
        }
    }
    loop {
        let mut first: Option<usize> = None;
        let mut state = 0;
        for (i, c) in s.sctp.chunks.iter().enumerate() {
            if (c.which & 1) as usize != dir {
                continue;
            }
            if tsn_diff(c.tsn, s.sctp.tsn[dir]) <= 0 {
                return;
            }
            if state == 0 {
                if c.flags & FLAG_B == 0 {
                    return;
                }
                first = Some(i);
                state = 1;
            } else if c.which != s.sctp.chunks[first.unwrap()].which {
                continue;
            }
            if c.flags & FLAG_E != 0 {
                state = 2;
                break;
            }
        }
        if state != 2 {
            return;
        }
        let fi = first.unwrap();
        let proto_id = s.sctp.chunks[fi].proto_id;
        let fwhich = s.sctp.chunks[fi].which;
        let mut data = Vec::new();
        let mut i = fi;
        while i < s.sctp.chunks.len() {
            if s.sctp.chunks[i].which != fwhich {
                i += 1;
                continue;
            }
            let c = s.sctp.chunks.remove(i);
            data.extend_from_slice(&c.data);
            if c.flags & FLAG_E != 0 {
                break;
            }
        }
        send_data(s, &data, proto_id, fwhich);
    }
}

fn vtag_ok(s: &Session, dir: usize, vtag: u32, chunks: &[u8]) -> bool {
    if chunks.len() >= 4 && chunks[0] == 1 {
        return vtag == 0;
    }
    let expected = s.sctp.init_tag[dir ^ 1];
    if expected == 0 || vtag == expected {
        return true;
    }
    if chunks.len() >= 4 && (chunks[0] == 6 || chunks[0] == 14) && chunks[1] & 1 != 0 {
        let own = s.sctp.init_tag[dir];
        return own == 0 || vtag == own;
    }
    false
}

pub fn process(cfg: &Config, s: &mut Session, p: &Packet) {
    if (p.m.payload_len as usize) < 12 || s.stop_tcp {
        return;
    }
    let pl = p.payload().to_vec();
    if pl.len() < 12 {
        return;
    }
    let dir = p.m.direction as usize;
    let vtag = u32::from_be_bytes([pl[4], pl[5], pl[6], pl[7]]);
    let chunks = &pl[12..];
    if !vtag_ok(s, dir, vtag, chunks) {
        s.add_tag("sctp:bad-vtag");
        return;
    }
    let mut o = 0usize;
    while chunks.len() - o >= 4 {
        let ctype = chunks[o];
        let cflags = chunks[o + 1];
        let clen = u16::from_be_bytes([chunks[o + 2], chunks[o + 3]]) as usize;
        o += 4;
        if clen < 4 {
            return;
        }
        let dlen = clen - 4;
        if o + dlen > chunks.len() {
            return;
        }
        let cb = &chunks[o..o + dlen];
        o += dlen;
        let pad = (4 - (dlen & 3)) & 3;
        if o + pad > chunks.len() {
            return;
        }
        o += pad;
        match ctype {
            0 => {
                if cb.len() < 12 {
                    continue;
                }
                let tsn = u32::from_be_bytes([cb[0], cb[1], cb[2], cb[3]]);
                let stream = u16::from_be_bytes([cb[4], cb[5]]) as u32;
                let ppid = u32::from_be_bytes([cb[8], cb[9], cb[10], cb[11]]);
                let payload = &cb[12..];
                let which = (dir as u32 & 1) | (stream << 8);
                if s.syn_set & (1 << dir) == 0 {
                    s.sctp.tsn[dir] = tsn;
                    s.syn_set |= 1 << dir;
                }
                if tsn == s.sctp.tsn[dir] {
                    s.sctp.tsn[dir] = s.sctp.tsn[dir].wrapping_add(1);
                    if send_now(cflags) {
                        send_data(s, payload, ppid, which);
                    } else {
                        if s.sctp.chunks.len() as u32 > cfg.max_sctp_ooo {
                            s.add_tag("incomplete-sctp");
                            s.stop_tcp = true;
                            return;
                        }
                        add_data(s, tsn, which, payload, cflags, ppid);
                    }
                    maybe_send(s, which);
                } else if tsn_diff(tsn, s.sctp.tsn[dir]) > 0 {
                    // duplicate
                } else {
                    if s.sctp.chunks.len() as u32 > cfg.max_sctp_ooo {
                        s.add_tag("incomplete-sctp");
                        s.stop_tcp = true;
                        return;
                    }
                    add_data(s, tsn, which, payload, cflags, ppid);
                    maybe_send(s, which);
                }
            }
            1 | 2 => {
                if cb.len() < 16 {
                    continue;
                }
                let init_tag = u32::from_be_bytes([cb[0], cb[1], cb[2], cb[3]]);
                let tsn = u32::from_be_bytes([cb[12], cb[13], cb[14], cb[15]]);
                s.sctp.tsn[dir] = tsn;
                s.syn_set |= 1 << dir;
                s.sctp.init_tag[dir] = init_tag;
            }
            9 => s.mark_for_close(),
            _ => {}
        }
    }
}
