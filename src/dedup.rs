//! Packet dedup (capture/dedup.c `arkime_dedup_should_drop`), keyed on PACKET time.
//!
//! Config: `enablePacketDedup` (default **false** here: every input is offline; Arkime defaults to
//! true), `dedupSeconds` (2, 0..30), `dedupPackets` (0xfffff, 0xffff..0xffffff), `dedupVlanVni` (true).
//!
//! Same key as Arkime: MD5 over the IP header without TTL/hop limit and the IPv4 checksum, plus the
//! TCP header (20 bytes) or the UDP header and up to 12 bytes of UDP payload, prefixed with the
//! (collapsed) VLAN/VNI when `sessionIdTracking` is vlan/vni and `dedupVlanVni` is on. Same window:
//! a ring of `dedupSeconds + 1` one-second slots, a packet is a duplicate if its key is in a slot of
//! the current or the previous `dedupSeconds - 1` seconds; same capacity: `next_pow2(dedupPackets /
//! 15)` hash buckets of at most 20 keys per second (a full bucket stops adding, warned once per slot).
//!
//! Difference (DEVIATIONS.md): the clock is the highest packet timestamp seen so far, not the
//! monotonic wall clock, so the result does not depend on how fast the input is read. Arkime reading
//! a pcap drops a flow replayed an hour later (in packet time) if both copies are read within the
//! same couple of wall-clock seconds; here only packets within `dedupSeconds` of packet time are
//! compared. Dropped packets are counted as //! discard reason `duplicate_dropped`.

use std::collections::{HashMap, HashSet};

use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::config::{Config, SessionIdTracking};

const SLOT_FACTOR: u32 = 15;
const SIZE_FACTOR: u8 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Mode {
    Plain,
    Vlan,
    Vni,
}

#[derive(Default, Clone)]
struct Slot {
    sec: Option<i64>,
    keys: HashSet<[u8; 16]>,
    counts: HashMap<u32, u8>,
    error: bool,
}

/// Checkpointed dedup window.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct DedupState {
    pub clock: Option<i64>,
    /// Per ring slot: (second, keys).
    pub slots: Vec<(Option<i64>, Vec<[u8; 16]>)>,
}

pub struct Dedup {
    seconds: u32,
    mask: u32,
    mode: Mode,
    collapse: HashMap<u32, u32>,
    ring: Vec<Slot>,
    clock: Option<i64>,
    /// Packets not remembered because their bucket was full.
    pub overflow: u64,
}

impl Dedup {
    /// None unless `enablePacketDedup` is on.
    pub fn from_config(cfg: &Config) -> Option<Dedup> {
        let raw = &cfg.raw;
        if !raw.boolean("enablePacketDedup", false) {
            return None;
        }
        let seconds = raw.int("dedupSeconds", 2, 0, 30) + 1;
        let packets = raw.int("dedupPackets", 0xfffff, 0xffff, 0xffffff);
        let slots = (packets / SLOT_FACTOR).max(1).next_power_of_two();
        let mut mode = Mode::Plain;
        if raw.boolean("dedupVlanVni", true) {
            mode = match cfg.session_id_tracking {
                SessionIdTracking::Vlan => Mode::Vlan,
                SessionIdTracking::Vni => Mode::Vni,
                SessionIdTracking::None => Mode::Plain,
            };
        }
        Some(Dedup {
            seconds,
            mask: slots - 1,
            mode,
            collapse: cfg.collapse.clone(),
            ring: vec![Slot::default(); seconds as usize],
            clock: None,
            overflow: 0,
        })
    }

    /// The dedup key of the packet whose IP header starts at `ip` and whose hashed headers are
    /// `header_len` bytes long (None = not hashable, never a duplicate).
    fn key(&self, buf: &[u8], ip: usize, header_len: usize, vlan: u16, vni: u32) -> Option<[u8; 16]> {
        if header_len == 0 || header_len > 256 || ip + header_len > buf.len() {
            return None;
        }
        let p = &buf[ip..ip + header_len];
        let mut h = Md5::new();
        match self.mode {
            Mode::Vlan => {
                let mut v = vlan;
                if v != 0
                    && let Some(c) = self.collapse.get(&(v as u32))
                {
                    let c = *c as u16; // uint16_t c = lookup
                    if c != 0 {
                        v = c - 1;
                    }
                }
                if v != 0 {
                    h.update(v.to_ne_bytes());
                }
            }
            Mode::Vni => {
                let mut v = vni;
                if v != 0
                    && let Some(c) = self.collapse.get(&v)
                    && *c != 0
                {
                    v = *c - 1;
                }
                if v != 0 {
                    h.update(v.to_ne_bytes());
                }
            }
            Mode::Plain => {}
        }
        if p[0] & 0xf0 == 0x40 {
            if header_len < 12 {
                return None;
            }
            h.update(&p[..8]);
            h.update(&p[9..10]); // skip TTL
            h.update(&p[12..]); // skip header checksum
        } else {
            if header_len < 8 {
                return None;
            }
            h.update(&p[..7]); // skip hop limit
            h.update(&p[8..]);
        }
        Some(h.finalize().into())
    }

    /// `arkime_dedup_should_drop` with the packet's second as the clock (never moving backwards).
    pub fn should_drop(&mut self, buf: &[u8], ip: usize, header_len: usize, ts_sec: i64, vlan: u16, vni: u32) -> bool {
        let Some(md) = self.key(buf, ip, header_len, vlan, vni) else { return false };
        let now = self.clock.map_or(ts_sec, |c| c.max(ts_sec));
        self.clock = Some(now);
        let n = self.seconds as i64;
        let slot = now.rem_euclid(n) as usize;
        if self.ring[slot].sec != Some(now) {
            let s = &mut self.ring[slot];
            if s.error {
                eprintln!(
                    "WARNING - Ran out of room, increase dedupPackets to {} or above. pcount: {}",
                    (self.mask as u64 + 2) * SLOT_FACTOR as u64,
                    s.keys.len()
                );
            }
            s.keys.clear();
            s.counts.clear();
            s.error = false;
            s.sec = Some(now);
        }
        for s in &self.ring {
            // dedup.c: skip slots with `now - dedupSeconds + 1 >= tv_sec`
            match s.sec {
                Some(t) if t > now - n + 1 => {}
                _ => continue,
            }
            if s.keys.contains(&md) {
                return true;
            }
        }
        let h = u32::from_ne_bytes(md[0..4].try_into().expect("4 bytes")) & self.mask;
        let s = &mut self.ring[slot];
        let c = s.counts.entry(h).or_insert(0);
        if *c >= SIZE_FACTOR {
            s.error = true;
            self.overflow += 1;
            return false;
        }
        *c += 1;
        s.keys.insert(md);
        false
    }

    pub fn export(&self) -> DedupState {
        DedupState {
            clock: self.clock,
            slots: self
                .ring
                .iter()
                .map(|s| {
                    let mut k: Vec<[u8; 16]> = s.keys.iter().copied().collect();
                    k.sort();
                    (s.sec, k)
                })
                .collect(),
        }
    }

    pub fn import(&mut self, st: &DedupState) {
        self.clock = st.clock;
        for (s, (sec, keys)) in self.ring.iter_mut().zip(&st.slots) {
            s.sec = *sec;
            s.keys = keys.iter().copied().collect();
            s.counts.clear();
            for k in keys {
                *s.counts.entry(u32::from_ne_bytes(k[0..4].try_into().expect("4 bytes")) & self.mask).or_insert(0) += 1;
            }
            s.error = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dd(seconds: &str) -> Dedup {
        let c = Config::from_text(&format!("[default]\nenablePacketDedup=true\ndedupSeconds={seconds}\n"), "t").unwrap();
        Dedup::from_config(&c).unwrap()
    }

    fn ip4tcp(ttl: u8, sum: u16, seq: u32) -> Vec<u8> {
        let mut b = vec![0x45, 0, 0, 40, 0, 1, 0, 0, ttl, 6, (sum >> 8) as u8, sum as u8, 10, 0, 0, 1, 10, 0, 0, 2];
        b.extend_from_slice(&[0, 80, 4, 0]);
        b.extend_from_slice(&seq.to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x10, 0, 0, 0, 0, 0, 0]);
        b
    }

    #[test]
    fn window_and_key() {
        let mut d = dd("2");
        let a = ip4tcp(64, 1, 1);
        assert!(!d.should_drop(&a, 0, 40, 100, 0, 0));
        // TTL and checksum are not part of the key
        assert!(d.should_drop(&ip4tcp(63, 7, 1), 0, 40, 100, 0, 0));
        assert!(!d.should_drop(&ip4tcp(64, 1, 2), 0, 40, 100, 0, 0));
        // previous second still searched (dedupSeconds=2 -> current and previous)
        assert!(d.should_drop(&a, 0, 40, 101, 0, 0));
        // packet time 1 h later: not a duplicate
        assert!(!d.should_drop(&a, 0, 40, 3700, 0, 0));
        // late (older) timestamps use the dedup clock
        assert!(d.should_drop(&a, 0, 40, 50, 0, 0));
        let st = d.export();
        let mut e = dd("2");
        e.import(&st);
        assert!(e.should_drop(&a, 0, 40, 3700, 0, 0));
    }
}
