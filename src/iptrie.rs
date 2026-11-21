//! Prefix tables for CIDR matching (Arkime uses `patricia.c`: `make_and_lookup`, `patricia_search_best3`,
//! `patricia_search_all2`). Lookups walk the configured prefix lengths from longest to shortest.

use std::collections::HashMap;

/// Values keyed by IPv4 / IPv6 prefixes.
#[derive(Clone, Debug)]
pub struct IpTrie<T> {
    v4: Vec<(u8, HashMap<u32, T>)>,
    v6: Vec<(u8, HashMap<u128, T>)>,
}

impl<T> Default for IpTrie<T> {
    fn default() -> Self {
        IpTrie { v4: Vec::new(), v6: Vec::new() }
    }
}

fn mask4(a: u32, bits: u8) -> u32 {
    if bits == 0 { 0 } else { a & (u32::MAX << (32 - bits as u32)) }
}

fn mask6(a: u128, bits: u8) -> u128 {
    if bits == 0 { 0 } else { a & (u128::MAX << (128 - bits as u32)) }
}

/// patricia `my_inet_pton` for AF_INET: accepts short forms like "10.180" (missing octets are 0).
fn parse_v4_partial(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut a = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        a[i] = v as u8;
    }
    Some(u32::from_be_bytes(a))
}

/// A parsed prefix: (is_v6, address bits, prefix length).
pub fn parse_prefix(s: &str) -> Option<(bool, u128, u8)> {
    let s = s.trim();
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, Some(b.trim().parse::<u32>().ok()?)),
        None => (s, None),
    };
    if addr.contains(':') {
        let a: std::net::Ipv6Addr = addr.parse().ok()?;
        let b = bits.unwrap_or(128).min(128) as u8;
        Some((true, mask6(u128::from(a), b), b))
    } else {
        let a = parse_v4_partial(addr)?;
        let b = bits.unwrap_or(32).min(32) as u8;
        Some((false, mask4(a, b) as u128, b))
    }
}

fn is_v4mapped(a: &[u8; 16]) -> bool {
    a[..10] == [0; 10] && a[10] == 0xff && a[11] == 0xff
}

impl<T> IpTrie<T> {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// `make_and_lookup`: returns the slot for the prefix (created with `init` when new).
    pub fn entry(&mut self, prefix: &str, init: impl FnOnce() -> T) -> Option<&mut T> {
        let (v6, a, b) = parse_prefix(prefix)?;
        if v6 {
            let i = match self.v6.iter().position(|(l, _)| *l == b) {
                Some(i) => i,
                None => {
                    self.v6.push((b, HashMap::new()));
                    self.v6.sort_by(|x, y| y.0.cmp(&x.0));
                    self.v6.iter().position(|(l, _)| *l == b).unwrap()
                }
            };
            Some(self.v6[i].1.entry(a).or_insert_with(init))
        } else {
            let i = match self.v4.iter().position(|(l, _)| *l == b) {
                Some(i) => i,
                None => {
                    self.v4.push((b, HashMap::new()));
                    self.v4.sort_by(|x, y| y.0.cmp(&x.0));
                    self.v4.iter().position(|(l, _)| *l == b).unwrap()
                }
            };
            Some(self.v4[i].1.entry(a as u32).or_insert_with(init))
        }
    }

    /// `patricia_search_best3` on a v4-mapped / v6 address (16 bytes).
    pub fn best(&self, addr: &[u8; 16]) -> Option<&T> {
        self.best_with_len(addr).map(|x| x.1)
    }

    /// Best match plus its prefix length.
    pub fn best_with_len(&self, addr: &[u8; 16]) -> Option<(u8, &T)> {
        if is_v4mapped(addr) {
            let a = u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]);
            for (l, m) in &self.v4 {
                if let Some(v) = m.get(&mask4(a, *l)) {
                    return Some((*l, v));
                }
            }
        } else {
            let a = u128::from_be_bytes(*addr);
            for (l, m) in &self.v6 {
                if let Some(v) = m.get(&mask6(a, *l)) {
                    return Some((*l, v));
                }
            }
        }
        None
    }

    /// `patricia_search_all2`: every matching prefix, shortest first.
    pub fn all(&self, addr: &[u8; 16]) -> Vec<&T> {
        let mut out = Vec::new();
        if is_v4mapped(addr) {
            let a = u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]);
            for (l, m) in self.v4.iter().rev() {
                if let Some(v) = m.get(&mask4(a, *l)) {
                    out.push(v);
                }
            }
        } else {
            let a = u128::from_be_bytes(*addr);
            for (l, m) in self.v6.iter().rev() {
                if let Some(v) = m.get(&mask6(a, *l)) {
                    out.push(v);
                }
            }
        }
        out
    }
}

/// IPv4 address as v4-mapped 16 bytes.
pub fn v4mapped(a: [u8; 4]) -> [u8; 16] {
    let mut v = [0u8; 16];
    v[10] = 0xff;
    v[11] = 0xff;
    v[12..].copy_from_slice(&a);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn best_and_all() {
        let mut t: IpTrie<u32> = IpTrie::default();
        *t.entry("10.180/16", || 0).unwrap() = 1;
        *t.entry("10.180.3.4", || 0).unwrap() = 2;
        *t.entry("0.0.0.0/0", || 0).unwrap() = 3;
        *t.entry("2001:06f8::/32", || 0).unwrap() = 4;
        assert_eq!(t.best(&v4mapped([10, 180, 3, 4])), Some(&2));
        assert_eq!(t.best(&v4mapped([10, 180, 9, 9])), Some(&1));
        assert_eq!(t.best(&v4mapped([11, 0, 0, 1])), Some(&3));
        assert_eq!(t.all(&v4mapped([10, 180, 3, 4])), vec![&3, &1, &2]);
        let a: std::net::Ipv6Addr = "2001:6f8::1".parse().unwrap();
        assert_eq!(t.best(&a.octets()), Some(&4));
        assert!(t.best(&"2002::1".parse::<std::net::Ipv6Addr>().unwrap().octets()).is_none());
    }
}
