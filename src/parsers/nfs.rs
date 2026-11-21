//! NFS identification (parsers/nfs.c).

use super::ParserInit;
use crate::session::Session;

fn classify(s: &mut Session, _d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("nfs") {
        return;
    }
    s.add_protocol("nfs");
}

pub fn init(c: &mut ParserInit) {
    c.udp("nfs", "", 4, b"\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa3", classify);
    c.tcp("nfs", "", 8, b"\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa3", classify);
}
