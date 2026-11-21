//! GTP control-plane classifier (parsers/gtp.c; the GTP-U decapsulation lives in decode.rs).

use super::{ParserInit, PORT_UDP, PORT_UDP_DST};
use crate::session::Session;

fn gtp_control(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len() as i32;
    if len < 8 {
        return;
    }
    let version = (d[0] >> 5) & 7;
    let ml = (((d[2] as u16) << 8) | d[3] as u16) as i32;
    if (version == 2 && ml <= len - 4) || (version == 1 && d[1] != 0xff && ml <= len - 8) || (version == 0 && ml <= len - 4) {
        s.add_protocol("gtp");
    }
}

pub fn init(c: &mut ParserInit) {
    c.port("gtp", "", 2123, PORT_UDP_DST, gtp_control);
    c.port("gtp", "", 3386, PORT_UDP, gtp_control);
    c.port("gtp", "", 2152, PORT_UDP, gtp_control);
}
