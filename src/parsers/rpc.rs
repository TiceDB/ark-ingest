//! ONC RPC program identification over UDP (parsers/rpc.c).

use super::ParserInit;
use crate::session::Session;

fn classify_udp(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 16 {
        return;
    }
    let name = match d[15] {
        0xa0 => "portmap",
        0xa1 => "rstat",
        0xa2 => "rusers",
        0xa4 => "ypprog",
        0xa5 => "mount",
        0xa7 => "ypbind",
        0xa8 => "wall",
        0xa9 => "yppasswd",
        0xab => "rquota",
        0xb1 => "rexec",
        0xc5 => "tfs",
        _ => return,
    };
    if s.has_protocol(name) {
        return;
    }
    s.add_protocol(name);
}

pub fn init(c: &mut ParserInit) {
    c.udp("rpc", "", 4, b"\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86", classify_udp);
}

#[cfg(test)]
mod tests {
    #[test]
    fn portmap() {
        let d = crate::parsers::util::testutil::hex("12345678 00000000 00000002 000186a0 00000002 00000003");
        let mut s = crate::parsers::util::testutil::session_with(17, 800, 111);
        super::classify_udp(&mut s, &d, 0, "");
        assert!(s.has_protocol("portmap"));
    }

    #[test]
    fn robustness() {
        crate::parsers::util::testutil::fuzz_classifier(super::classify_udp);
    }
}
