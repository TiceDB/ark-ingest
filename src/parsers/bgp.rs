//! BGP (parsers/bgp.c).

use std::sync::OnceLock;

use super::{ParserInit, Parser, ParserRc, PqId, PORT_TCP_DST};
use crate::field::{FieldId, FieldType};
use crate::session::Session;

static ST: OnceLock<(FieldId, PqId)> = OnceLock::new();

const MARKER: [u8; 16] = [0xff; 16];
const TYPES: [&str; 5] = ["", "OPEN", "UPDATE", "NOTIFICATION", "KEEPALIVE"];

#[derive(serde::Serialize, serde::Deserialize)]
struct Bgp;

impl Parser for Bgp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        if d.len() < 19 || d[..16] != MARKER {
            return ParserRc::Continue;
        }
        let blen = ((d[16] as usize) << 8) | d[17] as usize;
        if !(19..=4096).contains(&blen) || blen > d.len() {
            return ParserRc::Unregister;
        }
        let (typ, pq) = *ST.get().unwrap();
        if d[18] > 0 && (d[18] as usize) < TYPES.len() {
            s.add_str(typ, TYPES[d[18] as usize]);
        }
        s.pq_upsert(pq, 0);
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 19 || d[..16] != MARKER {
        return;
    }
    s.add_protocol("bgp");
    s.register_parser("bgp", Box::new(Bgp));
}

fn pq_cb(s: &mut Session, _uw: u64) {
    s.mid_save = true;
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Bgp>();
    // dev7 classifies either direction
    c.port("bgp", "", 179, if c.cfg.arkime7 { super::PORT_TCP } else { PORT_TCP_DST }, classify);
    let pq = c.pq_alloc(10, pq_cb);
    let typ = c.fields.define("bgp", "uptermfield", "bgp.type", "Type", "bgp.type", "BGP Type field", FieldType::StrGHash, 0);
    let _ = ST.set((typ, pq));
}
