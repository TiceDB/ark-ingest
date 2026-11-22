//! Pcap-mode hook: when `flowCollectorPorts` is configured, UDP datagrams to those ports are also
//! decoded as flow exports (the export traffic itself still becomes a normal session, so packet
//! accounting and pcap-mode output are unchanged). TCP and SCTP streams to those ports are reassembled
//! as IPFIX-over-TCP / IPFIX-or-NetFlow-v9-over-SCTP exports.

use std::sync::Arc;

use super::{Collector, transport_of, udp_of};
use crate::config::Config;
use crate::engine::{DocSink, PacketTap};
use crate::packet::Packet;

pub struct FlowTap {
    pub col: Collector,
}

impl FlowTap {
    /// Only when the user configured `flowCollectorPorts` (pcap mode must not change otherwise).
    pub fn from_config(cfg: &Arc<Config>) -> Option<FlowTap> {
        if !cfg.raw.has("flowCollectorPorts") {
            return None;
        }
        Some(FlowTap { col: Collector::new(cfg.clone()) })
    }
}

impl PacketTap for FlowTap {
    fn packet(&mut self, p: &Packet, sink: &mut dyn DocSink) {
        if let Some((src, _sport, dport, payload)) = udp_of(p)
            && self.col.wants_port(dport)
        {
            let ms = p.ts_sec * 1000 + p.ts_usec / 1000;
            self.col.datagram(src, payload, ms, sink);
        } else if let Some((src, dst, proto, dport, l4)) = transport_of(p)
            && self.col.wants_port(dport)
        {
            // IPFIX over TCP / SCTP: reassembled per connection (the packets stay a normal session)
            let ms = p.ts_sec * 1000 + p.ts_usec / 1000;
            self.col.transport(src, dst, proto, l4, ms, sink);
        }
    }

    fn finish(&mut self, sink: &mut dyn DocSink) {
        self.col.finish(sink);
    }

    fn docs(&self) -> (u64, u64) {
        (self.col.stats.docs, self.col.stats.doc_bytes)
    }

    fn summary(&self) -> String {
        format!("flows: {}", self.col.stats.line())
    }
}
