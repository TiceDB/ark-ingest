//! Packet representation (capture/arkime.h ArkimePacket_t).

/// Session-owning protocol ("mProtocol"). Declaration order == Arkime registration order
/// (mprotocol.c first, then parsers loaded alphabetically), which is the order idle queues are scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[repr(u8)]
pub enum MProto {
    #[default]
    None = 0,
    CorruptEther,
    CorruptIp,
    UnknownEther,
    UnknownIp,
    Arp,
    Dhcp,
    Dhcpv6,
    Esis,
    Esp,
    Icmp,
    Icmpv6,
    Igmp,
    Isis,
    Lldp,
    Ospf,
    Pim,
    Sctp,
    Tcp,
    Udp,
    Xid,
}

pub const MPROTO_ALL: [MProto; 20] = [
    MProto::CorruptEther,
    MProto::CorruptIp,
    MProto::UnknownEther,
    MProto::UnknownIp,
    MProto::Arp,
    MProto::Dhcp,
    MProto::Dhcpv6,
    MProto::Esis,
    MProto::Esp,
    MProto::Icmp,
    MProto::Icmpv6,
    MProto::Igmp,
    MProto::Isis,
    MProto::Lldp,
    MProto::Ospf,
    MProto::Pim,
    MProto::Sctp,
    MProto::Tcp,
    MProto::Udp,
    MProto::Xid,
];

/// Session table kinds (SessionTypes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SesType {
    Tcp = 0,
    Udp,
    Icmp,
    Sctp,
    Esp,
    Other,
}

impl MProto {
    pub fn ses(self) -> SesType {
        match self {
            MProto::Tcp => SesType::Tcp,
            MProto::Udp => SesType::Udp,
            MProto::Icmp | MProto::Icmpv6 => SesType::Icmp,
            MProto::Sctp => SesType::Sctp,
            MProto::Esp => SesType::Esp,
            _ => SesType::Other,
        }
    }
}

pub const TUNNEL_GRE: u8 = 0x01;
pub const TUNNEL_PPPOE: u8 = 0x02;
pub const TUNNEL_MPLS: u8 = 0x04;
pub const TUNNEL_PPP: u8 = 0x08;
pub const TUNNEL_GTP: u8 = 0x10;
pub const TUNNEL_VXLAN: u8 = 0x20;
pub const TUNNEL_VXLAN_GPE: u8 = 0x40;
pub const TUNNEL_GENEVE: u8 = 0x80;
/// Arkime 7 tunnel bits (dev7 ARKIME_PACKET_TUNNEL_AH 0x100 / _ERSPAN 0x200), kept in `Meta::tunnel2`.
pub const TUNNEL2_AH: u8 = 0x01;
pub const TUNNEL2_ERSPAN: u8 = 0x02;

/// Scalar packet state; cheap to copy so decoders can snapshot/restore it like Arkime's `*packet = saved`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Meta {
    pub pktlen: u16,
    pub payload_len: u16,
    pub payload_offset: u16,
    pub vlan: u16,
    pub ip_protocol: u8,
    pub mprotocol: MProto,
    pub ether_offset: u16,       // 11 bits
    pub outer_ether_offset: u16, // 11 bits
    pub tunnel: u8,
    /// `TUNNEL2_*` (Arkime 7 profile only)
    pub tunnel2: u8,
    pub direction: u8,
    pub v6: bool,
    pub outerv6: bool,
    pub wasfrag: bool,
    pub vlan_copy: bool,
    pub tunnel_depth: u8,
    pub ip_offset: u16,       // 11 bits
    pub outer_ip_offset: u16, // 11 bits
    pub vni: u32,             // 24 bits
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub buf: Vec<u8>,
    pub m: Meta,
    pub ts_sec: i64,
    pub ts_usec: i64,
    /// readerFilePos: offset of the record in its input file.
    pub file_pos: u64,
    /// Which input file (index into the -r list) the packet came from.
    pub file_idx: u32,
    pub dlt: u32,
    /// Wire length from the record header (rewrite mode writes it as orig_len).
    pub orig_len: u32,
    /// The record's caplen was > 0xffff and `buf` holds only the first 0xffff bytes.
    pub oversize: bool,
    /// Position of the packet in the stream's dispatch order (assigned by the engine).
    pub seq: u64,
}

impl Packet {
    pub fn new(buf: Vec<u8>, ts_sec: i64, ts_usec: i64, file_pos: u64, file_idx: u32, dlt: u32) -> Packet {
        let m = Meta { pktlen: buf.len().min(0xffff) as u16, ..Default::default() };
        let orig_len = buf.len() as u32;
        Packet { buf, m, ts_sec, ts_usec, file_pos, file_idx, dlt, orig_len, oversize: false, seq: 0 }
    }

    /// Byte at `i`, 0 when out of range (C would read uninitialised memory).
    #[inline]
    pub fn at(&self, i: usize) -> u8 {
        self.buf.get(i).copied().unwrap_or(0)
    }

    pub fn bytes(&self, off: usize, n: usize) -> Vec<u8> {
        (0..n).map(|i| self.at(off + i)).collect()
    }

    #[inline]
    pub fn be16(&self, i: usize) -> u16 {
        ((self.at(i) as u16) << 8) | self.at(i + 1) as u16
    }

    #[inline]
    pub fn be32(&self, i: usize) -> u32 {
        ((self.at(i) as u32) << 24) | ((self.at(i + 1) as u32) << 16) | ((self.at(i + 2) as u32) << 8) | self.at(i + 3) as u32
    }

    /// Payload bytes `[payload_offset, payload_offset+payload_len)` clipped to the buffer.
    pub fn payload(&self) -> &[u8] {
        let s = (self.m.payload_offset as usize).min(self.buf.len());
        let e = (s + self.m.payload_len as usize).min(self.buf.len());
        &self.buf[s..e]
    }
}
