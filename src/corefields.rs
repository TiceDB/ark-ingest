//! Fields defined by the core (packet.c, session.c, parsers.c, db.c) and the core mprotocols.

use std::sync::OnceLock;

use crate::field::{FieldId, FieldRegistry, FieldType::*, flags::*};

pub struct CoreFields {
    pub mac1: FieldId,
    pub mac2: FieldId,
    pub outermac1: FieldId,
    pub outermac2: FieldId,
    pub dscp: [FieldId; 2],
    pub ttl: [FieldId; 2],
    pub oui1: FieldId,
    pub oui2: FieldId,
    pub outeroui1: FieldId,
    pub outeroui2: FieldId,
    pub vlan: FieldId,
    pub dot1q: FieldId,
    pub dot1ad: FieldId,
    pub vni: FieldId,
    pub outerip1: FieldId,
    pub outerip2: FieldId,
    pub icmp_type: FieldId,
    pub icmp_code: FieldId,
    pub sctp_proto_id: FieldId,
    pub arp_mac: FieldId,
    pub arp_oui: FieldId,
    pub arp_opcode: FieldId,
    pub arp_ip: FieldId,
    pub esis_type: FieldId,
    pub isis_type: FieldId,
    pub ospf_msg_type: FieldId,
    pub ospf_router_id: FieldId,
    pub ospf_area_id: FieldId,
    pub ntlm_domain: FieldId,
    pub ntlm_host: FieldId,
    pub ntlm_target: FieldId,
    pub ntlm_version: FieldId,
    pub ntlm_type: FieldId,
    /// Arkime 7: challenge target info AV pairs 1..=5 (NONE in the Arkime 6 profile).
    pub ntlm_av: [FieldId; 6],
    pub asset: FieldId,
}

static CORE: OnceLock<CoreFields> = OnceLock::new();

pub fn core() -> &'static CoreFields {
    CORE.get().expect("core fields")
}

/// Fields defined before parsers load (packet.c / session.c / parsers.c).
pub fn define_pre_parsers(r: &mut FieldRegistry) -> CoreFields {
    let d = |r: &mut FieldRegistry, g: &str, k: &str, e: &str, db: &str, t, f| r.define(g, k, e, e, db, e, t, f);
    let mac1 = d(r, "general", "lotermfield", "mac.src", "source.mac", StrHash, ECS_CNT | LINKED_SESSIONS | NOSAVE | INTERN);
    let mac2 = d(r, "general", "lotermfield", "mac.dst", "destination.mac", StrHash, ECS_CNT | LINKED_SESSIONS | NOSAVE | INTERN);
    let outermac1 = d(r, "general", "lotermfield", "outermac.src", "srcOuterMac", StrHash, ECS_CNT | LINKED_SESSIONS | INTERN);
    let outermac2 = d(r, "general", "lotermfield", "outermac.dst", "dstOuterMac", StrHash, ECS_CNT | LINKED_SESSIONS | INTERN);
    let dscp0 = d(r, "general", "integer", "dscp.src", "srcDscp", IntGHash, CNT | INTERN);
    let dscp1 = d(r, "general", "integer", "dscp.dst", "dstDscp", IntGHash, CNT | INTERN);
    let ttl0 = d(r, "general", "integer", "ttl.src", "srcTTL", IntGHash, CNT | INTERN);
    let ttl1 = d(r, "general", "integer", "ttl.dst", "dstTTL", IntGHash, CNT | INTERN);
    let oui1 = d(r, "general", "termfield", "oui.src", "srcOui", StrHash, CNT | LINKED_SESSIONS | INTERN);
    let oui2 = d(r, "general", "termfield", "oui.dst", "dstOui", StrHash, CNT | LINKED_SESSIONS | INTERN);
    let outeroui1 = d(r, "general", "termfield", "outeroui.src", "srcOuterOui", StrHash, CNT | LINKED_SESSIONS | INTERN);
    let outeroui2 = d(r, "general", "termfield", "outeroui.dst", "dstOuterOui", StrHash, CNT | LINKED_SESSIONS | INTERN);
    let vlan = d(r, "general", "integer", "vlan", "network.vlan.id", IntArrayUnique, ECS_CNT | LINKED_SESSIONS | NOSAVE | INTERN);
    let dot1q = d(r, "general", "integer", "vlan.dot1q", "dot1q.id", IntArrayUnique, CNT | LINKED_SESSIONS | INTERN);
    let dot1ad = d(r, "general", "integer", "vlan.dot1ad", "dot1ad.id", IntArrayUnique, CNT | LINKED_SESSIONS | INTERN);
    let vni = d(r, "general", "integer", "vni", "vni", IntGHash, CNT | LINKED_SESSIONS | INTERN);
    let outerip1 = d(r, "general", "ip", "outerip.src", "srcOuterIp", IpGHash, CNT | LINKED_SESSIONS);
    let outerip2 = d(r, "general", "ip", "outerip.dst", "dstOuterIp", IpGHash, CNT | LINKED_SESSIONS);
    // session.c
    r.protocol = d(r, "general", "termfield", "protocols", "protocol", StrHash, CNT | LINKED_SESSIONS | INTERN);
    // parsers.c
    r.user = d(r, "general", "lotermfield", "user", "user", StrHash, CNT | LINKED_SESSIONS);
    let ntlm_domain = d(r, "ntlm", "termfield", "ntlm.domain", "ntlm.domain", StrHash, CNT);
    let ntlm_host = d(r, "ntlm", "termfield", "ntlm.host", "ntlm.host", StrHash, CNT);
    let ntlm_target = d(r, "ntlm", "termfield", "ntlm.targetName", "ntlm.targetName", StrHash, CNT);
    let ntlm_version = d(r, "ntlm", "termfield", "ntlm.version", "ntlm.version", StrHash, CNT);
    let ntlm_type = d(r, "ntlm", "integer", "ntlm.type", "ntlm.type", IntGHash, CNT);
    let mut ntlm_av = [FieldId::NONE; 6];
    if crate::config::arkime7() {
        for (i, (e, fr, what)) in [
            ("ntlm.nbComputerName", "NTLM NetBIOS Computer", "NetBIOS computer name"),
            ("ntlm.nbDomainName", "NTLM NetBIOS Domain", "NetBIOS domain name"),
            ("ntlm.dnsComputerName", "NTLM DNS Computer", "DNS computer name"),
            ("ntlm.dnsDomainName", "NTLM DNS Domain", "DNS domain name"),
            ("ntlm.dnsTreeName", "NTLM DNS Tree", "DNS tree name"),
        ]
        .into_iter()
        .enumerate()
        {
            ntlm_av[i + 1] = r.define("ntlm", "termfield", e, fr, e, &format!("NTLMSSP server {what} from the challenge target info"), StrHash, CNT);
        }
    }
    // core mprotocol "parsers"
    // Arkime 6 disables arp.so (no field docs), dev7 loads it: its docs (arp.c)
    let (arp_mac, arp_oui, arp_opcode, arp_ip) = if crate::config::arkime7() {
        (
            r.define(
                "arp",
                "lotermfield",
                "arp.mac",
                "ARP Sender MAC",
                "arp.mac",
                "Ethernet sender hardware address from ARP replies (the trustworthy IP\u{2194}MAC binding for srcIp)",
                StrHash,
                CNT,
            ),
            r.define("arp", "termfield", "arp.oui", "ARP Sender OUI", "arp.oui", "Ethernet sender OUI from ARP replies", StrHash, CNT),
            r.define("arp", "integer", "arp.opcode", "ARP Opcode", "arp.opcode", "ARP operation (1=request, 2=reply)", IntGHash, CNT | INTERN),
            r.define(
                "arp",
                "ip",
                "arp.ip",
                "ARP Sender IP",
                "arp.ip",
                "Sender protocol address from ARP replies (the IP side of the trustworthy IP\u{2194}MAC binding)",
                IpGHash,
                CNT,
            ),
        )
    } else {
        (
            d(r, "arp", "lotermfield", "arp.mac", "arp.mac", StrHash, CNT),
            d(r, "arp", "termfield", "arp.oui", "arp.oui", StrHash, CNT),
            d(r, "arp", "integer", "arp.opcode", "arp.opcode", IntGHash, CNT | INTERN),
            d(r, "arp", "ip", "arp.ip", "arp.ip", IpGHash, CNT),
        )
    };
    let esis_type = d(r, "esis", "lotermfield", "esis.type", "esis.type", StrGHash, INTERN);
    let icmp_type = d(r, "general", "integer", "icmp.type", "icmp.type", IntGHash, INTERN);
    let icmp_code = d(r, "general", "integer", "icmp.code", "icmp.code", IntGHash, INTERN);
    let isis_type = d(r, "isis", "lotermfield", "isis.msgType", "isis.msgType", StrGHash, INTERN);
    let ospf_msg_type = d(r, "ospf", "termfield", "ospf.msgType", "ospf.msgType", StrGHash, INTERN);
    let ospf_router_id = d(r, "ospf", "termfield", "ospf.routerId", "ospf.routerId", StrGHash, 0);
    let ospf_area_id = d(r, "ospf", "termfield", "ospf.areaId", "ospf.areaId", StrGHash, 0);
    let sctp_proto_id = d(r, "sctp", "integer", "sctp.protoId", "sctp.protoId", IntGHash, INTERN);
    CoreFields {
        mac1,
        mac2,
        outermac1,
        outermac2,
        dscp: [dscp0, dscp1],
        ttl: [ttl0, ttl1],
        oui1,
        oui2,
        outeroui1,
        outeroui2,
        vlan,
        dot1q,
        dot1ad,
        vni,
        outerip1,
        outerip2,
        icmp_type,
        icmp_code,
        sctp_proto_id,
        arp_mac,
        arp_oui,
        arp_opcode,
        arp_ip,
        esis_type,
        isis_type,
        ospf_msg_type,
        ospf_router_id,
        ospf_area_id,
        ntlm_domain,
        ntlm_host,
        ntlm_target,
        ntlm_version,
        ntlm_type,
        ntlm_av,
        asset: FieldId::NONE,
    }
}

/// Fields defined after parsers load (tags, asset, custom-fields).
pub fn define_post_parsers(r: &mut FieldRegistry, mut c: CoreFields, custom: &[(String, String)]) {
    r.tags = r.define("general", "termfield", "tags", "Tags", "tags", "Tags", StrHash, CNT | LINKED_SESSIONS | INTERN);
    c.asset = r.define("general", "lotermfield", "asset", "Asset", "asset", "Asset", StrHash, CNT | LINKED_SESSIONS);
    for (k, v) in custom {
        r.define_text(Some(k), v);
    }
    // session.c defines `protocols` (CNT) after the parsers and custom fields: its `.cnt` internal comes last
    r.add_internal_pos("protocols.cnt");
    let _ = CORE.set(c);
}
