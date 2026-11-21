//! SNMP v1/v2c/v3 (parsers/snmp.c).

use std::sync::OnceLock;

use super::util::asn1::{decode_oid, get_tlv, Bsb};
use super::util::bsb::hex_lower;
use super::{Parser, ParserInit, ParserRc};
use crate::field::{self, flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    version: FieldId,
    community: FieldId,
    error: FieldId,
    variable: FieldId,
    typ: FieldId,
    trap_oid: FieldId,
    engine_id: FieldId,
    sec_level: FieldId,
}
static FIELDS: OnceLock<F> = OnceLock::new();

const TYPES: [&str; 8] = ["GetRequest", "GetNextRequest", "GetResponse", "SetRequest", "Trap", "GetBulkRequest", "InformRequest", "SNMPv2-Trap"];

const ERRORS: [&str; 19] = [
    "noError",
    "tooBig",
    "noSuchName",
    "badValue",
    "readOnly",
    "genErr",
    "noAccess",
    "wrongType",
    "wrongLength",
    "wrongEncoding",
    "wrongValue",
    "noCreation",
    "inconsistentValue",
    "resourceUnavailable",
    "commitFailed",
    "undoFailed",
    "authorizationError",
    "notWritable",
    "inconsistentName",
];

fn parse_v3(s: &mut Session, b: &mut Bsb) -> ParserRc {
    let f = FIELDS.get().unwrap();
    // msgGlobalData
    let t = get_tlv(b);
    let Some(v) = t.value else { return ParserRc::Continue };
    if t.tag != 16 {
        return ParserRc::Continue;
    }
    let mut g = Bsb::new(v);
    get_tlv(&mut g); // msgID
    get_tlv(&mut g); // msgMaxSize
    let t = get_tlv(&mut g); // msgFlags
    if let Some(v) = t.value
        && t.tag == 4
        && t.len >= 1
    {
        let fl = v[0];
        let lvl = if fl & 3 == 3 {
            "authPriv"
        } else if fl & 1 != 0 {
            "authNoPriv"
        } else {
            "noAuthNoPriv"
        };
        s.add_str(f.sec_level, lvl);
    }
    // msgSecurityParameters
    let t = get_tlv(b);
    let Some(v) = t.value else { return ParserRc::Continue };
    if t.tag != 4 || t.len < 2 {
        return ParserRc::Continue;
    }
    let mut usm = Bsb::new(v);
    let t = get_tlv(&mut usm);
    let Some(v) = t.value else { return ParserRc::Continue };
    if t.tag != 16 {
        return ParserRc::Continue;
    }
    let mut usm = Bsb::new(v);
    let t = get_tlv(&mut usm); // msgAuthoritativeEngineID
    let Some(v) = t.value else { return ParserRc::Continue };
    if t.tag == 4 && t.len > 0 {
        let n = v.len().min(128);
        s.add_str(f.engine_id, &hex_lower(&v[..n]));
    }
    if get_tlv(&mut usm).value.is_none() {
        return ParserRc::Continue;
    }
    if get_tlv(&mut usm).value.is_none() {
        return ParserRc::Continue;
    }
    let t = get_tlv(&mut usm); // msgUserName
    if let Some(v) = t.value
        && t.tag == 4
        && t.len > 0
    {
        s.add_string(field::registry().user, v);
    }
    ParserRc::Continue
}

fn parse(s: &mut Session, d: &[u8]) -> ParserRc {
    let f = FIELDS.get().unwrap();
    let mut b = Bsb::new(d);
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return ParserRc::Unregister };
    if t.tag != 16 || t.len < 16 {
        return ParserRc::Unregister;
    }
    let mut b = Bsb::new(v);
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return ParserRc::Unregister };
    if t.tag != 2 || t.len != 1 || v[0] > 3 || v[0] == 2 {
        return ParserRc::Unregister;
    }
    let version = if v[0] == 3 { 3 } else { v[0] as i32 + 1 };
    s.add_int(f.version, version);
    if version == 3 {
        return parse_v3(s, &mut b);
    }

    // community
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return ParserRc::Unregister };
    if t.pc != 0 || t.tag != 4 || t.len == 0 {
        return ParserRc::Unregister;
    }
    s.add_string(f.community, v);

    let pdu = get_tlv(&mut b);
    let data_type = pdu.tag as usize;
    let Some(v) = pdu.value else { return ParserRc::Unregister };
    if data_type >= TYPES.len() {
        return ParserRc::Unregister;
    }
    if pdu.pc == 0 {
        return ParserRc::Continue;
    }
    s.add_str(f.typ, TYPES[data_type]);
    if pdu.len == 0 {
        return ParserRc::Continue;
    }
    let mut b = Bsb::new(v);

    if data_type == 4 {
        let t = get_tlv(&mut b);
        if let Some(v) = t.value
            && t.tag == 6
            && t.len > 0
        {
            s.add_str(f.trap_oid, &decode_oid(v, 100));
        }
        return ParserRc::Continue;
    }

    if data_type == 5 {
        for _ in 0..3 {
            if get_tlv(&mut b).value.is_none() {
                return ParserRc::Continue;
            }
        }
    } else {
        if get_tlv(&mut b).value.is_none() {
            return ParserRc::Continue;
        }
        let t = get_tlv(&mut b);
        let Some(v) = t.value else { return ParserRc::Continue };
        if t.len >= 1 && v[0] > 0 && (v[0] as usize) < ERRORS.len() {
            s.add_str(f.error, ERRORS[v[0] as usize]);
        }
        if get_tlv(&mut b).value.is_none() {
            return ParserRc::Continue;
        }
    }

    // variable bindings
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return ParserRc::Continue };
    if t.pc != 1 {
        return ParserRc::Continue;
    }
    let mut b = Bsb::new(v);
    while b.remaining() > 0 && !b.is_error() {
        let t = get_tlv(&mut b);
        let Some(v) = t.value else { return ParserRc::Continue };
        if t.pc != 1 {
            return ParserRc::Continue;
        }
        let mut ob = Bsb::new(v);
        let t = get_tlv(&mut ob);
        let Some(v) = t.value else { return ParserRc::Continue };
        if t.pc != 0 || t.tag != 6 {
            return ParserRc::Continue;
        }
        let oid = decode_oid(v, 100);
        s.add_str(f.variable, &oid);
        if data_type == 7 && oid == "1.3.6.1.6.3.1.1.4.1.0" {
            let t = get_tlv(&mut ob);
            if let Some(v) = t.value
                && t.tag == 6
                && t.len > 0
            {
                s.add_str(f.trap_oid, &decode_oid(v, 100));
            }
        }
    }
    ParserRc::Continue
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Snmp;

impl Parser for Snmp {
    fn parse(&mut self, s: &mut Session, d: &[u8], _which: usize) -> ParserRc {
        parse(s, d)
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("snmp") || d.len() < 12 {
        return;
    }
    let ports = [161, 162, 8161];
    if !ports.contains(&s.port1) && !ports.contains(&s.port2) {
        return;
    }
    let mut b = Bsb::new(d);
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return };
    if t.tag != 16 || t.len < 16 {
        return;
    }
    let mut b = Bsb::new(v);
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return };
    if t.tag != 2 || t.len != 1 || v[0] > 3 || v[0] == 2 {
        return;
    }
    s.add_protocol("snmp");
    s.register_parser("snmp", Box::new(Snmp));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Snmp>();
    c.udp("snmp", "", 0, b"\x30", classify);
    let mut d = |kind: &str, exp: &str, fr: &str, db: &str, help: &str, t: FieldType| c.fields.define("snmp", kind, exp, fr, db, help, t, flags::CNT);
    let version = d("integer", "snmp.version", "Version", "snmp.version", "SNMP Version", FieldType::IntHash);
    let community = d("termfield", "snmp.community", "Community", "snmp.community", "SNMP Community String", FieldType::StrHash);
    let error = d("termfield", "snmp.error", "Error", "snmp.error", "SNMP Error", FieldType::StrHash);
    let variable = d("termfield", "snmp.variable", "Variable", "snmp.variable", "SNMP Variable OID", FieldType::StrHash);
    let typ = d("termfield", "snmp.type", "Type", "snmp.type", "SNMP PDU Type", FieldType::StrHash);
    let trap_oid = d("termfield", "snmp.trap-oid", "Trap OID", "snmp.trapOid", "SNMP Trap OID", FieldType::StrHash);
    let engine_id = d("termfield", "snmp.engineId", "Engine ID", "snmp.engineId", "SNMPv3 msgAuthoritativeEngineID (hex)", FieldType::StrHash);
    let sec_level = d(
        "termfield",
        "snmp.secLevel",
        "Security Level",
        "snmp.secLevel",
        "SNMPv3 security level (noAuthNoPriv/authNoPriv/authPriv)",
        FieldType::StrHash,
    );
    let _ = FIELDS.set(F { version, community, error, variable, typ, trap_oid, engine_id, sec_level });
}

#[cfg(test)]
mod tests {
    use crate::parsers::util::testutil::*;

    // v2c GetRequest community "public", sysName.0
    const GET: &str = "302902010104067075626c6963a01c020400000001020100020100300e300c06082b060102010105000500";

    #[test]
    fn get_request() {
        let d = hex(GET);
        let mut s = session_with(17, 40000, 161);
        super::classify(&mut s, &d, 0, "");
        s.process_data(&d, 0);
        assert_eq!(ints(&s, "snmp.version"), [2]);
        assert_eq!(strs(&s, "snmp.community"), ["public"]);
        assert_eq!(strs(&s, "snmp.type"), ["GetRequest"]);
        assert_eq!(strs(&s, "snmp.variable"), ["1.3.6.1.2.1.1.5.0"]);
        assert_pcap("SNMPv2c_get_requests", &["\"snmp\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&hex(GET), || session_with(17, 40000, 161), super::classify);
    }
}
