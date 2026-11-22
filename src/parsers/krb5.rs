//! Port of parsers/krb5.c: Kerberos 5 AS/TGS requests, replies and errors over UDP and TCP.

use std::sync::OnceLock;

use super::util::asn1::{get_sequence, get_tlv, sequence_to_int, sequence_to_string, Bsb};
use super::{ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

struct F {
    realm: FieldId,
    cname: FieldId,
    sname: FieldId,
    etype: FieldId,
    error: FieldId,
    /// Arkime 7 (dev7 krb5.c): krb5.msgType, krb5.options, krb5.ticketEtype (NONE in the Arkime 6 profile).
    msg_type: FieldId,
    options: FieldId,
    ticket_etype: FieldId,
}

/// RFC 4120 5.4.1 kdc-options: (byte of the BIT STRING value incl. the unused-bits byte, bit, name)
const KDC_OPTIONS: &[(usize, u8, &str)] = &[
    (1, 0x40, "forwardable"),
    (1, 0x20, "forwarded"),
    (1, 0x10, "proxiable"),
    (1, 0x08, "proxy"),
    (1, 0x04, "allow-postdate"),
    (1, 0x02, "postdated"),
    (2, 0x80, "renewable"),
    (2, 0x01, "canonicalize"),
    (4, 0x20, "disable-transited-check"),
    (4, 0x10, "renewable-ok"),
    (4, 0x08, "enc-tkt-in-skey"),
    (4, 0x02, "renew"),
    (4, 0x01, "validate"),
];
static FIELDS: OnceLock<F> = OnceLock::new();
fn f() -> &'static F {
    FIELDS.get().expect("krb5 fields")
}

/// RFC 3961/3962/8009 encryption type names
fn etype_name(e: i32) -> Option<&'static str> {
    Some(match e {
        1 => "des-cbc-crc",
        2 => "des-cbc-md4",
        3 => "des-cbc-md5",
        5 => "des3-cbc-md5",
        7 => "des3-cbc-sha1",
        16 => "des3-cbc-sha1-kd",
        17 => "aes128-cts-hmac-sha1-96",
        18 => "aes256-cts-hmac-sha1-96",
        19 => "aes128-cts-hmac-sha256-128",
        20 => "aes256-cts-hmac-sha384-192",
        23 => "rc4-hmac",
        24 => "rc4-hmac-exp",
        25 => "camellia128-cts-cmac",
        26 => "camellia256-cts-cmac",
        _ => return None,
    })
}

/// RFC 4120 error code names
fn error_name(e: i32) -> Option<&'static str> {
    const T: &[&str] = &[
        "KDC_ERR_NONE",
        "KDC_ERR_NAME_EXP",
        "KDC_ERR_SERVICE_EXP",
        "KDC_ERR_BAD_PVNO",
        "KDC_ERR_C_OLD_MAST_KVNO",
        "KDC_ERR_S_OLD_MAST_KVNO",
        "KDC_ERR_C_PRINCIPAL_UNKNOWN",
        "KDC_ERR_S_PRINCIPAL_UNKNOWN",
        "KDC_ERR_PRINCIPAL_NOT_UNIQUE",
        "KDC_ERR_NULL_KEY",
        "KDC_ERR_CANNOT_POSTDATE",
        "KDC_ERR_NEVER_VALID",
        "KDC_ERR_POLICY",
        "KDC_ERR_BADOPTION",
        "KDC_ERR_ETYPE_NOSUPP",
        "KDC_ERR_SUMTYPE_NOSUPP",
        "KDC_ERR_PADATA_TYPE_NOSUPP",
        "KDC_ERR_TRTYPE_NOSUPP",
        "KDC_ERR_CLIENT_REVOKED",
        "KDC_ERR_SERVICE_REVOKED",
        "KDC_ERR_TGT_REVOKED",
        "KDC_ERR_CLIENT_NOTYET",
        "KDC_ERR_SERVICE_NOTYET",
        "KDC_ERR_KEY_EXPIRED",
        "KDC_ERR_PREAUTH_FAILED",
        "KDC_ERR_PREAUTH_REQUIRED",
        "KDC_ERR_SERVER_NOMATCH",
        "KDC_ERR_MUST_USE_USER2USER",
        "KDC_ERR_PATH_NOT_ACCEPTED",
        "KDC_ERR_SVC_UNAVAILABLE",
        "",
        "KRB_AP_ERR_BAD_INTEGRITY",
        "KRB_AP_ERR_TKT_EXPIRED",
        "KRB_AP_ERR_TKT_NYV",
        "KRB_AP_ERR_REPEAT",
        "KRB_AP_ERR_NOT_US",
        "KRB_AP_ERR_BADMATCH",
        "KRB_AP_ERR_SKEW",
        "KRB_AP_ERR_BADADDR",
        "KRB_AP_ERR_BADVERSION",
        "KRB_AP_ERR_MSG_TYPE",
        "KRB_AP_ERR_MODIFIED",
        "KRB_AP_ERR_BADORDER",
        "",
        "KRB_AP_ERR_BADKEYVER",
        "KRB_AP_ERR_NOKEY",
        "KRB_AP_ERR_MUT_FAIL",
        "KRB_AP_ERR_BADDIRECTION",
        "KRB_AP_ERR_METHOD",
        "KRB_AP_ERR_BADSEQ",
        "KRB_AP_ERR_INAPP_CKSUM",
        "KRB_AP_PATH_NOT_ACCEPTED",
        "KRB_ERR_RESPONSE_TOO_BIG",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "KRB_ERR_GENERIC",
        "KRB_ERR_FIELD_TOOLONG",
        "KDC_ERROR_CLIENT_NOT_TRUSTED",
        "KDC_ERROR_KDC_NOT_TRUSTED",
        "KDC_ERROR_INVALID_SIG",
        "KDC_ERR_KEY_TOO_WEAK",
        "KDC_ERR_CERTIFICATE_MISMATCH",
        "KRB_AP_ERR_NO_TGT",
        "KDC_ERR_WRONG_REALM",
        "KRB_AP_ERR_USER_TO_USER_REQUIRED",
        "KDC_ERR_CANT_VERIFY_CERTIFICATE",
        "KDC_ERR_INVALID_CERTIFICATE",
        "KDC_ERR_REVOKED_CERTIFICATE",
        "KDC_ERR_REVOCATION_STATUS_UNKNOWN",
        "KDC_ERR_REVOCATION_STATUS_UNAVAILABLE",
        "KDC_ERR_CLIENT_NAME_MISMATCH",
        "KDC_ERR_KDC_NAME_MISMATCH",
    ];
    if e < 0 {
        return None;
    }
    T.get(e as usize).copied().filter(|s| !s.is_empty())
}

/// `%.*s`: at most `n` bytes, stopping at a NUL.
fn cstr(v: &[u8]) -> &[u8] {
    &v[..memchr::memchr(0, v).unwrap_or(v.len())]
}

/// `krb5_parse_principal_name`
fn parse_principal_name(s: &mut Session, field: FieldId, data: &[u8]) {
    let seq = get_sequence(data, 2, true);
    if seq.len() < 2 || seq[1].tag != 1 {
        return;
    }
    let seq = get_sequence(seq[1].value, 2, true);
    if seq.len() == 1 {
        if let Some(v) = sequence_to_string(&seq[0])
            && !v.is_empty()
        {
            s.add_string(field, v);
        }
    } else if seq.len() == 2 {
        let (Some(v0), Some(v1)) = (sequence_to_string(&seq[0]), sequence_to_string(&seq[1])) else { return };
        let mut str = Vec::with_capacity(v0.len() + v1.len() + 1);
        str.extend_from_slice(cstr(v0));
        str.push(b'/');
        str.extend_from_slice(cstr(v1));
        str.truncate(254); // char str[255]
        s.add_string(field, &str);
    }
}

/// `krb5_parse_req_body`
fn parse_req_body(s: &mut Session, data: &[u8]) {
    let seq = get_sequence(data, 12, true);
    if seq.len() < 2 {
        return;
    }
    let ff = f();
    for e in &seq {
        match e.tag {
            0 if ff.options != FieldId::NONE => {
                let t = get_tlv(&mut Bsb::new(e.value));
                if let Some(v) = t.value
                    && t.tag == 3
                    && t.len >= 5
                    && v.len() >= 5
                {
                    for &(byte, bit, name) in KDC_OPTIONS {
                        if v[byte] & bit != 0 {
                            s.add_str(ff.options, name);
                        }
                    }
                }
            }
            1 => parse_principal_name(s, ff.cname, e.value),
            2 => {
                if let Some(v) = sequence_to_string(e)
                    && !v.is_empty()
                {
                    s.add_string(ff.realm, v);
                }
            }
            3 => parse_principal_name(s, ff.sname, e.value),
            8 => {
                for et in get_sequence(e.value, 20, true) {
                    if let Some(n) = etype_name(sequence_to_int(&et)) {
                        s.add_str(ff.etype, n);
                    }
                }
            }
            _ => {}
        }
    }
}

/// `krb5_parse_req`
fn parse_req(s: &mut Session, data: &[u8]) {
    let seq = get_sequence(data, 5, true);
    if seq.len() < 3 || seq[0].value.is_empty() || seq[1].value.is_empty() {
        return;
    }
    if seq[0].pc == 0 || seq[0].tag != 1 || *seq[0].value.last().unwrap_or(&0) != 5 {
        return;
    }
    let msg_type = *seq[1].value.last().unwrap_or(&0);
    if seq[1].pc == 0 || seq[1].tag != 2 || (msg_type != 10 && msg_type != 12) {
        return;
    }
    s.add_protocol("krb5");
    if seq[2].pc != 0 && seq[2].tag == 4 {
        parse_req_body(s, seq[2].value);
    } else if seq.len() == 4 && seq[3].pc != 0 && seq[3].tag == 4 {
        parse_req_body(s, seq[3].value);
    }
}

/// `krb5_parse_error`
fn parse_error(s: &mut Session, data: &[u8]) {
    let seq = get_sequence(data, 13, true);
    if seq.len() < 2 {
        return;
    }
    s.add_protocol("krb5");
    let ff = f();
    for e in &seq {
        match e.tag {
            6 => {
                if let Some(n) = error_name(sequence_to_int(e)) {
                    s.add_str(ff.error, n);
                }
            }
            7 | 9 => {
                if let Some(v) = sequence_to_string(e)
                    && !v.is_empty()
                {
                    s.add_string(ff.realm, v);
                }
            }
            8 => parse_principal_name(s, ff.cname, e.value),
            10 => parse_principal_name(s, ff.sname, e.value),
            _ => {}
        }
    }
}

/// `krb5_parse`
fn parse(s: &mut Session, data: &[u8]) {
    let t = get_tlv(&mut Bsb::new(data));
    if t.pc == 0 {
        return;
    }
    let v = t.value.unwrap_or(&[]);
    let ff = f();
    if ff.msg_type != FieldId::NONE {
        let name = match t.tag {
            10 => "AS-REQ",
            12 => "TGS-REQ",
            11 => "AS-REP",
            13 => "TGS-REP",
            30 => "KRB-ERROR",
            _ => "",
        };
        if !name.is_empty() {
            s.add_str(ff.msg_type, name);
        }
    }
    match t.tag {
        10 | 12 => parse_req(s, v),
        11 | 13 => parse_rep(s, v),
        30 => parse_error(s, v),
        _ => {}
    }
}

/// `krb5_parse_rep` (dev7 records the ticket's encryption type).
fn parse_rep(s: &mut Session, data: &[u8]) {
    s.add_protocol("krb5");
    let ff = f();
    if ff.ticket_etype == FieldId::NONE {
        return;
    }
    for e in get_sequence(data, 7, true) {
        if e.tag != 5 {
            continue;
        }
        // ticket [APPLICATION 1] SEQUENCE { tkt-vno[0], realm[1], sname[2], enc-part[3] { etype[0], kvno[1], cipher[2] } }
        let t = get_tlv(&mut Bsb::new(e.value));
        let Some(tv) = t.value.filter(|_| t.pc != 0) else { break };
        for te in get_sequence(tv, 4, true) {
            if te.tag != 3 {
                continue;
            }
            for ee in get_sequence(te.value, 3, true) {
                if ee.tag != 0 {
                    continue;
                }
                if let Some(n) = etype_name(sequence_to_int(&ee)) {
                    s.add_str(ff.ticket_etype, n);
                }
            }
        }
        break;
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Krb5Udp;
impl Parser for Krb5Udp {
    fn parse(&mut self, s: &mut Session, data: &[u8], _which: usize) -> ParserRc {
        parse(s, data);
        ParserRc::Continue
    }
}

fn udp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("krb5") {
        return;
    }
    let t = get_tlv(&mut Bsb::new(d));
    if t.pc != 0 && (t.tag == 10 || t.tag == 12 || t.tag == 30) && d.len() >= t.len as usize {
        s.register_parser("krb5", Box::new(Krb5Udp));
    }
}

#[derive(Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Krb5Tcp {
    pb: ParserBuf,
}
impl Parser for Krb5Tcp {
    /// `krb5_tcp_parser` (one record per call, as in C)
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        if !self.pb.add(which, data) {
            s.add_tag("krb5:record-too-long");
            return ParserRc::Unregister;
        }
        let b = self.pb.data(which);
        if b.len() < 4 {
            return ParserRc::Continue;
        }
        if b[0] & 0x80 != 0 {
            s.add_tag("krb5:record-too-long");
            return ParserRc::Unregister;
        }
        let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if len + 4 > self.pb.buf_max {
            s.add_tag("krb5:record-too-long");
            return ParserRc::Unregister;
        }
        if b.len() < len + 4 {
            return ParserRc::Continue;
        }
        parse(s, &b[4..4 + len]);
        self.pb.del(which, len + 4);
        ParserRc::Continue
    }
}

fn tcp_classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 5 || d[0] != 0 || d[1] != 0 {
        return;
    }
    if !matches!(d[4], 0x6a | 0x6b | 0x6c | 0x6d | 0x7e) {
        return;
    }
    s.register_parser("krb5", Box::<Krb5Tcp>::default());
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Krb5Udp>();
    crate::spill::register_parser::<Krb5Tcp>();
    let r = &mut *c.fields;
    let realm = r.define("krb5", "termfield", "krb5.realm", "Realm", "krb5.realm", "Kerberos 5 Realm", StrGHash, CNT);
    let cname = r.define("krb5", "termfield", "krb5.cname", "cname", "krb5.cname", "Kerberos 5 cname", StrGHash, CNT);
    let sname = r.define("krb5", "termfield", "krb5.sname", "sname", "krb5.sname", "Kerberos 5 sname", StrGHash, CNT);
    let etype = r.define("krb5", "termfield", "krb5.etype", "Encryption Type", "krb5.etype", "Kerberos 5 encryption type", StrGHash, CNT);
    let error = r.define("krb5", "termfield", "krb5.error", "Error Code", "krb5.error", "Kerberos 5 error code", StrGHash, CNT);
    let (mut msg_type, mut options, mut ticket_etype) = (FieldId::NONE, FieldId::NONE, FieldId::NONE);
    if c.cfg.arkime7 {
        msg_type = r.define(
            "krb5",
            "termfield",
            "krb5.msgType",
            "Message Type",
            "krb5.msgType",
            "Kerberos message types seen (AS-REQ, AS-REP, TGS-REQ, TGS-REP, KRB-ERROR)",
            StrHash,
            CNT,
        );
        options = r.define("krb5", "termfield", "krb5.options", "KDC Options", "krb5.options", "Kerberos request kdc-options flags", StrHash, CNT);
        ticket_etype = r.define(
            "krb5",
            "termfield",
            "krb5.ticketEtype",
            "Ticket Encryption Type",
            "krb5.ticketEtype",
            "Encryption type of the ticket in the KDC reply",
            StrHash,
            CNT,
        );
    }
    let _ = FIELDS.set(F { realm, cname, sname, etype, error, msg_type, options, ticket_etype });

    c.udp("krb5", "", 7, b"\x03\x02\x01\x05", udp_classify);
    c.udp("krb5", "", 9, b"\x03\x02\x01\x05", udp_classify);
    c.tcp("krb5", "", 11, b"\x03\x02\x01\x05", tcp_classify);
    c.tcp("krb5", "", 13, b"\x03\x02\x01\x05", tcp_classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("krb5-udp", &["\"krb5\":{"]);
        testutil::assert_pcap("krb5-tcp", &["\"krb5\":{"]);
    }

    #[test]
    fn tables() {
        assert_eq!(error_name(0), Some("KDC_ERR_NONE"));
        assert_eq!(error_name(29), Some("KDC_ERR_SVC_UNAVAILABLE"));
        assert_eq!(error_name(30), None);
        assert_eq!(error_name(31), Some("KRB_AP_ERR_BAD_INTEGRITY"));
        assert_eq!(error_name(43), None);
        assert_eq!(error_name(44), Some("KRB_AP_ERR_BADKEYVER"));
        assert_eq!(error_name(52), Some("KRB_ERR_RESPONSE_TOO_BIG"));
        assert_eq!(error_name(59), None);
        assert_eq!(error_name(60), Some("KRB_ERR_GENERIC"));
        assert_eq!(error_name(76), Some("KDC_ERR_KDC_NAME_MISMATCH"));
        assert_eq!(error_name(77), None);
        assert_eq!(etype_name(18), Some("aes256-cts-hmac-sha1-96"));
    }

    #[test]
    fn as_req_and_fuzz() {
        // AS-REQ: [APPLICATION 10] SEQ { [1] pvno 5, [2] msg-type 10, [4] req-body }
        fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
            let mut o = vec![tag, v.len() as u8];
            o.extend_from_slice(v);
            o
        }
        let gs = |s: &str| tlv(0x1b, s.as_bytes());
        let pname = |parts: &[&str]| {
            let names: Vec<u8> = parts.iter().flat_map(|p| gs(p)).collect();
            tlv(0x30, &[tlv(0xa0, &tlv(0x02, &[1])), tlv(0xa1, &tlv(0x30, &names))].concat())
        };
        let body = tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(0x03, &[0, 0, 0, 0, 0])),
                tlv(0xa1, &pname(&["alice"])),
                tlv(0xa2, &gs("EXAMPLE.COM")),
                tlv(0xa3, &pname(&["krbtgt", "EXAMPLE.COM"])),
                tlv(0xa8, &tlv(0x30, &[tlv(0x02, &[18]), tlv(0x02, &[23])].concat())),
            ]
            .concat(),
        );
        let req = tlv(
            0x6a,
            &tlv(0x30, &[tlv(0xa1, &tlv(0x02, &[5])), tlv(0xa2, &tlv(0x02, &[10])), tlv(0xa4, &body)].concat()),
        );
        let mut s = testutil::session();
        udp_classify(&mut s, &req, 0, "");
        s.process_data(&req, 0);
        let ff = f();
        assert!(s.has_protocol("krb5"));
        assert!(s.has_string(ff.cname, b"alice"));
        assert!(s.has_string(ff.sname, b"krbtgt/EXAMPLE.COM"));
        assert!(s.has_string(ff.realm, b"EXAMPLE.COM"));
        assert!(s.has_string(ff.etype, b"rc4-hmac"));
        let mut framed = (req.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&req);
        testutil::fuzz_seed(&framed, |s, d| {
            tcp_classify(s, d, 0, "");
            udp_classify(s, d, 0, "");
            let mut t = Krb5Tcp::default();
            t.parse(s, d, 0);
            parse(s, d);
            parse(s, d.get(4..).unwrap_or(&[]));
        });
    }
}
