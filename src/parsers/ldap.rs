//! Port of parsers/ldap.c: LDAP bind name / auth type, NTLMSSP in binds, StartTLS hand-off.

use std::sync::OnceLock;

use super::util::asn1::{get_tlv, Bsb};
use super::util::ntlm;
use super::{classify_tcp, ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags::*, FieldId, FieldType::*};
use crate::session::Session;

struct F {
    bind_name: FieldId,
    auth_type: FieldId,
    /// Arkime 7 (dev7 ldap.c): ldap.op, ldap.result (NONE in the Arkime 6 profile).
    op: FieldId,
    result: FieldId,
}

fn op_name(op: u32) -> Option<&'static str> {
    Some(match op {
        0 => "bind",
        1 => "bind_response",
        2 => "unbind",
        3 => "search",
        4 => "search_entry",
        5 => "search_result",
        6 => "modify",
        7 => "modify_response",
        8 => "add",
        9 => "add_response",
        10 => "delete",
        11 => "delete_response",
        12 => "modifydn",
        13 => "modifydn_response",
        14 => "compare",
        15 => "compare_response",
        16 => "abandon",
        19 => "search_reference",
        23 => "extended",
        24 => "extended_response",
        25 => "intermediate_response",
        _ => return None,
    })
}

fn result_name(r: u8) -> Option<&'static str> {
    Some(match r {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        3 => "timeLimitExceeded",
        4 => "sizeLimitExceeded",
        5 => "compareFalse",
        6 => "compareTrue",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        9 => "partialResults",
        10 => "referral",
        11 => "adminLimitExceeded",
        12 => "unavailableCriticalExtension",
        13 => "confidentialityRequired",
        14 => "saslBindInProgress",
        16 => "noSuchAttribute",
        17 => "undefinedAttributeType",
        18 => "inappropriateMatching",
        19 => "constraintViolation",
        20 => "attributeOrValueExists",
        21 => "invalidAttributeSyntax",
        32 => "noSuchObject",
        33 => "aliasProblem",
        34 => "invalidDNSyntax",
        36 => "aliasDereferencingProblem",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        54 => "loopDetect",
        60 => "sortControlMissing",
        61 => "offsetRangeError",
        64 => "namingViolation",
        65 => "objectClassViolation",
        66 => "notAllowedOnNonLeaf",
        67 => "notAllowedOnRDN",
        68 => "entryAlreadyExists",
        69 => "objectClassModsProhibited",
        71 => "affectsMultipleDSAs",
        76 => "virtualListViewError",
        80 => "other",
        _ => return None,
    })
}
static FIELDS: OnceLock<F> = OnceLock::new();
fn f() -> &'static F {
    FIELDS.get().expect("ldap fields")
}

fn is_ntlmssp(v: &[u8]) -> bool {
    v.len() >= 8 && &v[..8] == b"NTLMSSP\0"
}

/// Per-session state: the C `ArkimeParserBuf_t` plus its `len[which] == -1` "stopped" marker.
#[derive(Default)]
#[derive(serde::Serialize, serde::Deserialize)]
struct Ldap {
    pb: ParserBuf,
    stopped: [bool; 2],
}

impl Ldap {
    /// `ldap_process`: parse everything buffered for `which`, then stop that direction.
    fn process(&mut self, s: &mut Session, which: usize) {
        let buf = std::mem::take(&mut self.pb.buf[which]);
        self.stopped[which] = true;
        let ff = f();
        let mut obsb = Bsb::new(&buf);
        while obsb.remaining() > 5 {
            let o = get_tlv(&mut obsb);
            let mut ibsb = Bsb::new(o.value.unwrap_or(&[]));

            // messageID
            let t = get_tlv(&mut ibsb);
            if t.pc != 0 || t.tag != 2 {
                return;
            }
            // protocolOp
            let op = get_tlv(&mut ibsb);
            if op.pc != 1 || op.tag > 25 {
                return;
            }
            if f().op != FieldId::NONE
                && let Some(n) = op_name(op.tag)
            {
                s.add_str(f().op, n);
            }
            let ivalue = op.value.unwrap_or(&[]);
            match op.tag {
                0 => {
                    let mut ib = Bsb::new(ivalue);
                    if get_tlv(&mut ib).value.is_none() {
                        continue; // version
                    }
                    let name = get_tlv(&mut ib);
                    let Some(nv) = name.value else { continue };
                    if nv.is_empty() {
                        s.add_str(ff.bind_name, "<ROOT>");
                    } else {
                        s.add_string(ff.bind_name, nv);
                    }
                    let auth = get_tlv(&mut ib);
                    let Some(av) = auth.value else { continue };
                    match auth.tag {
                        0 => {
                            s.add_str(ff.auth_type, if av.is_empty() { "none" } else { "simple" });
                        }
                        3 => {
                            s.add_str(ff.auth_type, "sasl");
                            let mut sb = Bsb::new(av);
                            let m = get_tlv(&mut sb);
                            if m.value.is_some() && m.tag == 4 {
                                let c = get_tlv(&mut sb);
                                if let Some(cv) = c.value
                                    && c.tag == 4
                                    && is_ntlmssp(cv)
                                {
                                    ntlm::decode(s, cv);
                                }
                            }
                        }
                        10 => {
                            s.add_str(ff.auth_type, "ntlmsspNegotiate");
                            ntlm::decode(s, av);
                        }
                        11 => {
                            s.add_str(ff.auth_type, "ntlmsspAuth");
                            ntlm::decode(s, av);
                        }
                        t => {
                            s.add_str(ff.auth_type, &(t as i32).to_string());
                        }
                    }
                }
                1 => {
                    let mut rb = Bsb::new(ivalue);
                    let rc = get_tlv(&mut rb); // resultCode
                    if f().result != FieldId::NONE
                        && let Some(v) = rc.value
                        && rc.tag == 10
                        && rc.len == 1
                        && let Some(n) = result_name(v[0])
                    {
                        s.add_str(f().result, n);
                    }
                    if let Some(v) = get_tlv(&mut rb).value
                        && is_ntlmssp(v)
                    {
                        ntlm::decode(s, v); // matchedDN
                    }
                    get_tlv(&mut rb); // diagnosticMessage
                    while rb.remaining() > 2 {
                        let r = get_tlv(&mut rb);
                        let Some(v) = r.value else { break };
                        if r.tag == 7 && is_ntlmssp(v) {
                            ntlm::decode(s, v);
                            break;
                        }
                    }
                }
                23 => {
                    let rest = obsb.work();
                    if !rest.is_empty() {
                        classify_tcp(s, rest, which);
                        s.process_data(rest, which);
                    }
                    return;
                }
                24 => {
                    let rest = obsb.work();
                    if !rest.is_empty() {
                        s.process_data(rest, which);
                    }
                }
                _ => {}
            }
        }
    }
}

impl Parser for Ldap {
    /// `ldap_parser`
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let which = which & 1;
        if self.stopped[which] {
            return ParserRc::Continue;
        }
        if !self.pb.add(which, data) {
            self.stopped[which] = true;
            self.pb.buf[which].clear();
            if self.stopped[which ^ 1] {
                return ParserRc::Unregister;
            }
            return ParserRc::Continue;
        }
        if self.pb.len(which) > 6000 {
            self.process(s, which);
            if self.stopped[which ^ 1] {
                return ParserRc::Unregister;
            }
        }
        ParserRc::Continue
    }

    /// `ldap_save`
    fn save(&mut self, s: &mut Session, _final: bool) {
        for which in 0..2 {
            if !self.stopped[which] && self.pb.len(which) > 5 {
                self.process(s, which);
            }
        }
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("ldap") {
        return;
    }
    let mut b = Bsb::new(d);
    let t = get_tlv(&mut b);
    let Some(v) = t.value else { return };
    if t.pc == 0 || t.tag != 16 {
        return;
    }
    let mut b = Bsb::new(v);
    let t = get_tlv(&mut b);
    if t.value.is_none() || t.pc != 0 || t.tag != 2 {
        return;
    }
    // protocolOp must be APPLICATION class constructed
    if b.remaining() < 2 || b.work()[0] & 0xC0 != 0x40 {
        return;
    }
    let t = get_tlv(&mut b);
    if t.value.is_none() || t.pc != 1 || t.tag > 25 {
        return;
    }
    s.add_protocol("ldap");
    s.register_parser("ldap", Box::<Ldap>::default());
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Ldap>();
    c.tcp("ldap", "", 0, b"\x30", classify);
    c.udp("ldap", "", 0, b"\x30", classify);

    let r = &mut *c.fields;
    let auth_type = r.define("ldap", "termfield", "ldap.authtype", "Auth Type", "ldap.authtype", "The auth type of ldap bind", StrHash, CNT);
    let bind_name = r.define("ldap", "termfield", "ldap.bindname", "Bind Name", "ldap.bindname", "The bind name of ldap bind", StrHash, CNT);
    let (mut op, mut result) = (FieldId::NONE, FieldId::NONE);
    if c.cfg.arkime7 {
        op = r.define("ldap", "termfield", "ldap.op", "Operation", "ldap.op", "LDAP protocol operations seen", StrHash, CNT);
        result = r.define("ldap", "termfield", "ldap.result", "Bind Result", "ldap.result", "LDAP bind response result code", StrHash, CNT);
    }
    let _ = FIELDS.set(F { bind_name, auth_type, op, result });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testutil;

    #[test]
    fn corpus() {
        testutil::assert_pcap("ldap-simpleauth", &["\"ldap\":{", "\"authtype\":[\"simple\"]"]);
    }

    #[test]
    fn bind_and_fuzz() {
        // SEQ { INT 1, [APP 0] { INT 3, OCTET "cn=admin", [0] "pw" } }
        let bind = b"\x30\x18\x02\x01\x01\x60\x13\x02\x01\x03\x04\x08cn=admin\x80\x04pass";
        let mut s = testutil::session();
        classify(&mut s, bind, 0, "");
        assert!(s.has_protocol("ldap"));
        s.process_data(bind, 0);
        s.parsers_save(true);
        assert!(s.has_string(f().bind_name, b"cn=admin"));
        assert!(s.has_string(f().auth_type, b"simple"));
        testutil::fuzz_seed(bind, |s, d| {
            classify(s, d, 0, "");
            let mut l = Ldap::default();
            l.parse(s, d, 0);
            l.save(s, false);
            let mut l = Ldap::default();
            l.pb.buf[1] = d.to_vec();
            l.process(s, 1);
        });
    }
}
