//! MQTT 3.1 / 3.1.1 / 5.0 (parsers/mqtt.c).

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{ParserBuf, ParserInit, Parser, ParserRc};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

struct F {
    client_id: FieldId,
    topic: FieldId,
    version: FieldId,
    typ: FieldId,
    user: FieldId,
    will_topic: FieldId,
    qos: FieldId,
    flags: FieldId,
    connack_code: FieldId,
    /// Arkime 7: mqtt.payloadLen (NONE in the Arkime 6 profile).
    payload_len: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

const TYPES: [&str; 16] = [
    "Reserved",
    "CONNECT",
    "CONNACK",
    "PUBLISH",
    "PUBACK",
    "PUBREC",
    "PUBREL",
    "PUBCOMP",
    "SUBSCRIBE",
    "SUBACK",
    "UNSUBSCRIBE",
    "UNSUBACK",
    "PINGREQ",
    "PINGRESP",
    "DISCONNECT",
    "AUTH",
];

/// `mqtt_decode_varint`
fn varint(b: &mut Bsb) -> Option<u32> {
    let mut v = 0u32;
    let mut shift = 0;
    for _ in 0..4 {
        let byte = b.u8()?;
        v |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
    }
    None
}

/// Read a u16-length-prefixed string; the value is only returned when the BSB is still sane.
fn lstr<'a>(b: &mut Bsb<'a>) -> Option<&'a [u8]> {
    let l = b.u16().unwrap_or(0) as usize;
    let p = b.ptr(l);
    if b.is_error() { None } else { p }
}

fn parse_connect(s: &mut Session, pb_version: &mut u8, b: &mut Bsb) {
    let f = FIELDS.get().unwrap();
    let pnl = b.u16().unwrap_or(0) as usize;
    if b.is_error() || pnl > b.remaining() {
        return;
    }
    let pn = b.ptr(pnl).unwrap_or(&[]);
    if !(pnl == 4 && pn == b"MQTT" || pnl == 6 && pn == b"MQIsdp") {
        return;
    }
    let Some(version) = b.u8() else { return };
    s.add_str(
        f.version,
        match version {
            3 => "3.1",
            4 => "3.1.1",
            5 => "5.0",
            _ => "unknown",
        },
    );
    *pb_version = version;
    let Some(fl) = b.u8() else { return };
    let has_user = fl & 0x80 != 0;
    let has_password = fl & 0x40 != 0;
    let will_retain = fl & 0x20 != 0;
    let will_qos = (fl >> 3) & 0x03;
    let has_will = fl & 0x04 != 0;
    let clean = fl & 0x02 != 0;
    if has_will {
        s.add_str(f.flags, "hasWill");
        if will_qos <= 2 {
            s.add_int(f.qos, will_qos as i32);
        }
        if will_retain {
            s.add_str(f.flags, "willRetain");
        }
    }
    if clean {
        s.add_str(f.flags, "cleanSession");
    }
    if has_password {
        s.add_str(f.flags, "hasPassword");
    }
    b.skip(2);
    if version == 5 {
        let Some(pl) = varint(b) else { return };
        b.skip(pl as i64);
    }
    if let Some(cid) = lstr(b)
        && !cid.is_empty()
    {
        s.add_string(f.client_id, cid);
    }
    if has_will && version == 5 {
        let Some(pl) = varint(b) else { return };
        b.skip(pl as i64);
    }
    if has_will {
        if let Some(wt) = lstr(b)
            && !wt.is_empty()
        {
            s.add_string(f.will_topic, wt);
        }
        let ml = b.u16().unwrap_or(0);
        b.skip(ml as i64);
    }
    if has_user
        && let Some(u) = lstr(b)
        && !u.is_empty()
    {
        s.add_string_lower(f.user, u);
    }
}

fn parse_subscribe(s: &mut Session, b: &mut Bsb, version: u8, is_subscribe: bool) {
    let f = FIELDS.get().unwrap();
    b.skip(2);
    if version == 5 {
        let Some(pl) = varint(b) else { return };
        b.skip(pl as i64);
    }
    while b.remaining() > 2 {
        let Some(t) = lstr(b) else { break };
        if !t.is_empty() {
            s.add_string(f.topic, t);
        }
        if is_subscribe {
            b.skip(1);
        }
    }
}

enum Publish {
    NeedMore,
    Malformed,
    TooLarge,
    Skip(usize),
}

/// `mqtt_parse_publish`: `pos` is the offset after the fixed header.
fn parse_publish(s: &mut Session, buf: &[u8], buf_max: usize, pos: usize, fl: u8, rl: u32) -> Publish {
    let f = FIELDS.get().unwrap();
    let qos = (fl >> 1) & 0x03;
    let rem = buf.len() - pos;
    if rem < 2 {
        return Publish::NeedMore;
    }
    let topic_len = ((buf[pos] as usize) << 8) | buf[pos + 1] as usize;
    let needed = 2 + topic_len + if qos > 0 { 2 } else { 0 };
    if needed as u64 > rl as u64 {
        return Publish::Malformed;
    }
    if needed > buf_max {
        return Publish::TooLarge;
    }
    if rem < needed {
        return Publish::NeedMore;
    }
    if topic_len > 0 {
        s.add_string(f.topic, &buf[pos + 2..pos + 2 + topic_len]);
    }
    if qos <= 2 {
        s.add_int(f.qos, qos as i32);
    }
    if f.payload_len != FieldId::NONE {
        s.add_int(f.payload_len, (rl as usize - needed) as i32);
    }
    let consumed = pos + 2 + topic_len + if qos > 0 { 2 } else { 0 };
    Publish::Skip(consumed + (rl as usize - needed))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Mqtt {
    pb: ParserBuf,
}

impl Parser for Mqtt {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        let f = FIELDS.get().unwrap();
        let pb = &mut self.pb;
        let truncated = !pb.add(which, data);
        let mut pos = 0usize;
        while pb.len(which) - pos >= 2 {
            let start = pos;
            let buf = pb.data(which);
            let mut b = Bsb::new(&buf[pos..]);
            let first = b.u8().unwrap_or(0);
            let fl = first & 0x0f;
            let ptype = (first >> 4) as usize;
            let rl = match varint(&mut b) {
                Some(v) => v,
                None => {
                    if b.position() > 4 {
                        // 4+ varint bytes already read: malformed
                        s.add_tag("mqtt:bad-varint");
                        return ParserRc::Unregister;
                    }
                    break; // rewind: unprocessed bytes stay buffered
                }
            };
            pos = start + b.position();
            s.add_str(f.typ, TYPES[ptype]);
            if ptype == 3 {
                match parse_publish(s, buf, pb.buf_max, pos, fl, rl) {
                    Publish::NeedMore => {
                        if truncated {
                            s.add_tag("mqtt:message-too-long");
                            return ParserRc::Unregister;
                        }
                        break; // rewind: unprocessed bytes stay buffered
                    }
                    Publish::TooLarge => {
                        s.add_tag("mqtt:message-too-long");
                        return ParserRc::Unregister;
                    }
                    Publish::Malformed => {
                        s.add_tag("mqtt:bad-publish");
                        return ParserRc::Unregister;
                    }
                    Publish::Skip(n) => {
                        pb.skip(which, n);
                        pos = 0;
                        continue;
                    }
                }
            }
            if rl as usize > pb.buf_max {
                s.add_tag("mqtt:message-too-long");
                return ParserRc::Unregister;
            }
            let rl = rl as usize;
            if rl > buf.len() - pos {
                if truncated {
                    s.add_tag("mqtt:message-too-long");
                    return ParserRc::Unregister;
                }
                break; // rewind: unprocessed bytes stay buffered
            }
            let mut pkt = Bsb::new(&buf[pos..pos + rl]);
            pos += rl;
            match ptype {
                1 => {
                    let mut v = pb.version;
                    parse_connect(s, &mut v, &mut pkt);
                    pb.version = v;
                }
                2 => {
                    if pkt.remaining() >= 2 {
                        pkt.skip(1);
                        if let Some(code) = pkt.u8() {
                            s.add_int(f.connack_code, code as i32);
                        }
                    }
                }
                8 => parse_subscribe(s, &mut pkt, pb.version, true),
                10 => parse_subscribe(s, &mut pkt, pb.version, false),
                _ => {}
            }
            pb.del(which, pos);
            pos = 0;
        }
        if truncated {
            s.add_tag("mqtt:message-too-long");
            return ParserRc::Unregister;
        }
        ParserRc::Continue
    }
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("mqtt") || d.len() < 10 || d[0] & 0xf0 != 0x10 {
        return;
    }
    let mut b = Bsb::new(&d[1..]);
    if varint(&mut b).is_none() {
        return;
    }
    let Some(pnl) = b.u16() else { return };
    if pnl != 4 && pnl != 6 {
        return;
    }
    let Some(pn) = b.ptr(pnl as usize) else { return };
    if pn != b"MQTT" && pn != b"MQIsdp" {
        return;
    }
    s.add_protocol("mqtt");
    s.register_parser("mqtt", Box::new(Mqtt { pb: ParserBuf::default() }));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Mqtt>();
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::StrGHash, flags::CNT);
    let g = "mqtt";
    let client_id = r.define(g, "termfield", "mqtt.clientId", "Client ID", "mqtt.clientId", "MQTT client identifier", t, fl);
    let topic = r.define(g, "termfield", "mqtt.topic", "Topic", "mqtt.topic", "MQTT topic", t, fl);
    let version = r.define(g, "termfield", "mqtt.version", "Version", "mqtt.version", "MQTT protocol version", t, fl);
    let typ = r.define(g, "termfield", "mqtt.type", "Type", "mqtt.type", "MQTT packet type", t, fl);
    let will_topic = r.define(g, "termfield", "mqtt.willTopic", "Will Topic", "mqtt.willTopic", "MQTT last will topic", t, fl);
    let qos = r.define(g, "integer", "mqtt.qos", "QoS", "mqtt.qos", "MQTT Quality of Service level", FieldType::IntGHash, fl);
    let flags_f = r.define(g, "termfield", "mqtt.flags", "Flags", "mqtt.flags", "MQTT connection flags", t, fl);
    let connack_code = r.define(
        g,
        "integer",
        "mqtt.connackCode",
        "CONNACK Code",
        "mqtt.connackCode",
        "MQTT CONNACK return/reason code (0=Accepted; non-zero=rejected/error)",
        FieldType::IntGHash,
        fl,
    );
    let payload_len = if c.cfg.arkime7 {
        r.define(g, "integer", "mqtt.payloadLen", "Payload Length", "mqtt.payloadLen", "MQTT publish payload length in bytes", FieldType::IntGHash, fl)
    } else {
        FieldId::NONE
    };
    let user = r.by_db("user"); // arkime_field_by_db("user")
    let _ = FIELDS.set(F { client_id, topic, version, typ, user, will_topic, qos, flags: flags_f, connack_code, payload_len });
    c.tcp("mqtt", "", 0, b"\x10", classify);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    fn connect() -> Vec<u8> {
        // CONNECT v4, flags: user + will(qos1) + clean, client "cid", will topic "wt", will msg "x", user "Bob"
        hex("10 1b 0004 4d515454 04 8e 003c 0003 636964 0002 7774 0001 78 0003 426f62")
    }

    #[test]
    fn connect_publish_subscribe() {
        let mut s = session_with(6, 40000, 1883);
        let c = connect();
        classify(&mut s, &c, 0, "");
        assert!(s.has_protocol("mqtt"));
        let mut d = c.clone();
        // PUBLISH qos1 topic "a/b" id 1 payload "hi", split over two calls
        d.extend_from_slice(&hex("32 09 0003 612f62 0001 6869"));
        // SUBSCRIBE id 2 topic "c" qos 0
        d.extend_from_slice(&hex("82 06 0002 0001 63 00"));
        s.process_data(&d[..35], 0);
        s.process_data(&d[35..], 0);
        s.process_data(&hex("20 02 00 05"), 1);
        assert_eq!(strs(&s, "mqtt.version"), vec!["3.1.1"]);
        assert_eq!(strs(&s, "mqtt.clientId"), vec!["cid"]);
        assert_eq!(strs(&s, "mqtt.willTopic"), vec!["wt"]);
        assert_eq!(strs(&s, "user"), vec!["bob"]);
        let mut t = strs(&s, "mqtt.topic");
        t.sort();
        assert_eq!(t, vec!["a/b", "c"]);
        assert_eq!(ints(&s, "mqtt.connackCode"), vec![5]);
        let mut ty = strs(&s, "mqtt.type");
        ty.sort();
        assert_eq!(ty, vec!["CONNACK", "CONNECT", "PUBLISH", "SUBSCRIBE"]);
    }

    #[test]
    fn corpus() {
        assert_pcap("mqtt_synthetic", &["\"mqtt\"", "\"clientId\""]);
    }

    #[test]
    fn robustness() {
        fuzz_classifier_seed(&connect(), || session_with(6, 40000, 1883), classify);
    }
}
