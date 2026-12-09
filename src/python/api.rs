//! The `arkime`, `arkime_session` and `arkime_packet` modules (API 608, capture/python.c).

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt, PyList, PyString};

use super::*;
use crate::field::{self, FieldId, FieldVal};
use crate::packet::{MPROTO_ALL, MProto};
use crate::parsers::{self as ps, ParserBuf};
use crate::session::tcpflag;

// ---------------------------------------------------------------------------------------------------------
// field helpers
// ---------------------------------------------------------------------------------------------------------

/// Arkime's internal getter fields (`arkime_field_by_exp_add_internal` in field.c), positions counted down
/// from ARKIME_FIELDS_MAX (1024) in registration order.
const GETTERS: &[&str] = &[
    "ip.src",
    "port.src",
    "ip.dst",
    "port.dst",
    "tcpflags.syn",
    "tcpflags.syn-ack",
    "tcpflags.ack",
    "tcpflags.psh",
    "tcpflags.rst",
    "tcpflags.fin",
    "tcpflags.urg",
    "tcpflags.ece",
    "tcpflags.cwr",
    "tcpflags.ae",
    "tcp.synSet",
    "packets.src",
    "packets.dst",
    "databytes.src",
    "databytes.dst",
    "communityId",
    "ip.dst:port",
    "dst.ip:port",
];
const FIELDS_MAX: i32 = 1024;

fn getter_pos(exp: &str) -> Option<i32> {
    GETTERS.iter().position(|g| *g == exp).map(|i| FIELDS_MAX - 1 - i as i32)
}

static WARNED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

fn warn_once(msg: String) {
    if WARNED.lock().unwrap().insert(msg.clone()) {
        let s = CUR_SCRIPT.with(|c| c.get());
        println!("WARNING - python {}: {msg}", script_name(s));
    }
}

/// `arkime_field_by_exp`, but an unknown expression is -1 (with a warning) instead of exiting.
fn field_pos(exp: &str) -> i32 {
    let id = match with_load(|ctx| ctx.fields.by_exp(exp)) {
        Some(id) => id,
        None => field::try_registry().map(|r| r.by_exp(exp)).unwrap_or(FieldId::NONE),
    };
    if id != FieldId::NONE {
        return id.0;
    }
    if let Some(p) = getter_pos(exp) {
        return p;
    }
    // parser getters (dns.host, cert.alt, ...) and `<field>.cnt`, at Arkime's positions
    let ip = match with_load(|ctx| ctx.fields.internal_pos(exp)) {
        Some(p) => p,
        None => field::try_registry().and_then(|r| r.internal_pos(exp)),
    };
    if let Some(p) = ip {
        return p;
    }
    warn_once(format!("unknown field expression '{exp}'"));
    -1
}

/// C `atoi`
fn atoi(s: &str) -> i32 {
    let d: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    d.parse::<i64>().map(|v| v as i32).unwrap_or(0)
}

/// Field argument: position (int) or expression (str; leading digit = position).
fn resolve(f: &Bound<'_, PyAny>) -> PyResult<i32> {
    if f.is_instance_of::<PyInt>() {
        return Ok(f.extract::<i64>()? as i32);
    }
    if let Ok(s) = f.cast::<PyString>() {
        let s = s.to_str()?;
        if s.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
            return Ok(atoi(s));
        }
        return Ok(field_pos(s));
    }
    Err(PyTypeError::new_err("Field must be a string or integer."))
}

fn real_field(pos: i32) -> Option<FieldId> {
    let n = field::try_registry().map(|r| r.infos.len()).unwrap_or(0);
    if pos >= 0 && (pos as usize) < n { Some(FieldId(pos)) } else { None }
}

fn no_nul(s: &str) -> PyResult<&str> {
    if s.contains('\0') {
        return Err(PyValueError::new_err("embedded null character"));
    }
    Ok(s)
}

fn callable(cb: &Bound<'_, PyAny>) -> PyResult<()> {
    if !cb.is_callable() {
        return Err(PyTypeError::new_err("Callback must be a callable Python object."));
    }
    Ok(())
}

fn ip_str(a: &[u8; 16]) -> String {
    if a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff {
        format!("{}.{}.{}.{}", a[12], a[13], a[14], a[15])
    } else {
        std::net::Ipv6Addr::from(*a).to_string()
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// ---------------------------------------------------------------------------------------------------------
// arkime
// ---------------------------------------------------------------------------------------------------------

enum ClsKind {
    Tcp,
    Udp,
    Sctp,
}

fn register_bytes_classifier(py: Python<'_>, kind: ClsKind, name: &str, offset: i32, m: &Bound<'_, PyBytes>, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    callable(cb)?;
    if !loading() {
        warn_once(format!("classifier '{name}' registered after start up ignored"));
        return Ok(());
    }
    if offset < 0 {
        return Err(PyValueError::new_err("offset must be >= 0"));
    }
    let Some(idx) = add_cb(py, name, cb) else { return Ok(()) };
    let uw: &'static str = Box::leak(idx.to_string().into_boxed_str());
    let name: &'static str = Box::leak(name.to_string().into_boxed_str());
    let m = m.as_bytes().to_vec();
    with_load(|ctx| match kind {
        ClsKind::Tcp => ctx.tcp(name, uw, offset as usize, &m, classify),
        ClsKind::Udp => ctx.udp(name, uw, offset as usize, &m, classify),
        ClsKind::Sctp => ctx.sctp(name, uw, offset as usize, &m, classify),
    });
    Ok(())
}

#[pyfunction]
fn register_tcp_classifier(py: Python<'_>, name: &str, offset: i32, match_bytes: &Bound<'_, PyBytes>, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    register_bytes_classifier(py, ClsKind::Tcp, name, offset, match_bytes, cb)
}

#[pyfunction]
fn register_udp_classifier(py: Python<'_>, name: &str, offset: i32, match_bytes: &Bound<'_, PyBytes>, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    register_bytes_classifier(py, ClsKind::Udp, name, offset, match_bytes, cb)
}

#[pyfunction]
fn register_sctp_classifier(py: Python<'_>, name: &str, offset: i32, match_bytes: &Bound<'_, PyBytes>, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    register_bytes_classifier(py, ClsKind::Sctp, name, offset, match_bytes, cb)
}

#[pyfunction]
fn register_sctp_protocol_classifier(py: Python<'_>, name: &str, protocol: i32, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    callable(cb)?;
    if !loading() {
        warn_once(format!("classifier '{name}' registered after start up ignored"));
        return Ok(());
    }
    let Some(idx) = add_cb(py, name, cb) else { return Ok(()) };
    let uw: &'static str = Box::leak(idx.to_string().into_boxed_str());
    let name: &'static str = Box::leak(name.to_string().into_boxed_str());
    with_load(|ctx| ctx.sctp_protocol(name, uw, protocol as u32, classify));
    Ok(())
}

#[pyfunction]
fn register_port_classifier(py: Python<'_>, name: &str, port: i32, kind: i32, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    callable(cb)?;
    if !loading() {
        warn_once(format!("classifier '{name}' registered after start up ignored"));
        return Ok(());
    }
    let Some(idx) = add_cb(py, name, cb) else { return Ok(()) };
    let uw: &'static str = Box::leak(idx.to_string().into_boxed_str());
    let name: &'static str = Box::leak(name.to_string().into_boxed_str());
    with_load(|ctx| ctx.port(name, uw, port as u16, kind as u32, classify));
    Ok(())
}

fn register_save_kind(py: Python<'_>, pre: bool, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    callable(cb)?;
    if !loading() {
        warn_once("save callback registered after start up ignored".into());
        return Ok(());
    }
    if let Some(idx) = add_cb(py, if pre { ":pre_save" } else { ":save" }, cb) {
        with_reg(|reg| if pre { reg.pre_save.push(idx) } else { reg.save.push(idx) });
    }
    Ok(())
}

#[pyfunction]
fn register_pre_save(py: Python<'_>, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    register_save_kind(py, true, cb)
}

#[pyfunction]
fn register_save(py: Python<'_>, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    register_save_kind(py, false, cb)
}

#[pyfunction]
fn field_define(field: &str, def: &str) -> PyResult<i32> {
    let (field, def) = (no_nul(field)?, no_nul(def)?);
    match with_load(|ctx| ctx.fields.define_text(Some(field), def)) {
        Some(id) => Ok(id.0),
        // per-shard replay: the field was defined when the main interpreter ran this script
        None if replaying() => Ok(field::try_registry().map(|r| r.by_exp(field).0).unwrap_or(-1)),
        None => Err(PyRuntimeError::new_err("arkime.field_define() can only be called at start up.")),
    }
}

#[pyfunction]
fn field_get(field: &str) -> i32 {
    field_pos(field)
}

#[pymodule(gil_used = false)]
#[pyo3(name = "arkime")]
pub(crate) fn arkime_mod(m: &Bound<'_, PyModule>) -> PyResult<()> {
    fill_arkime(m)
}

fn fill_arkime(m: &Bound<'_, PyModule>) -> PyResult<()> {
    add_fn(m, wrap_pyfunction!(register_tcp_classifier, m)?)?;
    add_fn(m, wrap_pyfunction!(register_udp_classifier, m)?)?;
    add_fn(m, wrap_pyfunction!(register_sctp_classifier, m)?)?;
    add_fn(m, wrap_pyfunction!(register_sctp_protocol_classifier, m)?)?;
    add_fn(m, wrap_pyfunction!(register_port_classifier, m)?)?;
    add_fn(m, wrap_pyfunction!(register_save, m)?)?;
    add_fn(m, wrap_pyfunction!(register_pre_save, m)?)?;
    add_fn(m, wrap_pyfunction!(field_define, m)?)?;
    add_fn(m, wrap_pyfunction!(field_get, m)?)?;
    add_const(m, "VERSION", ARKIME_VERSION)?;
    add_const(m, "CONFIG_PREFIX", CONFIG_PREFIX)?;
    add_const(m, "API_VERSION", API_VERSION)?;
    add_const(m, "PORT_UDP_SRC", ps::PORT_UDP_SRC)?;
    add_const(m, "PORT_UDP_DST", ps::PORT_UDP_DST)?;
    add_const(m, "PORT_TCP_SRC", ps::PORT_TCP_SRC)?;
    add_const(m, "PORT_TCP_DST", ps::PORT_TCP_DST)?;
    add_const(m, "PORT_SCTP_SRC", ps::PORT_SCTP_SRC)?;
    add_const(m, "PORT_SCTP_DST", ps::PORT_SCTP_DST)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// arkime_session
// ---------------------------------------------------------------------------------------------------------

#[pyfunction]
fn register_parser(py: Python<'_>, session: u64, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    callable(cb)?;
    let ident = cb.as_ptr() as usize;
    let script = CUR_SCRIPT.with(|c| c.get());
    let obj = cb.clone().unbind();
    let _ = py;
    with_session(session, move |s| {
        let st = sess_state(s);
        if st.parsers.contains(&ident) {
            return; // arkime_parsers_register2 skips an identical (func, uw) pair
        }
        st.parsers.push(ident);
        let p = PyParser { cb: Some(obj), script, buf: None, ident };
        if !s.register_parser("python", Box::new(p)) {
            sess_state(s).parsers.retain(|&x| x != ident);
        }
    })
}

#[pyfunction]
fn register_parser_buf(session: u64, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    callable(cb)?;
    let script = CUR_SCRIPT.with(|c| c.get());
    let obj = cb.clone().unbind();
    with_session(session, move |s| {
        let p = PyParser { cb: Some(obj), script, buf: Some((new_handle(), ParserBuf::default())), ident: 0 };
        s.register_parser("python", Box::new(p));
    })
}

fn with_pb<R>(pb: u64, f: impl FnOnce(&mut ParserBuf) -> R) -> PyResult<R> {
    let p = with_ctx(|c| c.pbs.iter().rev().find(|(x, _)| *x == pb).map(|x| x.1));
    match p {
        Some(p) => Ok(f(unsafe { &mut *p })),
        None => Err(invalid_handle()),
    }
}

fn which_ok(which: i32) -> PyResult<usize> {
    if which == 0 || which == 1 { Ok(which as usize) } else { Err(PyValueError::new_err("which must be 0 or 1")) }
}

#[pyfunction]
fn parser_buf_del(pb: u64, which: i32, length: i32) -> PyResult<()> {
    let w = which_ok(which)?;
    with_pb(pb, |b| {
        b.del(w, length.max(0) as usize);
        // API 609: keep the callback's window at the start of the allocation (arkime_parser_buf_compact)
        b.compact(w);
    })
}

#[pyfunction]
fn parser_buf_skip(pb: u64, which: i32, skip: i32) -> PyResult<()> {
    let w = which_ok(which)?;
    with_pb(pb, |b| {
        b.skip(w, skip.max(0) as usize);
        b.compact(w);
    })
}

#[pyfunction]
fn add_tag(session: u64, tag: &str) -> PyResult<()> {
    let tag = no_nul(tag)?;
    with_session(session, |s| s.add_tag(tag))
}

#[pyfunction]
fn add_protocol(session: u64, protocol: &str) -> PyResult<()> {
    let p = no_nul(protocol)?;
    with_session(session, |s| s.add_protocol(p))
}

#[pyfunction]
fn has_protocol(session: u64, protocol: &str) -> PyResult<bool> {
    let p = no_nul(protocol)?;
    with_session(session, |s| s.has_protocol(p))
}

#[pyfunction]
fn add_int(session: u64, field: &Bound<'_, PyAny>, value: i32) -> PyResult<bool> {
    let pos = resolve(field)?;
    with_session(session, |s| match real_field(pos) {
        Some(id) => s.add_int(id, value),
        None => false,
    })
}

#[pyfunction]
fn add_string(session: u64, field: &Bound<'_, PyAny>, value: &str) -> PyResult<bool> {
    let pos = resolve(field)?;
    let v = no_nul(value)?;
    with_session(session, |s| match real_field(pos) {
        Some(id) => s.add_string(id, v.as_bytes()),
        None => false,
    })
}

#[pyfunction]
fn incref(session: u64) -> PyResult<()> {
    with_session(session, |s| {
        let st = sess_state(s);
        st.outstanding = st.outstanding.saturating_add(1);
    })
}

#[pyfunction]
fn decref(session: u64) -> PyResult<()> {
    let zero = with_session(session, |s| {
        let st = sess_state(s);
        if st.outstanding == 0 {
            warn_once("arkime_session.decref() without a matching incref() ignored".into());
            return false;
        }
        st.outstanding -= 1;
        st.outstanding == 0
    })?;
    if zero {
        release_held(session);
    }
    Ok(())
}

fn getter<'py>(py: Python<'py>, s: &Session, pos: i32) -> Py<PyAny> {
    let i = (FIELDS_MAX - 1 - pos) as usize;
    let int = |v: u64| if v == 0 { py.None() } else { v.into_pyobject(py).unwrap().into_any().unbind() };
    let flag = |f: usize| int(s.tcp.flag_cnt[f] as u64);
    match GETTERS[i] {
        "ip.src" => ip_str(&s.addr1).into_pyobject(py).unwrap().into_any().unbind(),
        "ip.dst" => ip_str(&s.addr2).into_pyobject(py).unwrap().into_any().unbind(),
        "port.src" => int(s.port1 as u64),
        "port.dst" => int(s.port2 as u64),
        "tcpflags.syn" => flag(tcpflag::SYN),
        "tcpflags.syn-ack" => flag(tcpflag::SYN_ACK),
        "tcpflags.ack" => flag(tcpflag::ACK),
        "tcpflags.psh" => flag(tcpflag::PSH),
        "tcpflags.rst" => flag(tcpflag::RST),
        "tcpflags.fin" => flag(tcpflag::FIN),
        "tcpflags.urg" => flag(tcpflag::URG),
        "tcpflags.ece" => flag(tcpflag::ECE),
        "tcpflags.cwr" => flag(tcpflag::CWR),
        "tcpflags.ae" => flag(tcpflag::AE),
        "tcp.synSet" => int(s.syn_set as u64),
        "packets.src" => int(s.packets[0] as u64),
        "packets.dst" => int(s.packets[1] as u64),
        "databytes.src" => int(s.databytes[0]),
        "databytes.dst" => int(s.databytes[1]),
        "communityId" => match s.ses {
            crate::packet::SesType::Other => py.None(),
            crate::packet::SesType::Icmp => crate::db::community_id_icmp(s).into_pyobject(py).unwrap().into_any().unbind(),
            _ => crate::db::community_id(s).into_pyobject(py).unwrap().into_any().unbind(),
        },
        _ => {
            // ip.dst:port / dst.ip:port
            let v =
                if s.is_v4() { format!("{}:{}", ip_str(&s.addr2), s.port2) } else { format!("{}.{}", std::net::Ipv6Addr::from(s.addr2), s.port2) };
            v.into_pyobject(py).unwrap().into_any().unbind()
        }
    }
}

fn list<'py, T: IntoPyObject<'py>>(py: Python<'py>, it: impl IntoIterator<Item = T>) -> Py<PyAny> {
    match PyList::new(py, it) {
        Ok(l) => l.into_any().unbind(),
        Err(_) => py.None(),
    }
}

fn value<'py>(py: Python<'py>, v: &FieldVal) -> Py<PyAny> {
    let o = |x: Bound<'py, PyAny>| x.unbind();
    match v {
        FieldVal::Int(i) => o(i.into_pyobject(py).unwrap().into_any()),
        FieldVal::Str(b) => o(lossy(b).into_pyobject(py).unwrap().into_any()),
        FieldVal::Float(f) => o((*f as f64).into_pyobject(py).unwrap().into_any()),
        FieldVal::Ip(a) => o(ip_str(a).into_pyobject(py).unwrap().into_any()),
        FieldVal::IntArray(a) => list(py, a.iter().map(|&x| x as u32)),
        FieldVal::StrArray(a) => list(py, a.iter().map(|x| lossy(x))),
        FieldVal::StrHash(m) => list(py, m.keys().map(|x| lossy(x))),
        FieldVal::StrGHash(m) => list(py, m.iter().map(|x| lossy(x))),
        FieldVal::IntHash(m) => list(py, m.iter().map(|&x| x as u32)),
        FieldVal::FloatArray(a) => list(py, a.iter().map(|&x| x as f64)),
        FieldVal::FloatGHash(m) => list(py, m.iter().map(|&x| f32::from_bits(x) as f64)),
        FieldVal::IpGHash(m) => list(py, m.iter().map(ip_str)),
        FieldVal::Object(_) => py.None(),
    }
}

#[pyfunction]
fn get(py: Python<'_>, session: u64, field: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let pos = resolve(field)?;
    with_session(session, |s| {
        if pos >= FIELDS_MAX - GETTERS.len() as i32 && pos < FIELDS_MAX {
            return getter(py, s, pos);
        }
        if let Some(exp) = field::try_registry().and_then(|r| r.internal_exp(pos)) {
            // a parser getter (STR_ARRAY / STR_GHASH -> list); `.cnt` internals have no getter
            return match crate::fieldops::resolve(exp) {
                Some(crate::fieldops::Target::Internal(i @ crate::fieldops::Internal::Ext(_))) => match i.strs(s) {
                    Some(v) => list(py, v.iter().map(|x| lossy(x))),
                    None => py.None(),
                },
                _ => py.None(),
            };
        }
        match real_field(pos).and_then(|id| s.field(id)) {
            Some(f) => value(py, &f.val),
            None => py.None(),
        }
    })
}

#[pyfunction]
fn set_attr(session: u64, key: &str, value: &Bound<'_, PyAny>) -> PyResult<()> {
    let v = value.clone().unbind();
    // the replaced value is dropped after the session lookup: its __del__ may call back into this module
    let old = with_session(session, |s| sess_state(s).attrs.insert(key.to_string(), v))?;
    drop(old);
    Ok(())
}

#[pyfunction]
fn get_attr(py: Python<'_>, session: u64, key: &str) -> PyResult<Py<PyAny>> {
    with_session(session, |s| match s.ext.as_ref().and_then(|b| b.downcast_ref::<PySess>()) {
        Some(st) => st.attrs.get(key).map(|v| v.clone_ref(py)).unwrap_or_else(|| py.None()),
        None => py.None(),
    })
}

#[pymodule(gil_used = false)]
#[pyo3(name = "arkime_session")]
pub(crate) fn arkime_session_mod(m: &Bound<'_, PyModule>) -> PyResult<()> {
    fill_arkime_session(m)
}

fn fill_arkime_session(m: &Bound<'_, PyModule>) -> PyResult<()> {
    add_fn(m, wrap_pyfunction!(register_parser, m)?)?;
    add_fn(m, wrap_pyfunction!(register_parser_buf, m)?)?;
    add_fn(m, wrap_pyfunction!(parser_buf_del, m)?)?;
    add_fn(m, wrap_pyfunction!(parser_buf_skip, m)?)?;
    add_fn(m, wrap_pyfunction!(add_tag, m)?)?;
    add_fn(m, wrap_pyfunction!(add_protocol, m)?)?;
    add_fn(m, wrap_pyfunction!(has_protocol, m)?)?;
    add_fn(m, wrap_pyfunction!(add_int, m)?)?;
    add_fn(m, wrap_pyfunction!(add_string, m)?)?;
    add_fn(m, wrap_pyfunction!(incref, m)?)?;
    add_fn(m, wrap_pyfunction!(decref, m)?)?;
    add_fn(m, wrap_pyfunction!(get, m)?)?;
    add_fn(m, wrap_pyfunction!(set_attr, m)?)?;
    add_fn(m, wrap_pyfunction!(get_attr, m)?)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------
// arkime_packet
// ---------------------------------------------------------------------------------------------------------

fn with_pkt<R>(h: u64, f: impl FnOnce(&mut PktCtx) -> R) -> PyResult<R> {
    with_ctx(|c| match c.pkts.iter_mut().rev().find(|x| x.handle == h) {
        Some(pc) => Ok(f(pc)),
        None => Err(invalid_handle()),
    })
}

#[pyfunction]
#[pyo3(name = "get")]
fn packet_get(py: Python<'_>, packet: u64, field: &str) -> PyResult<Py<PyAny>> {
    let v: Option<u64> = with_pkt(packet, |pc| {
        let p = unsafe { &*pc.pkt };
        let m = &p.m;
        Some(match field {
            "copied" => 0,
            "direction" => m.direction as u64,
            "etherOffset" => m.ether_offset as u64,
            "ipOffset" => m.ip_offset as u64,
            "ipProtocol" => m.ip_protocol as u64,
            "mProtocol" => m.mprotocol as u8 as u64,
            "outerEtherOffset" => m.outer_ether_offset as u64,
            "outerIpOffset" => m.outer_ip_offset as u64,
            "outerv6" => m.outerv6 as u64,
            "payloadLen" => m.payload_len as u64,
            "payloadOffset" => m.payload_offset as u64,
            "pktlen" => m.pktlen as u64,
            "readerFilePos" => p.file_pos,
            // reader-scheme.c: uint8_t slot claimed per input file, the first file is 1
            "readerPos" => ((p.file_idx as u64) + 1) & 0xff,
            "tunnel" => m.tunnel as u64,
            "v6" => m.v6 as u64,
            "vlan" => m.vlan as u64,
            "vni" => m.vni as u64,
            "wasfrag" => m.wasfrag as u64,
            "writerFileNum" | "writerFilePos" => 0,
            _ => return None,
        })
    })?;
    match v {
        Some(v) => Ok(v.into_pyobject(py)?.into_any().unbind()),
        None => {
            println!("Unknown field '{field}' in arkime_packet.get()");
            Ok(py.None())
        }
    }
}

#[pyfunction]
#[pyo3(name = "set")]
fn packet_set(packet: u64, field: &str, value: i64) -> PyResult<()> {
    let v = value as u32; // "I" format: unsigned int without overflow checking
    let ok = with_pkt(packet, |pc| {
        let m = &mut unsafe { &mut *pc.pkt }.m;
        match field {
            "etherOffset" => m.ether_offset = v as u16,
            "mProtocol" => m.mprotocol = if v == 0 { MProto::None } else { MPROTO_ALL.get(v as usize - 1).copied().unwrap_or(m.mprotocol) },
            "outerEtherOffset" => m.outer_ether_offset = v as u16,
            "outerIpOffset" => m.outer_ip_offset = v as u16,
            "outerv6" => m.outerv6 = v != 0,
            "payloadLen" => m.payload_len = v as u16,
            "payloadOffset" => m.payload_offset = v as u16,
            "tunnel" => m.tunnel = v as u8,
            "v6" => m.v6 = v != 0,
            "vlan" => m.vlan = v as u16,
            "vni" => m.vni = v,
            _ => return false,
        }
        true
    })?;
    if !ok {
        println!("Unknown field '{field}' in arkime_packet.set()");
    }
    Ok(())
}

fn set_packet_cb(py: Python<'_>, is_ip: bool, t: i32, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    callable(cb)?;
    if is_ip && !(0..256).contains(&t) {
        return Err(PyValueError::new_err(format!("type value too large {t}")));
    }
    if !loading() {
        warn_once("packet callback registered after start up ignored".into());
        return Ok(());
    }
    let t = t as u16;
    if let Some(idx) = add_cb(py, if is_ip { ":ip_cb" } else { ":ethernet_cb" }, cb) {
        let replaced = with_reg(|reg| {
            let map = if is_ip { &mut reg.ip } else { &mut reg.ether };
            map.insert(t, idx).is_some()
        });
        if replaced && !replaying() {
            println!("redefining existing callback type {t}");
        }
    }
    Ok(())
}

#[pyfunction]
fn set_ethernet_cb(py: Python<'_>, r#type: i32, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    set_packet_cb(py, false, r#type, cb)
}

#[pyfunction]
fn set_ip_cb(py: Python<'_>, r#type: i32, cb: &Bound<'_, PyAny>) -> PyResult<()> {
    set_packet_cb(py, true, r#type, cb)
}

fn run_cb(batch: u64, packet: u64, data: &Bound<'_, PyAny>, t: i32, is_ip: bool) -> PyResult<i64> {
    let buf = pyo3::buffer::PyBuffer::<u8>::get(data)?;
    let (ptr, len) = (buf.buf_ptr() as usize, buf.len_bytes());
    let (dec, pkt, off) = with_pkt(packet, |pc| {
        if pc.batch != batch {
            return None;
        }
        pc.regions.iter().rev().find(|r| ptr >= r.0 && ptr + len <= r.0 + r.1).map(|r| (pc.dec, pc.pkt, r.2 + (ptr - r.0)))
    })?
    .ok_or_else(|| PyValueError::new_err("packetBytes must be (a slice of) the memoryview passed to the packet callback"))?;
    drop(buf);
    let (dec, pkt) = unsafe { (&mut *dec, &mut *pkt) };
    let rc = if is_ip { dec.run_ip_cb(pkt, off, len as i32, t as u16) } else { dec.run_ethernet_cb(pkt, off, len as i32, t as u16) };
    Ok(rc as i64)
}

#[pyfunction]
fn run_ethernet_cb(batch: u64, packet: u64, data: &Bound<'_, PyAny>, r#type: i32, _description: &str) -> PyResult<i64> {
    run_cb(batch, packet, data, r#type, false)
}

#[pyfunction]
fn run_ip_cb(batch: u64, packet: u64, data: &Bound<'_, PyAny>, r#type: i32, _description: &str) -> PyResult<i64> {
    run_cb(batch, packet, data, r#type, true)
}

#[pymodule(gil_used = false)]
#[pyo3(name = "arkime_packet")]
pub(crate) fn arkime_packet_mod(m: &Bound<'_, PyModule>) -> PyResult<()> {
    fill_arkime_packet(m)
}

fn fill_arkime_packet(m: &Bound<'_, PyModule>) -> PyResult<()> {
    add_fn(m, wrap_pyfunction!(packet_get, m)?)?;
    add_fn(m, wrap_pyfunction!(packet_set, m)?)?;
    add_fn(m, wrap_pyfunction!(run_ethernet_cb, m)?)?;
    add_fn(m, wrap_pyfunction!(run_ip_cb, m)?)?;
    add_fn(m, wrap_pyfunction!(set_ethernet_cb, m)?)?;
    add_fn(m, wrap_pyfunction!(set_ip_cb, m)?)?;
    add_const(m, "DO_PROCESS", 0)?;
    add_const(m, "CORRUPT", 3)?;
    add_const(m, "UNKNOWN_ETHER", 4)?;
    add_const(m, "UNKNOWN_IP", 5)?;
    add_const(m, "DONT_PROCESS", 7)?;
    add_const(m, "DONT_PROCESS_OR_FREE", 8)?;
    Ok(())
}

// Module attributes are set with plain setattr: pyo3's `add`/`add_function` also maintain `__all__` through
// an interned string cached process-wide, which must not leak into another (sub-)interpreter.
fn add_fn(m: &Bound<'_, PyModule>, f: Bound<'_, pyo3::types::PyCFunction>) -> PyResult<()> {
    let name: String = f.getattr("__name__")?.extract()?;
    m.setattr(name.as_str(), f)
}

fn add_const<'py, T: IntoPyObject<'py>>(m: &Bound<'py, PyModule>, name: &str, v: T) -> PyResult<()> {
    m.setattr(name, v)
}

/// Create the three modules in the current (sub-)interpreter and put them into `sys.modules` (Arkime's
/// `arkime_python_thread_init`); pyo3's `#[pymodule]` init refuses sub-interpreters.
pub(crate) fn install_modules(py: Python<'_>) -> PyResult<()> {
    let modules = py.import("sys")?.getattr("modules")?;
    type Fill = fn(&Bound<'_, PyModule>) -> PyResult<()>;
    for (name, fill) in [("arkime", fill_arkime as Fill), ("arkime_session", fill_arkime_session), ("arkime_packet", fill_arkime_packet)] {
        let m = PyModule::new(py, name)?;
        fill(&m)?;
        modules.set_item(name, m)?;
    }
    Ok(())
}
