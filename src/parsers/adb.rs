//! Android Debug Bridge (parsers/adb.c): transport messages, client-server (port 5037) requests,
//! file sync, shell v2 and port forwarding details.

use std::sync::OnceLock;

use super::util::bsb::Bsb;
use super::{classify_tcp, ParserBuf, ParserInit, Parser, ParserRc, PORT_TCP};
use crate::field::{flags, FieldId, FieldType};
use crate::session::Session;

const A_SYNC: u32 = 0x434e5953;
const A_CNXN: u32 = 0x4e584e43;
const A_OPEN: u32 = 0x4e45504f;
const A_OKAY: u32 = 0x59414b4f;
const A_CLSE: u32 = 0x45534c43;
const A_WRTE: u32 = 0x45545257;
const A_AUTH: u32 = 0x48545541;
const A_STLS: u32 = 0x534c5453;

const SYNC_STAT: u32 = 0x54415453;
const SYNC_LIST: u32 = 0x5453494c;
const SYNC_SEND: u32 = 0x444e4553;
const SYNC_RECV: u32 = 0x56434552;
const SYNC_DATA: u32 = 0x41544144;
const SYNC_DONE: u32 = 0x454e4f44;
const SYNC_OKAY: u32 = 0x59414b4f;
const SYNC_FAIL: u32 = 0x4c494146;
const SYNC_DENT: u32 = 0x544e4544;
const SYNC_QUIT: u32 = 0x54495551;

struct F {
    version: FieldId,
    serial: FieldId,
    system_type: FieldId,
    command: FieldId,
    service: FieldId,
    max_payload: FieldId,
    auth_type: FieldId,
    stream_id: FieldId,
    sync_operation: FieldId,
    sync_path: FieldId,
    shell_exit_code: FieldId,
    forward_local: FieldId,
    forward_remote: FieldId,
    forward_direction: FieldId,
}

static FIELDS: OnceLock<F> = OnceLock::new();

fn f() -> &'static F {
    FIELDS.get().unwrap()
}

/// memcpy of at most `max` bytes into a C buffer, read back as a NUL-terminated string.
fn cstr(d: &[u8], max: usize) -> &[u8] {
    let d = &d[..d.len().min(max)];
    match memchr::memchr(0, d) {
        Some(i) => &d[..i],
        None => d,
    }
}

fn command_to_string(cmd: u32) -> &'static str {
    match cmd {
        A_SYNC => "sync",
        A_CNXN => "cnxn",
        A_OPEN => "open",
        A_OKAY => "okay",
        A_CLSE => "clse",
        A_WRTE => "wrte",
        A_AUTH => "auth",
        A_STLS => "stls",
        _ => "unknown",
    }
}

fn sync_id_to_string(id: u32) -> Option<&'static str> {
    Some(match id {
        SYNC_STAT => "STAT",
        SYNC_LIST => "LIST",
        SYNC_SEND => "SEND",
        SYNC_RECV => "RECV",
        SYNC_DATA => "DATA",
        SYNC_DONE => "DONE",
        SYNC_OKAY => "OKAY",
        SYNC_FAIL => "FAIL",
        SYNC_DENT => "DENT",
        SYNC_QUIT => "QUIT",
        _ => return None,
    })
}

fn parse_sync_payload(s: &mut Session, data: &[u8]) {
    if data.len() < 8 {
        return;
    }
    let mut b = Bsb::new(data);
    while b.remaining() >= 8 {
        let id = b.lu32().unwrap_or(0);
        let arg = b.lu32().unwrap_or(0);
        if b.is_error() {
            break;
        }
        if let Some(op) = sync_id_to_string(id) {
            s.add_str(f().sync_operation, op);
        }
        if matches!(id, SYNC_SEND | SYNC_RECV | SYNC_STAT | SYNC_LIST) && arg > 0 {
            if (b.remaining() as u64) < arg as u64 {
                break;
            }
            if arg < 4096 {
                let p = cstr(b.work(), (arg as usize).min(1023));
                let p = match memchr::memchr(b',', p) {
                    Some(i) => &p[..i],
                    None => p,
                };
                s.add_string(f().sync_path, p);
            }
            b.skip(arg as i64);
        } else if id == SYNC_DATA && arg > 0 {
            if b.remaining() as u64 >= arg as u64 {
                b.skip(arg as i64);
            } else {
                break;
            }
        } else if id == SYNC_FAIL && arg > 0 && arg < 256 {
            let n = (arg as usize).min(b.remaining());
            b.skip(n as i64);
        }
    }
}

fn parse_shell_v2_payload(s: &mut Session, data: &[u8]) {
    let mut b = Bsb::new(data);
    while b.remaining() >= 5 {
        let id = b.u8().unwrap_or(0);
        let pkt_len = b.lu32().unwrap_or(0);
        if pkt_len as u64 > b.remaining() as u64 {
            break;
        }
        if id == 3 && pkt_len >= 1 {
            let code = b.u8().unwrap_or(0);
            s.add_str(f().shell_exit_code, &code.to_string());
            if pkt_len > 1 {
                b.skip(pkt_len as i64 - 1);
            }
        } else {
            b.skip(pkt_len as i64);
        }
    }
}

fn parse_forward_service(s: &mut Session, service: &[u8]) {
    let endpoints = if let Some(e) = service.strip_prefix(b"reverse:forward:") {
        s.add_str(f().forward_direction, "reverse");
        e
    } else if let Some(e) = service.strip_prefix(b"forward:") {
        s.add_str(f().forward_direction, "forward");
        e
    } else if service.starts_with(b"reverse:") {
        s.add_str(f().forward_direction, "reverse");
        return;
    } else {
        return;
    };
    let buf = &endpoints[..endpoints.len().min(511)];
    if let Some(i) = memchr::memchr(b';', buf) {
        s.add_string(f().forward_local, &buf[..i]);
        s.add_string(f().forward_remote, &buf[i + 1..]);
    }
}

/// 24-byte message header: (command, arg0, arg1, data_length, magic).
fn header(d: &[u8]) -> (u32, u32, u32, u32, u32) {
    let w = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
    (w(0), w(4), w(8), w(12), w(20))
}

fn parse_connect(s: &mut Session, msg: &[u8]) {
    if msg.len() < 24 {
        return;
    }
    let (command, arg0, arg1, data_length, magic) = header(msg);
    if magic != command ^ 0xffff_ffff || command != A_CNXN {
        return;
    }
    s.add_str(f().version, &format!("0x{arg0:08x}"));
    s.add_str(f().max_payload, &arg1.to_string());
    let rest = &msg[24..];
    if data_length > 0 && rest.len() as u64 >= data_length as u64 {
        let banner = cstr(rest, (data_length as usize).min(1023));
        if let Some(c1) = memchr::memchr(b':', banner) {
            s.add_string_lower(f().system_type, &banner[..c1]);
            let after = &banner[c1 + 1..];
            if let Some(c2) = memchr::memchr(b':', after)
                && c2 > 0
            {
                s.add_string(f().serial, &after[..c2]);
            }
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Adb {
    pb: ParserBuf,
    tls: [bool; 2],
    tls_handshake_done: bool,
    is_client_server: [bool; 2],
    expected_len: [u32; 2],
    sync_mode: [bool; 2],
    shell_v2: [bool; 2],
    local_stream_id: [u32; 2],
}

impl Adb {
    fn new() -> Adb {
        Adb {
            pb: ParserBuf::default(),
            tls: [false; 2],
            tls_handshake_done: false,
            is_client_server: [false; 2],
            expected_len: [0; 2],
            sync_mode: [false; 2],
            shell_v2: [false; 2],
            local_stream_id: [0; 2],
        }
    }

    fn parse_open(&mut self, s: &mut Session, msg: &[u8], which: usize) {
        if msg.len() < 24 {
            return;
        }
        let (command, arg0, _arg1, data_length, magic) = header(msg);
        if magic != command ^ 0xffff_ffff || command != A_OPEN {
            return;
        }
        self.local_stream_id[which] = arg0;
        s.add_str(f().stream_id, &arg0.to_string());
        let rest = &msg[24..];
        if data_length == 0 || (rest.len() as u64) < data_length as u64 {
            return;
        }
        let svc = cstr(rest, (data_length as usize).min(511));
        if svc.starts_with(b"sync:") {
            self.sync_mode[which] = true;
            s.add_tag("adb:sync");
        }
        if (svc.starts_with(b"shell,v2") || svc.starts_with(b"shell,V2")) && matches!(svc.get(8), Some(b':') | Some(b',')) {
            self.shell_v2[which] = true;
            s.add_tag("adb:shell-v2");
        }
        if svc.starts_with(b"forward:") || svc.starts_with(b"reverse:") {
            parse_forward_service(s, svc);
        }
        match svc.iter().position(|&c| c == b':' || c == b',') {
            Some(i) if i > 0 => s.add_string_lower(f().service, &svc[..i.min(63)]),
            _ => s.add_string_lower(f().service, svc),
        };
    }

    fn parse_client_server(&mut self, s: &mut Session, data: &[u8], which: usize) {
        self.pb.add(which, data);
        while self.pb.len(which) >= 4 {
            if self.expected_len[which] == 0 {
                let h = &self.pb.data(which)[..4];
                if !h.iter().all(|c| c.is_ascii_hexdigit()) {
                    self.is_client_server[which] = false;
                    return;
                }
                let v = u32::from_str_radix(std::str::from_utf8(h).unwrap_or("0"), 16).unwrap_or(0);
                self.expected_len[which] = v;
                if v > 4096 {
                    self.pb.buf[which].clear();
                    self.expected_len[which] = 0;
                    return;
                }
            }
            let need = 4 + self.expected_len[which] as usize;
            if self.pb.len(which) < need {
                return;
            }
            let svc = cstr(&self.pb.data(which)[4..need], 511).to_vec();
            if svc.starts_with(b"forward:")
                || svc.starts_with(b"reverse:")
                || svc.starts_with(b"host:forward:")
                || svc.starts_with(b"host:reverse:")
            {
                let start = super::memstr(&svc, b"forward:").or_else(|| super::memstr(&svc, b"reverse:"));
                if let Some(i) = start {
                    parse_forward_service(s, &svc[i..]);
                }
            }
            match memchr::memchr(b':', &svc) {
                Some(i) if i > 0 => s.add_string_lower(f().service, &svc[..i.min(63)]),
                _ => s.add_string_lower(f().service, &svc),
            };
            self.pb.del(which, need);
            self.expected_len[which] = 0;
        }
    }
}

impl Parser for Adb {
    fn parse(&mut self, s: &mut Session, data: &[u8], which: usize) -> ParserRc {
        if self.tls_handshake_done {
            classify_tcp(s, data, which);
            return ParserRc::Unregister;
        }
        if !self.is_client_server[which]
            && self.pb.is_empty(which)
            && data.len() >= 4
            && data[..4].iter().all(|c| c.is_ascii_hexdigit())
        {
            self.is_client_server[which] = true;
        }
        if self.is_client_server[which] {
            self.parse_client_server(s, data, which);
            return ParserRc::Continue;
        }
        self.pb.add(which, data);
        while self.pb.len(which) >= 24 {
            let (command, arg0, arg1, data_length, magic) = header(self.pb.data(which));
            if magic != command ^ 0xffff_ffff {
                self.pb.buf[which].clear();
                return ParserRc::Continue;
            }
            if data_length as u64 > self.pb.buf_max as u64 - 24 {
                self.pb.buf[which].clear();
                return ParserRc::Continue;
            }
            let total = 24 + data_length as usize;
            if self.pb.len(which) < total {
                return ParserRc::Continue;
            }
            s.add_string_lower(f().command, command_to_string(command).as_bytes());
            match command {
                A_CNXN => parse_connect(s, &self.pb.data(which)[..total]),
                A_OPEN => {
                    let msg = self.pb.data(which)[..total].to_vec();
                    self.parse_open(s, &msg, which);
                }
                A_AUTH => {
                    let t = match arg0 {
                        1 => "token",
                        2 => "signature",
                        3 => "rsapublickey",
                        _ => "unknown",
                    };
                    s.add_string_lower(f().auth_type, t.as_bytes());
                }
                A_STLS => {
                    self.tls[which] = true;
                    s.add_tag("adb:tls");
                    if self.tls[0] && self.tls[1] {
                        self.tls_handshake_done = true;
                        s.add_tag("adb:tls-encrypted");
                    }
                }
                A_OKAY => {
                    s.add_str(f().stream_id, &format!("{arg0}-{arg1}"));
                }
                A_WRTE => {
                    if data_length > 0 {
                        let payload = &self.pb.data(which)[24..total];
                        if self.sync_mode[0] || self.sync_mode[1] {
                            parse_sync_payload(s, payload);
                        }
                        if self.shell_v2[0] || self.shell_v2[1] {
                            parse_shell_v2_payload(s, payload);
                        }
                    }
                }
                _ => {}
            }
            self.pb.del(which, total);
        }
        ParserRc::Continue
    }
}

fn classify_client_server(s: &mut Session, d: &[u8], which: usize, _uw: &'static str) {
    if s.has_protocol("adb") || d.len() < 4 || !d[..4].iter().all(|c| c.is_ascii_hexdigit()) {
        return;
    }
    let v = u32::from_str_radix(std::str::from_utf8(&d[..4]).unwrap_or("0"), 16).unwrap_or(0);
    if v == 0 || v > 4096 {
        return;
    }
    s.add_protocol("adb");
    let mut a = Adb::new();
    a.is_client_server[which & 1] = true;
    s.register_parser("adb", Box::new(a));
}

fn classify(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("adb") || d.len() < 24 {
        return;
    }
    let (command, _, _, _, magic) = header(d);
    if magic != command ^ 0xffff_ffff {
        return;
    }
    if !matches!(command, A_SYNC | A_CNXN | A_OPEN | A_OKAY | A_CLSE | A_WRTE | A_AUTH | A_STLS) {
        return;
    }
    s.add_protocol("adb");
    s.register_parser("adb", Box::new(Adb::new()));
}

pub fn init(c: &mut ParserInit) {
    crate::spill::register_parser::<Adb>();
    c.port("adb", "", 5037, PORT_TCP, classify_client_server);
    c.port("adb", "", 5555, PORT_TCP, classify);
    c.tcp("adb", "", 0, b"\x43\x4e\x58\x4e", classify);
    c.tcp("adb", "", 0, b"\x41\x55\x54\x48", classify);
    let r = &mut *c.fields;
    let (t, fl) = (FieldType::StrHash, flags::CNT);
    let mut d = |kind: &str, exp: &str, friendly: &str, help: &str| r.define("adb", kind, exp, friendly, exp, help, t, fl);
    let version = d("termfield", "adb.version", "Version", "ADB Protocol Version");
    let serial = d("lotermfield", "adb.serial", "Serial", "ADB Device Serial Number");
    let system_type = d("lotermfield", "adb.systemtype", "System Type", "ADB System Type (device, host, bootloader, etc.)");
    let command = d("lotermfield", "adb.command", "Command", "ADB Command Type");
    let service = d("lotermfield", "adb.service", "Service", "ADB Service Name");
    let max_payload = d("termfield", "adb.maxpayload", "Max Payload", "ADB Maximum Payload Size");
    let auth_type = d("lotermfield", "adb.authtype", "Auth Type", "ADB Authentication Type");
    let stream_id = d("termfield", "adb.streamid", "Stream ID", "ADB Stream Identifier");
    let sync_operation =
        d("lotermfield", "adb.sync.operation", "Sync Operation", "ADB File Sync Operation (SEND, RECV, LIST, STAT)");
    let sync_path = d("lotermfield", "adb.sync.path", "Sync Path", "ADB File Sync Path");
    let shell_exit_code = d("termfield", "adb.shell.exitcode", "Shell Exit Code", "ADB Shell Command Exit Code");
    let forward_local = d("lotermfield", "adb.forward.local", "Forward Local", "ADB Port Forward Local Endpoint");
    let forward_remote = d("lotermfield", "adb.forward.remote", "Forward Remote", "ADB Port Forward Remote Endpoint");
    let forward_direction =
        d("lotermfield", "adb.forward.direction", "Forward Direction", "ADB Port Forward Direction (forward or reverse)");
    let _ = FIELDS.set(F {
        version,
        serial,
        system_type,
        command,
        service,
        max_payload,
        auth_type,
        stream_id,
        sync_operation,
        sync_path,
        shell_exit_code,
        forward_local,
        forward_remote,
        forward_direction,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::util::testkit::*;

    fn msg(cmd: u32, a0: u32, a1: u32, payload: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        for v in [cmd, a0, a1, payload.len() as u32, 0, cmd ^ 0xffff_ffff] {
            m.extend_from_slice(&v.to_le_bytes());
        }
        m.extend_from_slice(payload);
        m
    }

    #[test]
    fn transport() {
        let mut s = session_with(6, 40000, 5555);
        let c = msg(A_CNXN, 0x0100_0001, 256 * 1024, b"device:ABC123:ro.product.name=x;");
        classify(&mut s, &c, 0, "");
        s.process_data(&c, 0);
        s.process_data(&msg(A_OPEN, 7, 0, b"sync:\0"), 0);
        let mut sync = Vec::new();
        sync.extend_from_slice(&SYNC_SEND.to_le_bytes());
        sync.extend_from_slice(&15u32.to_le_bytes());
        sync.extend_from_slice(b"/sdcard/a,33206");
        s.process_data(&msg(A_WRTE, 7, 1, &sync), 0);
        s.process_data(&msg(A_OPEN, 8, 0, b"forward:tcp:1;tcp:2\0"), 0);
        assert_eq!(strs(&s, "adb.version"), vec!["0x01000001"]);
        assert_eq!(strs(&s, "adb.maxpayload"), vec!["262144"]);
        assert_eq!(strs(&s, "adb.systemtype"), vec!["device"]);
        assert_eq!(strs(&s, "adb.serial"), vec!["ABC123"]);
        assert_eq!(strs(&s, "adb.service"), vec!["sync", "forward"]);
        assert_eq!(strs(&s, "adb.sync.operation"), vec!["SEND"]);
        assert_eq!(strs(&s, "adb.sync.path"), vec!["/sdcard/a"]);
        assert_eq!(strs(&s, "adb.forward.local"), vec!["tcp:1"]);
        assert_eq!(strs(&s, "adb.forward.remote"), vec!["tcp:2"]);
        assert_eq!(strs(&s, "adb.streamid"), vec!["7", "8"]);
    }

    #[test]
    fn client_server() {
        let mut s = session_with(6, 40000, 5037);
        let d = b"000chost:version";
        classify_client_server(&mut s, d, 0, "");
        s.process_data(d, 0);
        assert_eq!(strs(&s, "adb.service"), vec!["host"]);
    }

    #[test]
    fn corpus() {
        assert_pcap("adb_synthetic", &["\"adb\"", "\"service\""]);
    }

    #[test]
    fn robustness() {
        let c = msg(A_CNXN, 0x0100_0001, 4096, b"host::features=shell_v2");
        fuzz_classifier_seed(&c, || session_with(6, 40000, 5555), classify);
        fuzz_classifier_seed(b"0010host:forward:a;b", || session_with(6, 40000, 5037), classify_client_server);
    }
}
