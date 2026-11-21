//! Port of parsers/misc.c: one-pattern protocol identifiers.

use super::{g_strstr_len, memstr, ParserInit, PORT_TCP_DST, PORT_UDP, PORT_UDP_DST};
use crate::field::{self, FieldId};
use crate::session::Session;

fn user_field() -> FieldId {
    field::registry().user
}

fn gh0st(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < 15 {
        return;
    }
    if d[13] == 0x78
        && d[14] == 0x9c
        && ((d[8] == 0 && d[7] == 0 && (((d[6] as usize) << 8) | d[5] as usize) == len)
            || (d[5] == 0 && d[6] == 0 && (((d[7] as usize) << 8) | d[8] as usize) == len))
    {
        s.add_protocol("gh0st");
    }
    if d[7] == 0 && d[8] == 0 && d[11] == 0 && d[12] == 0 && d[13] == 0x78 && d[14] == 0x9c {
        s.add_protocol("gh0st");
    }
}

fn other220(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if g_strstr_len(d, b"LMTP").is_some() {
        s.add_protocol("lmtp");
    }
}

fn vnc(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() >= 12 && d[7] == b'.' && d[11] == 0xa {
        s.add_protocol("vnc");
    }
}

fn jabber(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() > 5 && g_strstr_len(&d[5..], b"jabber").is_some() {
        s.add_protocol("jabber");
    }
}

fn c_isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn user(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len <= 5 || memstr(d, b"\nNICK ").is_some() || memstr(d, b" +iw ").is_some() {
        return;
    }
    let mut i = 5;
    while i < len {
        if c_isspace(d[i]) {
            break;
        }
        i += 1;
    }
    s.add_string_lower(user_field(), &d[5..i]);
}

fn add_proto(s: &mut Session, _d: &[u8], _w: usize, uw: &'static str) {
    s.add_protocol(uw);
}

fn syslog(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    for &c in d.iter().skip(2) {
        if c == b'>' {
            s.add_protocol("syslog");
            return;
        }
        if !c.is_ascii_digit() {
            return;
        }
    }
}

fn flap(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < 6 {
        return;
    }
    let flen = 6 + (((d[4] as usize) << 8) | d[5] as usize);
    if len < flen {
        return;
    }
    if len == flen || d[flen] == b'*' {
        s.add_protocol("flap");
    }
}

fn tacacs(s: &mut Session, _d: &[u8], _w: usize, _uw: &'static str) {
    if s.port1 == 49 || s.port2 == 49 {
        s.add_protocol("tacacs");
    }
}

fn dropbox(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if !d.is_empty() && memstr(&d[1..], b"host_int").is_some() {
        s.add_protocol("dropbox-lan-sync");
    }
}

fn kafka(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < 10 || d[4] != 0 || d[5] > 6 || d[7] != 0 {
        return;
    }
    let flen = 4 + (((d[2] as usize) << 8) | d[3] as usize);
    if len != flen {
        return;
    }
    s.add_protocol("kafka");
}

fn thrift(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() > 20 && d[4] == 0x80 && d[5] == 0x01 && d[6] == 0 {
        s.add_protocol("thrift");
    }
}

fn rip(s: &mut Session, _d: &[u8], _w: usize, _uw: &'static str) {
    if s.port2 != 520 && s.port1 != 520 {
        return;
    }
    s.add_protocol("rip");
}

fn aruba_papi(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 20 || d[0] != 0x49 || d[1] != 0x72 {
        return;
    }
    s.add_protocol("aruba-papi");
}

fn sccp(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len > 20 && len >= d[0] as usize + 8 && d[1..8] == [0u8; 7] {
        s.add_protocol("sccp");
    }
}

fn wudo(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 15 {
        return;
    }
    if d[..4] == [0, 0, 0, 0] || &d[..15] == b"\x0eSwarm protocol" {
        s.add_protocol("wudo");
    }
}

fn hdfs(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 10 || d[5] != 0xa {
        return;
    }
    s.add_protocol("hdfs");
}

fn hsrp(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.port1 != s.port2 || d.len() < 3 {
        return;
    }
    if d[0] == 0 && d[1] == 3 {
        s.add_protocol("hsrp");
    } else if d[0] == 1 && d[1] == 40 && d[2] == 2 {
        s.add_protocol("hsrpv2");
    }
}

fn safet(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 24 || d[2] as usize != d.len() {
        return;
    }
    s.add_protocol("safet");
}

fn telnet(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 3 || d[0] != 0xff || d[1] < 0xfa {
        return;
    }
    s.add_protocol("telnet");
}

fn omron_udp(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 12 || d[1] != 0 {
        return;
    }
    s.add_protocol("omron-fins");
}

fn omron_tcp(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 16 || &d[..4] != b"FINS" {
        return;
    }
    s.add_protocol("omron-fins");
}

fn netflow(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < 24 {
        return;
    }
    let count = ((d[2] as usize) << 8) | d[3] as usize;
    let systime = u32::from_be_bytes([d[8], d[9], d[10], d[11]]);
    if count == 0 || count > 200 || count * 16 > len || systime < 1_000_000_000 {
        return;
    }
    s.add_protocol("netflow");
}

fn ipfix(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < 16 {
        return;
    }
    let ml = ((d[2] as usize) << 8) | d[3] as usize;
    if ml != len || ml < 16 {
        return;
    }
    if u32::from_be_bytes([d[4], d[5], d[6], d[7]]) < 1_000_000_000 {
        return;
    }
    s.add_protocol("ipfix");
}

fn sflow(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    let len = d.len();
    if len < 28 {
        return;
    }
    if d[4] != 0 || d[5] != 0 || d[6] != 0 || (d[7] != 1 && d[7] != 2) {
        return;
    }
    if d[7] == 2 && len < 40 {
        return;
    }
    s.add_protocol("sflow");
}

fn ident(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if g_strstr_len(d, b"USERID").is_some() || g_strstr_len(d, b"ERROR").is_some() {
        s.add_protocol("ident");
    }
}

fn plex_gdm_response(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("plex-gdm") {
        return;
    }
    if memstr(d, b"plex/media-").is_some() {
        s.add_protocol("plex-gdm");
    }
}

fn samsung_smartview(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("samsung-smartview") {
        return;
    }
    if s.addr2_v4() != [224, 0, 0, 7] {
        return;
    }
    if memstr(d, b"uuid:").is_none() {
        return;
    }
    s.add_protocol("samsung-smartview");
}

fn wireguard(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if d.len() < 4 || d[1] != 0 || d[2] != 0 || d[3] != 0 {
        return;
    }
    if d[0] == 1 && d.len() != 148 {
        return;
    }
    if d[0] == 2 && d.len() != 92 {
        return;
    }
    s.add_protocol("wireguard");
}

fn nbds(s: &mut Session, d: &[u8], _w: usize, _uw: &'static str) {
    if s.has_protocol("nbds") {
        return;
    }
    if d.len() < 14 || d[0] < 0x10 || d[0] > 0x12 {
        return;
    }
    s.add_protocol("nbds");
    if memstr(d, b"\xffSMB").is_some() || memstr(d, b"\xfeSMB").is_some() {
        s.add_protocol("smb");
    }
}

pub fn init(c: &mut ParserInit) {
    let st = |c: &mut ParserInit, n: &'static str, b: &[u8]| c.tcp(n, n, 0, b, add_proto);
    let su = |c: &mut ParserInit, n: &'static str, b: &[u8]| c.udp(n, n, 0, b, add_proto);

    st(c, "bittorrent", b"\x13BitTorrent protocol");
    st(c, "bittorrent", b"BSYNC\x00");
    su(c, "bittorrent", b"d1:a");
    su(c, "bittorrent", b"d1:r");
    su(c, "bittorrent", b"d1:q");
    st(c, "bitcoin", b"\xf9\xbe\xb4\xd9");
    st(c, "bitcoin", b"\xf9\xbe\xb4\xfe");
    c.tcp("gh0st", "gh0st", 13, b"\x78", gh0st);
    c.tcp("other220", "other220", 0, b"220 ", other220);
    c.tcp("other220", "other220", 0, b"220-", other220);
    c.tcp("vnc", "vnc", 0, b"RFB 0", vnc);
    st(c, "redis", b"+PONG");
    st(c, "redis", b"\x2a\x31\x0d\x0a\x24");
    st(c, "redis", b"\x2a\x32\x0d\x0a\x24");
    st(c, "redis", b"\x2a\x33\x0d\x0a\x24");
    st(c, "redis", b"\x2a\x34\x0d\x0a\x24");
    st(c, "redis", b"\x2a\x35\x0d\x0a\x24");
    st(c, "redis", b"-NOAUTH ");
    c.tcp("mongo", "mongo", 8, b"\x00\x00\x00\x00\xd4\x07\x00\x00", add_proto);
    c.tcp("mongo", "mongo", 8, b"\xff\xff\xff\xff\xd4\x07\x00\x00", add_proto);
    c.tcp("jabber", "jabber", 0, b"<?xml", jabber);
    c.tcp("user", "user", 0, b"USER ", user);
    st(c, "thrift", b"\x80\x01\x00\x01\x00\x00\x00");
    c.tcp("thrift", "thrift", 0, b"\x00\x00", thrift);
    st(c, "aerospike", b"\x02\x01\x00\x00\x00\x00\x00\x4e\x6e\x6f\x64\x65");
    st(c, "aerospike", b"\x02\x01\x00\x00\x00\x00\x00\x23\x6e\x6f\x64\x65");
    st(c, "cassandra", b"\x00\x00\x00\x25\x80\x01\x00\x01\x00\x00\x00\x0c\x73\x65\x74\x5f");
    st(c, "cassandra", b"\x00\x00\x00\x1d\x80\x01\x00\x01\x00\x00\x00\x10\x64\x65\x73\x63");
    su(c, "bjnp", b"BJNP");
    for d in b'1'..=b'9' {
        let m = [b'<', d];
        c.both("syslog", "", 0, &m, syslog);
    }
    c.tcp("flap", "flap", 0, b"\x2a\x01", flap);
    st(c, "nsclient", b"NSClient");
    st(c, "nsclient", b"None&");
    su(c, "bsdp", b"SEARCH BSDP/");
    su(c, "bsdp", b"NOTIFY BSDP/");
    su(c, "sddp", b"NOTIFY ALIVE SDDP/");
    su(c, "plex-gdm", b"UPDATE * ");
    su(c, "plex-gdm", b"VUPDATE * ");
    c.udp("plex-gdm", "", 0, b"HTTP/1.", plex_gdm_response);
    c.udp("samsung-smartview", "", 0, b"{\"data\":", samsung_smartview);
    st(c, "whatsapp", b"ED\x00\x01");
    su(c, "ubiquiti-ubnt", b"\"3DU");
    c.port("nbds", "", 138, PORT_UDP, nbds);
    st(c, "zabbix", b"ZBXD\x01");
    st(c, "rmi", b"\x4a\x52\x4d\x49\x00\x02\x4b");
    for m in [b"\xc0\x01\x01", b"\xc0\x01\x02", b"\xc0\x02\x01", b"\xc0\x03\x01", b"\xc0\x03\x02", b"\xc1\x01\x01", b"\xc1\x01\x02"] {
        c.both("tacacs", "", 0, m, tacacs);
    }
    st(c, "flash-policy", b"<policy-file-request/>");
    c.port("dropbox-lan-sync", "", 17500, PORT_UDP, dropbox);
    c.tcp("kafka", "kafka", 0, b"\x00\x00", kafka);
    su(c, "steam-friends", b"VS01");
    su(c, "valve-a2s", b"\xff\xff\xff\xff\x54\x53\x6f\x75");
    st(c, "steam-ihscp", b"\xa4\x00\x00\x00\x56\x54\x30\x31");
    st(c, "honeywell-tcc", b"\x43\x42\x4b\x50\x50\x52\x05\x50");
    st(c, "pjl", b"\x1b\x25\x2d\x31\x32\x33\x34\x35");
    st(c, "pjl", b"\x40\x50\x4a\x4c\x20");
    for m in [b"\x01\x01\x00\x00", b"\x01\x02\x00\x00", b"\x02\x01\x00\x00", b"\x02\x02\x00\x00"] {
        c.udp("rip", "rip", 0, m, rip);
    }
    st(c, "nzsql", b"\x00\x00\x00\x08\x00\x01\x00\x03");
    st(c, "splunk", b"--splunk-cooked-mode");
    c.tcp("splunk-replication", "splunk-replication", 6, b"\x00\x06\x00\x00\x00\x05_raw", add_proto);
    c.port("aruba-papi", "", 8211, PORT_UDP, aruba_papi);
    st(c, "x11", b"\x6c\x00\x0b\x00");
    st(c, "memcached", b"flush_all");
    st(c, "memcached", b"STORED\r\n");
    st(c, "memcached", b"END\r\n");
    st(c, "memcached", b"VALUE ");
    c.udp("memcached", "memcached", 6, b"\x00\x00stats", add_proto);
    c.udp("memcached", "memcached", 6, b"\x00\x00gets ", add_proto);
    c.udp("netflow", "netflow", 0, b"\x00\x05", netflow);
    c.udp("netflow", "netflow", 0, b"\x00\x07", netflow);
    c.udp("netflow", "netflow", 0, b"\x00\x09", netflow);
    c.udp("ipfix", "ipfix", 0, b"\x00\x0a", ipfix);
    c.udp("sflow", "sflow", 0, b"\x00\x00\x00\x05", sflow);
    for (k, v) in [
        ("/certsrv/", "adcs-web"),
        ("/certsrv/certfnsh.asp", "adcs-web"),
        ("/certsrv/certrqxt.asp", "adcs-web"),
        ("/certsrv/certrqma.asp", "adcs-web"),
        ("/certsrv/certrqus.asp", "adcs-web"),
        ("/certsrv/certcarc.asp", "adcs-web"),
        ("/certsrv/mscep/mscep.dll", "adcs-ndes"),
        ("/certsrv/mscep_admin/", "adcs-ndes"),
        ("/adpolicyprovider_cep_kerberos/service.svc/cep", "adcs-cep"),
        ("/adpolicyprovider_cep_usernamepassword/service.svc/cep", "adcs-cep"),
        ("/enrollmentserver/service.svc", "adcs-ces"),
        ("/wsman", "winrm"),
    ] {
        c.register_sub("http", k.as_bytes(), super::add_protocol_sub, v);
    }
    c.tcp("rpc-over-http", "rpc-over-http", 0, b"RPC_IN_DATA ", add_proto);
    c.tcp("rpc-over-http", "rpc-over-http", 0, b"RPC_OUT_DATA ", add_proto);
    st(c, "hbase", b"HBas\x00");
    st(c, "hadoop", b"hrpc\x09");
    c.tcp("hdfs", "hdfs", 0, b"\x00\x1c\x50", hdfs);
    c.tcp("hdfs", "hdfs", 0, b"\x00\x1c\x51", hdfs);
    c.tcp("hdfs", "hdfs", 0, b"\x00\x1c\x55", hdfs);
    st(c, "zookeeper", b"zk_version");
    st(c, "zookeeper", b"mntr\n");
    st(c, "zookeeper", b"\x00\x00\x00\x2c\x00\x00\x00\x00");
    st(c, "zookeeper", b"\x00\x00\x00\x2d\x00\x00\x00\x00");
    c.port("sccp", "", 2000, PORT_TCP_DST, sccp);
    c.port("wudo", "", 7680, PORT_TCP_DST, wudo);
    c.port("hsrp", "", 1985, PORT_UDP, hsrp);
    c.port("hsrp", "", 2029, PORT_UDP, hsrp);
    st(c, "elasticsearch", b"ES\x00\x00");
    c.port("safet", "", 23294, PORT_UDP, safet);
    c.port("telnet", "", 23, PORT_TCP_DST, telnet);
    c.port("omron-fins", "", 9600, PORT_UDP_DST, omron_udp);
    c.port("omron-fins", "", 9600, PORT_TCP_DST, omron_tcp);
    c.port("whois", "whois", 43, PORT_TCP_DST, add_proto);
    c.port("finger", "finger", 79, PORT_TCP_DST, add_proto);
    c.port("ident", "", 113, PORT_TCP_DST, ident);
    st(c, "rtsp", b"RTSP/1.0 ");
    st(c, "rmi", b"JRMI\x00");
    c.udp("wireguard", "wireguard", 0, b"\x01\x00\x00\x00", wireguard);
    c.udp("wireguard", "wireguard", 0, b"\x02\x00\x00\x00", wireguard);
    su(c, "esio", b"ESIO");
    st(c, "gearman", b"\x00REQ");
    st(c, "gearman", b"\x00RES");
}
