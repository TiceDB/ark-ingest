//! Postgres as the Arkime 7 cluster db (`dbUrl=postgres://...`, upstream dev7 capture/db.pg.c, #4430):
//! stats, dstats, files, fields and sequence live in Postgres tables named `<dbPrefix><table>`, the
//! sessions stay in Elasticsearch/OpenSearch or ClickHouse (`sessionsDbUrl`).
//!
//! Same tables, statements and semantics as db.pg.c: `stats`/`dstats` are typed (one column per stats
//! field, `jsonb_populate_record`), the others `(id TEXT PRIMARY KEY, doc JSONB, version INTEGER)` with
//! generated `f_<field>` columns for the indexed fields; an update merges (`doc || $2`), the
//! `fn-<node>` sequence starts at 100 and `next` returns 101, 102, ...
//!
//! The client is a small synchronous libpq subset on top of `postgres-protocol` (wire messages, MD5 and
//! SCRAM-SHA-256): URI form only (`postgres[ql]://[user[:password]@][host][:port][/dbname][?k=v&...]`,
//! keys host, hostaddr, port, user, password, dbname, sslmode, sslrootcert, connect_timeout,
//! application_name), PG* environment variables and `~/.pgpass`, TCP or a unix socket.
//!
//! TLS (rustls) follows libpq: `sslmode` disable, allow (plain first, TLS when the server refuses),
//! prefer (the default: TLS when the server offers it, unverified), require (unverified, but verified
//! like verify-ca when a root certificate is given or `~/.postgresql/root.crt` exists), verify-ca (chain),
//! verify-full (chain and host name). `sslrootcert` is a PEM file or `system` (the OS store:
//! SSL_CERT_FILE or the distribution bundle), default `~/.postgresql/root.crt`. Like dev7 db.pg.c, a
//! remote host without `sslmode` gets `verify-full` with `sslrootcert=system`. Unix sockets never use TLS.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use fallible_iterator::FallibleIterator;
use postgres_protocol::IsNull;
use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use postgres_protocol::message::{backend, frontend};

// ------------------------------------------------------------------------------------- url

/// Parsed connection settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnInfo {
    /// Host name/address, or a unix socket directory (starts with `/`).
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub dbname: String,
    pub sslmode: Option<String>,
    /// PEM root certificate file, or `system`.
    pub sslrootcert: Option<String>,
    pub connect_timeout: u64,
    pub application_name: String,
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn os_user() -> String {
    env("USER").or_else(|| env("LOGNAME")).unwrap_or_else(|| "postgres".into())
}

/// A host is local when it is a unix socket directory or a loopback name/address (db.pg.c arkime_db_pg_loopback).
pub fn is_local_host(h: &str) -> bool {
    h.is_empty()
        || h.starts_with('/')
        || h.starts_with('@')
        || h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl ConnInfo {
    /// Parse a `postgres://` / `postgresql://` URI (libpq connection URI subset).
    pub fn parse(url: &str) -> Result<ConnInfo, String> {
        let url = url.trim();
        let rest = url
            .strip_prefix("postgresql://")
            .or_else(|| url.strip_prefix("postgres://"))
            .or_else(|| {
                let l = url.to_ascii_lowercase();
                if l.starts_with("postgresql://") {
                    Some(&url[13..])
                } else if l.starts_with("postgres://") {
                    Some(&url[11..])
                } else {
                    None
                }
            })
            .ok_or_else(|| format!("Couldn't parse the Postgres dbUrl '{url}': not a postgres:// url"))?;
        let (main, query) = match rest.split_once('?') {
            Some((m, q)) => (m, q),
            None => (rest, ""),
        };
        let (auth_host, db) = match main.split_once('/') {
            Some((a, d)) => (a, Some(pct_decode(d))),
            None => (main, None),
        };
        let (auth, hostport) = match auth_host.rsplit_once('@') {
            Some((a, h)) => (Some(a), h),
            None => (None, auth_host),
        };
        let mut ci = ConnInfo { connect_timeout: 10, application_name: "ark-ingest".into(), ..Default::default() };
        let (mut user, mut password) = (None, None);
        if let Some(a) = auth {
            match a.split_once(':') {
                Some((u, p)) => {
                    user = Some(pct_decode(u));
                    password = Some(pct_decode(p));
                }
                None => user = Some(pct_decode(a)),
            }
        }
        let (mut host, mut port) = (None, None);
        if !hostport.is_empty() {
            if hostport.contains(',') {
                return Err("Couldn't parse the Postgres dbUrl: ark-ingest supports one host".into());
            }
            if let Some(h) = hostport.strip_prefix('[') {
                let (h, p) = h.split_once(']').ok_or("Couldn't parse the Postgres dbUrl: bad [ipv6] host")?;
                host = Some(h.to_string());
                if let Some(p) = p.strip_prefix(':') {
                    port = Some(p.to_string());
                }
            } else {
                match hostport.rsplit_once(':') {
                    Some((h, p)) => {
                        host = Some(pct_decode(h));
                        port = Some(p.to_string());
                    }
                    None => host = Some(pct_decode(hostport)),
                }
            }
        }
        let mut dbname = db.filter(|d| !d.is_empty());
        for kv in query.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let v = pct_decode(v);
            match k {
                "host" => host = Some(v),
                "hostaddr" => host = Some(v),
                "port" => port = Some(v),
                "user" => user = Some(v),
                "password" => password = Some(v),
                "dbname" => dbname = Some(v),
                "sslmode" => ci.sslmode = Some(v),
                "sslrootcert" => ci.sslrootcert = Some(v),
                "connect_timeout" => ci.connect_timeout = v.parse().map_err(|_| format!("bad connect_timeout '{v}'"))?,
                "application_name" => ci.application_name = v,
                "requiressl" => ci.sslmode = Some(if v == "1" { "require".into() } else { "prefer".into() }),
                o => return Err(format!("Postgres dbUrl option '{o}' isn't supported by ark-ingest")),
            }
        }
        ci.host = host.filter(|h| !h.is_empty()).or_else(|| env("PGHOST")).or_else(|| env("PGHOSTADDR")).unwrap_or_default();
        if ci.host.is_empty() {
            // libpq's default socket directory (Debian/Ubuntu build), else /tmp
            ci.host = if std::path::Path::new("/var/run/postgresql").is_dir() { "/var/run/postgresql".into() } else { "/tmp".into() };
        }
        let port = port.filter(|p| !p.is_empty()).or_else(|| env("PGPORT")).unwrap_or_else(|| "5432".into());
        ci.port = port.parse().map_err(|_| format!("Couldn't parse the Postgres dbUrl: bad port '{port}'"))?;
        ci.user = user.filter(|u| !u.is_empty()).or_else(|| env("PGUSER")).unwrap_or_else(os_user);
        ci.dbname = dbname.or_else(|| env("PGDATABASE")).unwrap_or_else(|| ci.user.clone());
        if ci.sslmode.is_none() {
            ci.sslmode = env("PGSSLMODE");
        }
        ci.password = password.or_else(|| env("PGPASSWORD")).or_else(|| pgpass(&ci));
        if ci.sslrootcert.is_none() {
            ci.sslrootcert = env("PGSSLROOTCERT");
        }
        // dev7 db.pg.c: a remote server without sslmode is verified against the system store
        if ci.sslmode.is_none() && !is_local_host(&ci.host) {
            ci.sslmode = Some("verify-full".into());
            if ci.sslrootcert.is_none() {
                ci.sslrootcert = Some("system".into());
            }
        }
        match ci.sslmode.as_deref() {
            None | Some("disable" | "allow" | "prefer" | "require" | "verify-ca" | "verify-full") => {}
            Some(o) => return Err(format!("unknown Postgres sslmode '{o}'")),
        }
        // libpq: sslrootcert=system only with verify-full
        if ci.sslrootcert.as_deref() == Some("system") {
            match ci.sslmode.as_deref() {
                None => ci.sslmode = Some("verify-full".into()),
                Some(m @ ("require" | "verify-ca" | "allow" | "prefer")) => {
                    return Err(format!("Postgres: weak sslmode \"{m}\" may not be used with sslrootcert=system (use \"verify-full\")"));
                }
                _ => {}
            }
        }
        Ok(ci)
    }
}

/// `~/.pgpass` (or PGPASSFILE): hostname:port:database:username:password, `*` matches anything.
fn pgpass(ci: &ConnInfo) -> Option<String> {
    let path = env("PGPASSFILE").or_else(|| env("HOME").map(|h| format!("{h}/.pgpass")))?;
    let text = std::fs::read_to_string(path).ok()?;
    let host = if ci.host.starts_with('/') { "localhost".to_string() } else { ci.host.clone() };
    let port = ci.port.to_string();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        // fields separated by ':', '\' escapes
        let mut fields = Vec::new();
        let mut cur = String::new();
        let mut esc = false;
        for c in line.chars() {
            if esc {
                cur.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == ':' && fields.len() < 4 {
                fields.push(std::mem::take(&mut cur));
            } else {
                cur.push(c);
            }
        }
        fields.push(cur);
        if fields.len() != 5 {
            continue;
        }
        let m = |pat: &str, v: &str| pat == "*" || pat == v;
        if m(&fields[0], &host) && m(&fields[1], &port) && m(&fields[2], &ci.dbname) && m(&fields[3], &ci.user) {
            return Some(fields[4].clone());
        }
    }
    None
}

/// The url without its password (for log lines).
pub fn redact_url(url: &str) -> String {
    if let Some(i) = url.find("://") {
        let rest = &url[i + 3..];
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@')
            && let Some(colon) = rest[..at].find(':')
        {
            return format!("{}{}:***{}", &url[..i + 3], &rest[..colon], &rest[at..]);
        }
    }
    url.to_string()
}

// ------------------------------------------------------------------------------ connection

/// A failed statement or connection.
#[derive(Debug, Clone)]
pub struct PgError {
    /// SQLSTATE of a server error.
    pub code: Option<String>,
    pub msg: String,
    /// The connection is unusable (I/O error, protocol error): reconnect.
    pub broken: bool,
}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.code {
            Some(c) => write!(f, "{} ({c})", self.msg),
            None => write!(f, "{}", self.msg),
        }
    }
}

impl From<io::Error> for PgError {
    fn from(e: io::Error) -> PgError {
        PgError { code: None, msg: e.to_string(), broken: true }
    }
}

/// How a TCP connection uses TLS.
#[derive(Clone, Copy)]
enum Tls {
    No,
    /// SSLRequest, plain when the server declines.
    Try,
    /// SSLRequest, error when the server declines.
    Must,
}

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// Rows of a query result, text format (NULL = None).
pub type Rows = Vec<Vec<Option<String>>>;

/// One synchronous connection.
pub struct PgConn {
    ci: ConnInfo,
    s: Box<dyn Stream>,
    rbuf: BytesMut,
}

fn err_fields(body: &backend::ErrorResponseBody) -> (Option<String>, String) {
    let (mut code, mut msg, mut detail) = (None, String::new(), String::new());
    let mut it = body.fields();
    while let Ok(Some(f)) = it.next() {
        let v = String::from_utf8_lossy(f.value_bytes()).into_owned();
        match f.type_() {
            b'C' => code = Some(v),
            b'M' => msg = v,
            b'D' => detail = v,
            _ => {}
        }
    }
    if !detail.is_empty() {
        msg = format!("{msg}: {detail}");
    }
    (code, msg)
}

impl PgConn {
    pub fn connect(ci: &ConnInfo) -> Result<PgConn, PgError> {
        let mode = ci.sslmode.as_deref().unwrap_or("prefer");
        let unix = ci.host.starts_with('/') || ci.host.starts_with('@');
        if unix || mode == "disable" {
            return Self::connect_with(ci, Tls::No);
        }
        match mode {
            // plain first, TLS when the server refuses it (pg_hba hostssl)
            "allow" => match Self::connect_with(ci, Tls::No) {
                Err(e) if e.code.is_some() => Self::connect_with(ci, Tls::Try),
                r => r,
            },
            // TLS when offered; a failed handshake retries without (libpq)
            "prefer" => match Self::connect_with(ci, Tls::Try) {
                Err(e) if e.code.is_none() && e.msg.starts_with("TLS") => Self::connect_with(ci, Tls::No),
                r => r,
            },
            _ => Self::connect_with(ci, Tls::Must),
        }
    }

    fn connect_with(ci: &ConnInfo, tls: Tls) -> Result<PgConn, PgError> {
        let t = Duration::from_secs(ci.connect_timeout.max(1));
        let s: Box<dyn Stream> = if ci.host.starts_with('/') {
            let p = format!("{}/.s.PGSQL.{}", ci.host, ci.port);
            let u = UnixStream::connect(&p).map_err(|e| PgError { code: None, msg: format!("connect {p}: {e}"), broken: true })?;
            u.set_read_timeout(Some(Duration::from_secs(300)))?;
            u.set_write_timeout(Some(Duration::from_secs(300)))?;
            Box::new(u)
        } else {
            let addrs = (ci.host.as_str(), ci.port).to_socket_addrs().map_err(|e| PgError {
                code: None,
                msg: format!("resolve {}: {e}", ci.host),
                broken: true,
            })?;
            let mut last = None;
            let mut conn = None;
            for a in addrs {
                match TcpStream::connect_timeout(&a, t) {
                    Ok(s) => {
                        conn = Some(s);
                        break;
                    }
                    Err(e) => last = Some(e),
                }
            }
            let s = conn.ok_or_else(|| PgError {
                code: None,
                msg: format!("connect {}:{}: {}", ci.host, ci.port, last.map(|e| e.to_string()).unwrap_or_else(|| "no address".into())),
                broken: true,
            })?;
            s.set_nodelay(true)?;
            s.set_read_timeout(Some(Duration::from_secs(300)))?;
            s.set_write_timeout(Some(Duration::from_secs(300)))?;
            match tls {
                Tls::No => Box::new(s),
                Tls::Try | Tls::Must => tls::start(ci, s, matches!(tls, Tls::Must))?,
            }
        };
        let mut c = PgConn { ci: ci.clone(), s, rbuf: BytesMut::with_capacity(8192) };
        c.startup()?;
        Ok(c)
    }

    fn send(&mut self, b: &BytesMut) -> Result<(), PgError> {
        self.s.write_all(b)?;
        self.s.flush()?;
        Ok(())
    }

    fn recv(&mut self) -> Result<backend::Message, PgError> {
        loop {
            if let Some(m) = backend::Message::parse(&mut self.rbuf)? {
                return Ok(m);
            }
            let mut tmp = [0u8; 16384];
            let n = self.s.read(&mut tmp)?;
            if n == 0 {
                return Err(PgError { code: None, msg: "Postgres closed the connection".into(), broken: true });
            }
            self.rbuf.put_slice(&tmp[..n]);
        }
    }

    fn startup(&mut self) -> Result<(), PgError> {
        let mut b = BytesMut::new();
        let params = [
            ("user", self.ci.user.as_str()),
            ("database", self.ci.dbname.as_str()),
            ("application_name", self.ci.application_name.as_str()),
            ("client_encoding", "UTF8"),
        ];
        frontend::startup_message(params.iter().copied(), &mut b)?;
        self.send(&b)?;
        let need_pw = |c: &PgConn| {
            c.ci.password.clone().ok_or_else(|| PgError {
                code: None,
                msg: "Postgres wants a password, none given (url, PGPASSWORD or ~/.pgpass)".into(),
                broken: true,
            })
        };
        let mut scram: Option<ScramSha256> = None;
        loop {
            match self.recv()? {
                backend::Message::AuthenticationOk => {}
                backend::Message::AuthenticationCleartextPassword => {
                    let pw = need_pw(self)?;
                    let mut b = BytesMut::new();
                    frontend::password_message(pw.as_bytes(), &mut b)?;
                    self.send(&b)?;
                }
                backend::Message::AuthenticationMd5Password(body) => {
                    let pw = need_pw(self)?;
                    let h = postgres_protocol::authentication::md5_hash(self.ci.user.as_bytes(), pw.as_bytes(), body.salt());
                    let mut b = BytesMut::new();
                    frontend::password_message(h.as_bytes(), &mut b)?;
                    self.send(&b)?;
                }
                backend::Message::AuthenticationSasl(body) => {
                    let mut ok = false;
                    let mut it = body.mechanisms();
                    while let Some(m) = it.next()? {
                        ok |= m == SCRAM_SHA_256;
                    }
                    if !ok {
                        return Err(PgError {
                            code: None,
                            msg: "Postgres offers no SASL mechanism ark-ingest supports (SCRAM-SHA-256)".into(),
                            broken: true,
                        });
                    }
                    let pw = need_pw(self)?;
                    let s = ScramSha256::new(pw.as_bytes(), ChannelBinding::unsupported());
                    let mut b = BytesMut::new();
                    frontend::sasl_initial_response(SCRAM_SHA_256, s.message(), &mut b)?;
                    self.send(&b)?;
                    scram = Some(s);
                }
                backend::Message::AuthenticationSaslContinue(body) => {
                    let s = scram.as_mut().ok_or_else(|| PgError { code: None, msg: "unexpected SASL continue".into(), broken: true })?;
                    s.update(body.data())?;
                    let mut b = BytesMut::new();
                    frontend::sasl_response(s.message(), &mut b)?;
                    self.send(&b)?;
                }
                backend::Message::AuthenticationSaslFinal(body) => {
                    let s = scram.as_mut().ok_or_else(|| PgError { code: None, msg: "unexpected SASL final".into(), broken: true })?;
                    s.finish(body.data())?;
                }
                backend::Message::ErrorResponse(body) => {
                    let (code, msg) = err_fields(&body);
                    return Err(PgError { code, msg, broken: true });
                }
                backend::Message::ReadyForQuery(_) => return Ok(()),
                backend::Message::ParameterStatus(_) | backend::Message::BackendKeyData(_) | backend::Message::NoticeResponse(_) => {}
                _ => return Err(PgError { code: None, msg: "Postgres authentication method not supported".into(), broken: true }),
            }
        }
    }

    /// Read until ReadyForQuery, collecting rows and the first error.
    fn drain(&mut self) -> Result<Rows, PgError> {
        let mut rows = Vec::new();
        let mut err: Option<PgError> = None;
        loop {
            match self.recv()? {
                backend::Message::DataRow(body) => {
                    let buf = body.buffer();
                    let mut row = Vec::new();
                    let mut it = body.ranges();
                    while let Some(r) = it.next()? {
                        row.push(r.map(|r| String::from_utf8_lossy(&buf[r]).into_owned()));
                    }
                    rows.push(row);
                }
                backend::Message::ErrorResponse(body) => {
                    let (code, msg) = err_fields(&body);
                    err.get_or_insert(PgError { code, msg, broken: false });
                }
                backend::Message::ReadyForQuery(_) => break,
                _ => {}
            }
        }
        match err {
            Some(e) => Err(e),
            None => Ok(rows),
        }
    }

    /// One statement with text parameters (extended protocol, unnamed statement).
    pub fn exec(&mut self, sql: &str, params: &[Option<&str>]) -> Result<Rows, PgError> {
        let mut b = BytesMut::new();
        frontend::parse("", sql, std::iter::empty(), &mut b)?;
        frontend::bind(
            "",
            "",
            std::iter::empty(),
            params.iter(),
            |v, buf| match v {
                Some(s) => {
                    buf.put_slice(s.as_bytes());
                    Ok(IsNull::No)
                }
                None => Ok(IsNull::Yes),
            },
            std::iter::empty(),
            &mut b,
        )
        .map_err(|_| PgError { code: None, msg: "bind serialization".into(), broken: false })?;
        frontend::execute("", 0, &mut b)?;
        frontend::sync(&mut b);
        self.send(&b)?;
        self.drain()
    }

    /// Statements without parameters (simple query protocol, may hold several).
    pub fn simple(&mut self, sql: &str) -> Result<Rows, PgError> {
        let mut b = BytesMut::new();
        frontend::query(sql, &mut b)?;
        self.send(&b)?;
        self.drain()
    }
}

impl Drop for PgConn {
    fn drop(&mut self) {
        let mut b = BytesMut::new();
        frontend::terminate(&mut b);
        let _ = self.s.write_all(&b);
    }
}

// -------------------------------------------------------------------------------------- tls

mod tls {
    use super::{ConnInfo, PgError, Stream, env};
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;

    fn err(msg: String) -> PgError {
        PgError { code: None, msg, broken: true }
    }

    /// The OS trust store (OpenSSL's default file).
    fn system_bundle() -> Option<String> {
        if let Some(f) = env("SSL_CERT_FILE") {
            return Some(f);
        }
        ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"]
            .iter()
            .find(|p| std::path::Path::new(p).is_file())
            .map(|p| p.to_string())
    }

    fn roots(path: &str) -> Result<RootCertStore, PgError> {
        let file = if path == "system" {
            system_bundle().ok_or_else(|| err("TLS: sslrootcert=system but no system certificate bundle found".into()))?
        } else {
            path.to_string()
        };
        let mut store = RootCertStore::empty();
        let certs = CertificateDer::pem_file_iter(&file).map_err(|e| err(format!("TLS: couldn't read root certificate file \"{file}\": {e}")))?;
        for c in certs {
            let c = c.map_err(|e| err(format!("TLS: bad certificate in \"{file}\": {e}")))?;
            let _ = store.add(c);
        }
        if store.is_empty() {
            return Err(err(format!("TLS: no root certificates in \"{file}\"")));
        }
        Ok(store)
    }

    /// prefer / require without a root certificate: encrypted, the certificate isn't checked.
    #[derive(Debug)]
    struct NoVerify(WebPkiSupportedAlgorithms);

    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.0)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.0)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_schemes()
        }
    }

    /// verify-ca: the chain must lead to a root certificate, any host name.
    #[derive(Debug)]
    struct CaOnly(Arc<WebPkiServerVerifier>);

    impl ServerCertVerifier for CaOnly {
        fn verify_server_cert(
            &self,
            ee: &CertificateDer<'_>,
            im: &[CertificateDer<'_>],
            name: &ServerName<'_>,
            ocsp: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            // webpki checks the chain before the name
            match self.0.verify_server_cert(ee, im, name, ocsp, now) {
                Err(rustls::Error::InvalidCertificate(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. })) => {
                    Ok(ServerCertVerified::assertion())
                }
                r => r,
            }
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls12_signature(m, c, d)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.0.verify_tls13_signature(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    /// The verification a mode asks for: None = none, Some(false) = chain, Some(true) = chain + name.
    fn verification(ci: &ConnInfo) -> Result<(Option<bool>, Option<String>), PgError> {
        let mode = ci.sslmode.as_deref().unwrap_or("prefer");
        let default_root = env("HOME").map(|h| format!("{h}/.postgresql/root.crt"));
        let root = ci.sslrootcert.clone().or_else(|| default_root.clone().filter(|p| std::path::Path::new(p).is_file()));
        Ok(match mode {
            "verify-full" | "verify-ca" => {
                let Some(r) = root else {
                    return Err(err(format!(
                        "TLS: sslmode={mode} needs a root certificate: set sslrootcert or put one in {}",
                        default_root.unwrap_or_else(|| "~/.postgresql/root.crt".into())
                    )));
                };
                (Some(mode == "verify-full"), Some(r))
            }
            // libpq verifies require like verify-ca when it has a root certificate
            "require" if root.is_some() => (Some(false), root),
            _ => (None, None),
        })
    }

    /// SSLRequest and the TLS handshake on a connected socket.
    pub(super) fn start(ci: &ConnInfo, mut s: TcpStream, must: bool) -> Result<Box<dyn Stream>, PgError> {
        let (verify, root) = verification(ci)?;
        // SSLRequest: length 8, code 80877103
        s.write_all(&[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f])?;
        let mut r = [0u8; 1];
        s.read_exact(&mut r)?;
        if r[0] != b'S' {
            if must {
                return Err(err(format!("server does not support SSL, but sslmode={} requires it", ci.sslmode.as_deref().unwrap_or(""))));
            }
            if r[0] == b'N' {
                return Ok(Box::new(s));
            }
            return Err(err("TLS: unexpected answer to SSLRequest".into()));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let algs = provider.signature_verification_algorithms;
        let verifier: Arc<dyn ServerCertVerifier> = match (verify, root) {
            (Some(full), Some(root)) => {
                let w = WebPkiServerVerifier::builder_with_provider(Arc::new(roots(&root)?), provider.clone())
                    .build()
                    .map_err(|e| err(format!("TLS: {e}")))?;
                if full { w } else { Arc::new(CaOnly(w)) }
            }
            _ => Arc::new(NoVerify(algs)),
        };
        let cfg = rustls::ClientConfig::builder_with_provider(provider as Arc<CryptoProvider>)
            .with_safe_default_protocol_versions()
            .map_err(|e| err(format!("TLS: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let name = ServerName::try_from(ci.host.clone()).or_else(|_| ServerName::try_from("localhost".to_string()));
        let name = name.map_err(|e| err(format!("TLS: bad server name {}: {e}", ci.host)))?;
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| err(format!("TLS: {e}")))?;
        while conn.is_handshaking() {
            conn.complete_io(&mut s).map_err(|e| err(format!("TLS handshake with {}:{}: {e}", ci.host, ci.port)))?;
        }
        Ok(Box::new(rustls::StreamOwned::new(conn, s)))
    }
}

// ------------------------------------------------------------------------------- cluster db

const INDEXED: u8 = 1;
const INDEXED_SORT: u8 = 2;
const INDEXED_WILDCARD: u8 = 3;

/// (field, ES type, dstats indexed): db.c ARKIME_DB_STATS_FIELDS (STATS_FIELDS in viewer/db.cluster.js).
const STATS_FIELDS: &[(&str, &str, u8)] = &[
    ("ver", "keyword", 0),
    ("nodeName", "keyword", INDEXED),
    ("hostname", "keyword", 0),
    ("interval", "short", INDEXED),
    ("currentTime", "date", INDEXED),
    ("freeSpaceP", "float", 0),
    ("memoryP", "float", 0),
    ("usedSpaceM", "long", 0),
    ("freeSpaceM", "long", 0),
    ("monitoring", "long", 0),
    ("memory", "long", 0),
    ("cpu", "long", 0),
    ("diskQueue", "long", 0),
    ("esQueue", "long", 0),
    ("packetQueue", "long", 0),
    ("fragsQueue", "long", 0),
    ("frags", "long", 0),
    ("needSave", "long", 0),
    ("closeQueue", "long", 0),
    ("tcpSessions", "long", 0),
    ("udpSessions", "long", 0),
    ("icmpSessions", "long", 0),
    ("sctpSessions", "long", 0),
    ("espSessions", "long", 0),
    ("otherSessions", "long", 0),
    ("deltaPackets", "long", 0),
    ("deltaBytes", "long", 0),
    ("deltaWrittenBytes", "long", 0),
    ("deltaUnwrittenBytes", "long", 0),
    ("deltaSessions", "long", 0),
    ("deltaSessionBytes", "long", 0),
    ("deltaDropped", "long", 0),
    ("deltaFragsDropped", "long", 0),
    ("deltaOverloadDropped", "long", 0),
    ("deltaESDropped", "long", 0),
    ("deltaDupDropped", "long", 0),
    ("esHealthMS", "long", 0),
    ("deltaMS", "long", 0),
    ("startTime", "long", 0),
];

const FILES_FIELDS: &[(&str, &str, u8)] = &[
    ("node", "keyword", INDEXED),
    ("name", "keyword", INDEXED_WILDCARD),
    ("first", "long", INDEXED_SORT),
    ("num", "long", INDEXED_SORT),
    ("locked", "long", INDEXED),
];

struct Table {
    name: &'static str,
    typed: bool,
    /// (field, type, indexed); stats has none indexed, dstats the STATS_FIELDS ones.
    fields: Vec<(&'static str, &'static str, u8)>,
}

/// db.c clusterTables.
fn cluster_tables() -> Vec<Table> {
    vec![
        Table { name: "stats", typed: true, fields: STATS_FIELDS.iter().map(|&(f, t, _)| (f, t, 0)).collect() },
        Table { name: "dstats", typed: true, fields: STATS_FIELDS.to_vec() },
        Table { name: "files", typed: false, fields: FILES_FIELDS.to_vec() },
        Table { name: "fields", typed: false, fields: vec![] },
        Table { name: "sequence", typed: false, fields: vec![] },
        Table { name: "tagger", typed: false, fields: vec![] },
    ]
}

/// PG_TYPES in common/arkimeDb.pg.js (db.pg.c arkime_db_pg_type).
fn pg_type(t: &str) -> &'static str {
    match t {
        "short" | "byte" => "smallint",
        "integer" => "integer",
        "long" | "date" => "bigint",
        "float" => "real",
        "double" => "double precision",
        "boolean" => "boolean",
        _ => "text",
    }
}

/// Postgres cluster db (db.pg.c). Every call is synchronous under one connection lock; a write whose
/// connection is down is retried (reconnecting) up to 30 times a second apart, a statement error is not.
pub struct PgCluster {
    conn: Mutex<Option<PgConn>>,
    ci: ConnInfo,
    prefix: String,
    /// Per typed table: [upsert, versioned upsert].
    typed_sql: HashMap<&'static str, [String; 2]>,
    typed: Vec<&'static str>,
    pub lost: std::sync::atomic::AtomicU64,
}

const MAX_RETRIES: u32 = 30;

/// SQLSTATEs a concurrent creator can cause (db.pg.c arkime_db_pg_create).
fn create_ok(e: &PgError) -> bool {
    matches!(e.code.as_deref(), Some("23505" | "42P07" | "42710" | "42701"))
}

impl PgCluster {
    /// db.pg.c arkime_db_pg_cluster_init: connect, create the tables (IF NOT EXISTS), seed `fn-<node>` at 100.
    pub fn new(url: &str, prefix: &str, node: &str) -> Result<PgCluster, String> {
        if let Some(c) = prefix.chars().find(|c| !c.is_ascii_alphanumeric() && *c != '_') {
            return Err(format!("dbPrefix '{prefix}' can only have letters, digits and _ with a Postgres dbUrl (found '{c}')"));
        }
        let ci = ConnInfo::parse(url)?;
        let mut conn = PgConn::connect(&ci).map_err(|e| format!("Couldn't connect to the Postgres dbUrl: {e}"))?;
        let tables = cluster_tables();
        let mut typed_sql = HashMap::new();
        let mut typed = Vec::new();
        let create = |c: &mut PgConn, sql: &str| -> Result<(), String> {
            match c.simple(sql) {
                Ok(_) => Ok(()),
                Err(e) if create_ok(&e) => Ok(()),
                Err(e) => Err(format!("Couldn't create Postgres tables: {e}")),
            }
        };
        for tb in &tables {
            let t = format!("{prefix}{}", tb.name);
            if tb.typed {
                create(&mut conn, &format!("CREATE TABLE IF NOT EXISTS {t} (id TEXT PRIMARY KEY, version INTEGER NOT NULL DEFAULT 1)"))?;
                let have = conn
                    .exec("SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1", &[Some(&t)])
                    .map_err(|e| format!("Couldn't read the {t} columns: {e}"))?;
                let have: Vec<String> = have.into_iter().filter_map(|r| r.into_iter().next().flatten()).collect();
                let missing: Vec<String> = tb
                    .fields
                    .iter()
                    .filter(|(f, _, _)| !have.iter().any(|h| h == f))
                    .map(|(f, ty, _)| format!("ADD COLUMN IF NOT EXISTS \"{f}\" {}", pg_type(ty)))
                    .collect();
                if !missing.is_empty() {
                    let r = create(&mut conn, &format!("BEGIN; SET LOCAL lock_timeout = '10s'; ALTER TABLE {t} {}; COMMIT", missing.join(",")));
                    let _ = conn.simple("ROLLBACK");
                    r?;
                }
                for (f, _, ix) in &tb.fields {
                    if *ix == 0 {
                        continue;
                    }
                    create(&mut conn, &format!("CREATE INDEX IF NOT EXISTS {t}_f_{f} ON {t} (\"{f}\")"))?;
                    if *ix == INDEXED_SORT {
                        create(&mut conn, &format!("CREATE INDEX IF NOT EXISTS {t}_f_{f}_desc ON {t} (\"{f}\" DESC NULLS LAST)"))?;
                    }
                }
                let cols: String = tb.fields.iter().map(|(f, _, _)| format!(", \"{f}\"")).collect();
                let vals: String = tb.fields.iter().map(|(f, _, _)| format!(", p.\"{f}\"")).collect();
                let sets: Vec<String> = tb.fields.iter().map(|(f, _, _)| format!("\"{f}\" = excluded.\"{f}\"")).collect();
                let sets = sets.join(", ");
                typed_sql.insert(
                    tb.name,
                    [
                        format!(
                            "INSERT INTO {t} (id{cols}) SELECT $1{vals} FROM jsonb_populate_record(NULL::{t}, $2::jsonb) p ON CONFLICT (id) DO UPDATE SET {sets}, version = {t}.version + 1"
                        ),
                        format!(
                            "INSERT INTO {t} (id, version{cols}) SELECT $1, $3::integer{vals} FROM jsonb_populate_record(NULL::{t}, $2::jsonb) p ON CONFLICT (id) DO UPDATE SET {sets}, version = excluded.version WHERE {t}.version < excluded.version"
                        ),
                    ],
                );
                typed.push(tb.name);
                continue;
            }
            create(
                &mut conn,
                &format!("CREATE TABLE IF NOT EXISTS {t} (id TEXT PRIMARY KEY, doc JSONB NOT NULL, version INTEGER NOT NULL DEFAULT 1)"),
            )?;
            for (f, _, ix) in &tb.fields {
                if *ix == 0 {
                    continue;
                }
                create(
                    &mut conn,
                    &format!(
                        "ALTER TABLE {t} ADD COLUMN IF NOT EXISTS f_{f} JSONB GENERATED ALWAYS AS (NULLIF(doc #> '{{{f}}}', 'null'::jsonb)) STORED"
                    ),
                )?;
                create(&mut conn, &format!("CREATE INDEX IF NOT EXISTS {t}_f_{f} ON {t} (f_{f})"))?;
                if *ix == INDEXED_SORT {
                    create(&mut conn, &format!("CREATE INDEX IF NOT EXISTS {t}_f_{f}_desc ON {t} (f_{f} DESC NULLS LAST)"))?;
                }
                let _ = INDEXED_WILDCARD;
            }
        }
        // File numbers start at 101
        conn.exec(
            &format!("INSERT INTO {prefix}sequence (id, doc) VALUES ($1, '{{\"seq\":100}}') ON CONFLICT (id) DO NOTHING"),
            &[Some(&format!("fn-{node}"))],
        )
        .map_err(|e| format!("Couldn't create the fn-{node} sequence in Postgres: {e}"))?;
        Ok(PgCluster { conn: Mutex::new(Some(conn)), ci, prefix: prefix.to_string(), typed_sql, typed, lost: Default::default() })
    }

    pub fn table(&self, name: &str) -> String {
        format!("{}{name}", self.prefix)
    }

    /// Run `f` on the connection, reconnecting once when it is broken (PQreset), like arkime_db_pg_exec.
    fn with_conn<T>(&self, f: impl Fn(&mut PgConn) -> Result<T, PgError>) -> Result<T, PgError> {
        let mut g = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut last = None;
        for _ in 0..2 {
            if g.is_none() {
                match PgConn::connect(&self.ci) {
                    Ok(c) => *g = Some(c),
                    Err(e) => {
                        last = Some(e);
                        continue;
                    }
                }
            }
            let Some(c) = g.as_mut() else { continue };
            match f(c) {
                Ok(v) => return Ok(v),
                Err(e) if e.broken => {
                    *g = None;
                    last = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or(PgError { code: None, msg: "no connection".into(), broken: true }))
    }

    /// A reliable write: waits (up to 30 tries a second apart) while Postgres is down.
    fn write(&self, what: &str, id: &str, f: impl Fn(&mut PgConn) -> Result<Rows, PgError>) -> Result<Rows, String> {
        let mut tries = 0;
        loop {
            match self.with_conn(&f) {
                Ok(r) => return Ok(r),
                Err(e) if e.broken && tries + 1 < MAX_RETRIES => {
                    tries += 1;
                    if tries == 1 {
                        eprintln!("ERROR - Postgres {what} write of {id}: {e}, retrying");
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                Err(e) => {
                    if e.broken {
                        self.lost.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    return Err(format!("Postgres {what} write of {id}: {e}"));
                }
            }
        }
    }

    /// db.pg.c arkime_db_pg_do_put: upsert (a version only replaces an older one).
    pub fn put(&self, name: &str, id: &str, json: &str, version: u64) -> Result<(), String> {
        let t = self.table(name);
        let vs = version.to_string();
        if self.typed.contains(&name) {
            let sql = &self.typed_sql[name][if version > 0 { 1 } else { 0 }];
            return self
                .write(name, id, |c| if version > 0 { c.exec(sql, &[Some(id), Some(json), Some(&vs)]) } else { c.exec(sql, &[Some(id), Some(json)]) })
                .map(|_| ());
        }
        if version > 0 {
            let sql = format!(
                "INSERT INTO {t} (id, doc, version) VALUES ($1, $2::jsonb, $3) ON CONFLICT (id) DO UPDATE SET doc = excluded.doc, version = excluded.version WHERE {t}.version < excluded.version"
            );
            return self.write(name, id, |c| c.exec(&sql, &[Some(id), Some(json), Some(&vs)])).map(|_| ());
        }
        let sql =
            format!("INSERT INTO {t} (id, doc) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO UPDATE SET doc = excluded.doc, version = {t}.version + 1");
        self.write(name, id, |c| c.exec(&sql, &[Some(id), Some(json)])).map(|_| ())
    }

    /// Insert a doc unless one with that id exists (a replayed lease keeps the existing files doc).
    pub fn insert_new(&self, name: &str, id: &str, json: &str) -> Result<(), String> {
        let sql = format!("INSERT INTO {} (id, doc) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO NOTHING", self.table(name));
        self.write(name, id, |c| c.exec(&sql, &[Some(id), Some(json)])).map(|_| ())
    }

    /// PG_OP_UPDATE: shallow merge of `json` (an object) into the doc.
    pub fn update(&self, name: &str, id: &str, json: &str) -> Result<(), String> {
        let sql = format!("UPDATE {} SET doc = doc || $2::jsonb, version = version + 1 WHERE id = $1", self.table(name));
        self.write(name, id, |c| c.exec(&sql, &[Some(id), Some(json)])).map(|_| ())
    }

    pub fn delete(&self, name: &str, id: &str) -> Result<(), String> {
        let sql = format!("DELETE FROM {} WHERE id = $1", self.table(name));
        self.write(name, id, |c| c.exec(&sql, &[Some(id)])).map(|_| ())
    }

    /// db.pg.c arkime_db_pg_next_sequence: the next value of a `sequence` row (created at 1).
    pub fn next_sequence(&self, name: &str) -> Result<u32, String> {
        let t = self.table("sequence");
        let sql = format!(
            "INSERT INTO {t} (id, doc) VALUES ($1, '{{\"seq\":1}}') ON CONFLICT (id) DO UPDATE SET doc = jsonb_set({t}.doc, '{{seq}}', to_jsonb(COALESCE(({t}.doc->>'seq')::bigint, 0) + 1)) RETURNING (doc->>'seq')::bigint"
        );
        let rows = self.write("sequence", name, |c| c.exec(&sql, &[Some(name)]))?;
        rows.first()
            .and_then(|r| r.first().cloned().flatten())
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u32)
            .ok_or_else(|| format!("Couldn't fetch sequence {name} from Postgres"))
    }

    /// Every (id, doc) of a table (db.pg.c arkime_db_pg_each).
    pub fn each(&self, name: &str) -> Result<Vec<(String, String)>, String> {
        let sql = format!("SELECT id, doc::text FROM {}", self.table(name));
        let rows = self.with_conn(|c| c.exec(&sql, &[])).map_err(|e| format!("Couldn't load {name} from Postgres: {e}"))?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let mut it = r.into_iter();
                Some((it.next()??, it.next()??))
            })
            .collect())
    }

    /// One doc by id.
    pub fn get(&self, name: &str, id: &str) -> Result<Option<String>, String> {
        let sql = format!("SELECT doc::text FROM {} WHERE id = $1", self.table(name));
        let rows = self.with_conn(|c| c.exec(&sql, &[Some(id)])).map_err(|e| format!("Couldn't read {name} {id} from Postgres: {e}"))?;
        Ok(rows.into_iter().next().and_then(|r| r.into_iter().next().flatten()))
    }

    /// db.pg.c arkime_db_pg_file_exists: the newest files doc of `node` named `name`.
    pub fn file_exists(&self, node: &str, name: &str) -> Result<Option<u32>, String> {
        let sql = format!(
            "SELECT f_num FROM {} WHERE f_node = to_jsonb($1::text) AND f_name = to_jsonb($2::text) ORDER BY f_num DESC LIMIT 1",
            self.table("files")
        );
        let rows = self.with_conn(|c| c.exec(&sql, &[Some(node), Some(name)])).map_err(|e| format!("Postgres files lookup: {e}"))?;
        Ok(rows.into_iter().next().and_then(|r| r.into_iter().next().flatten()).and_then(|v| v.parse().ok()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_urls() {
        let c = ConnInfo::parse("postgres://u:p%40ss@127.0.0.1:5433/db1?sslmode=disable&application_name=x").unwrap();
        assert_eq!(
            (c.host.as_str(), c.port, c.user.as_str(), c.password.as_deref(), c.dbname.as_str()),
            ("127.0.0.1", 5433, "u", Some("p@ss"), "db1")
        );
        assert_eq!(c.application_name, "x");
        let c = ConnInfo::parse("postgresql://u@localhost/db").unwrap();
        assert_eq!((c.host.as_str(), c.port), ("localhost", 5432));
        let c = ConnInfo::parse("postgres:///db?host=/tmp/sock&user=me").unwrap();
        assert_eq!((c.host.as_str(), c.user.as_str(), c.dbname.as_str()), ("/tmp/sock", "me", "db"));
        let c = ConnInfo::parse("postgres://u@[::1]:6000/d").unwrap();
        assert_eq!((c.host.as_str(), c.port), ("::1", 6000));
        // dev7: a remote host without sslmode is verify-full against the system store
        let c = ConnInfo::parse("postgres://u@db.example.com/d").unwrap();
        assert_eq!((c.sslmode.as_deref(), c.sslrootcert.as_deref()), (Some("verify-full"), Some("system")));
        assert_eq!(ConnInfo::parse("postgres://u@db.example.com/d?sslmode=disable").unwrap().sslmode.as_deref(), Some("disable"));
        let c = ConnInfo::parse("postgres://u@localhost/d?sslmode=verify-ca&sslrootcert=/x/ca.pem").unwrap();
        assert_eq!((c.sslmode.as_deref(), c.sslrootcert.as_deref()), (Some("verify-ca"), Some("/x/ca.pem")));
        assert!(ConnInfo::parse("postgres://u@localhost/d?sslmode=require&sslrootcert=system").is_err());
        assert!(ConnInfo::parse("postgres://u@localhost/d?sslmode=bogus").is_err());
        assert!(ConnInfo::parse("postgres://u@localhost/d?bogus=1").is_err());
    }

    #[test]
    fn local_hosts() {
        assert!(is_local_host("/var/run/postgresql"));
        assert!(is_local_host("127.0.0.1") && is_local_host("::1") && is_local_host("localhost"));
        assert!(!is_local_host("10.1.2.3") && !is_local_host("pg.example"));
    }

    #[test]
    fn redact() {
        assert_eq!(redact_url("postgres://u:secret@h:5432/d"), "postgres://u:***@h:5432/d");
        assert_eq!(redact_url("postgres://h/d"), "postgres://h/d");
    }

    #[test]
    fn pct() {
        assert_eq!(pct_decode("a%2Fb%"), "a/b%");
        assert_eq!(pct_decode("%zz"), "%zz");
    }
}
