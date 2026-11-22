//! Postgres TLS for the coordinator's connections (its own database and the workers' cluster db),
//! with the libpq `sslmode` semantics of the worker's client (src/pgdb.rs):
//!
//! - `disable`: plain; `allow`: plain first, TLS when the server refuses it (pg_hba `hostssl`);
//!   `prefer` (default): TLS when the server offers it, plain when it doesn't or the handshake fails;
//!   `require`: TLS, the certificate is not checked unless a root certificate is available (then
//!   like `verify-ca`, as libpq); `verify-ca`: chain to `sslrootcert`; `verify-full`: chain and host name.
//! - `sslrootcert`: a PEM file or `system` (the OS bundle: `SSL_CERT_FILE` or the distribution file;
//!   only with `verify-full`, which it implies), default `~/.postgresql/root.crt` when present.
//! - Taken from the URL query (`postgres://...?sslmode=verify-full&sslrootcert=/ca.crt`) or a
//!   `key=value` conninfo, else `PGSSLMODE` / `PGSSLROOTCERT`. For the cluster db (the workers'
//!   `dbUrl`), a remote host without `sslmode` gets `verify-full` + `system` like dev7 db.pg.c.
//! - Unix sockets never use TLS. No client certificates or channel binding.

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio_postgres::config::{Host, SslMode as PgSslMode};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect};
use tokio_postgres::{Client, Config, Socket};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl SslMode {
    fn parse(s: &str) -> anyhow::Result<SslMode> {
        Ok(match s {
            "disable" => SslMode::Disable,
            "allow" => SslMode::Allow,
            "prefer" => SslMode::Prefer,
            "require" => SslMode::Require,
            "verify-ca" => SslMode::VerifyCa,
            "verify-full" => SslMode::VerifyFull,
            o => anyhow::bail!("unknown Postgres sslmode '{o}'"),
        })
    }
}

/// A parsed connection target: the tokio-postgres config (TLS keys removed) and how to connect.
#[derive(Clone)]
pub struct PgTarget {
    pub config: Config,
    pub connector: PgConnector,
}

impl PgTarget {
    /// `cluster`: the workers' cluster db (dev7 remote default `verify-full`).
    pub fn parse(url: &str, cluster: bool) -> anyhow::Result<PgTarget> {
        let (rest, mode, root) = split_tls_keys(url);
        let config: Config = rest.parse().map_err(|e| anyhow::anyhow!("Postgres URL {}: {e}", redact(url)))?;
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let mut mode = mode.or_else(|| env("PGSSLMODE"));
        let mut root = root.or_else(|| env("PGSSLROOTCERT"));
        let hosts = config.get_hosts();
        let unix = !hosts.is_empty() && hosts.iter().all(|h| matches!(h, Host::Unix(_)));
        let remote = hosts.iter().any(|h| matches!(h, Host::Tcp(t) if !is_local_host(t)));
        if cluster && mode.is_none() && remote {
            mode = Some("verify-full".into());
            root.get_or_insert_with(|| "system".into());
        }
        if root.as_deref() == Some("system") {
            match mode.as_deref() {
                None => mode = Some("verify-full".into()),
                Some("verify-full") => {}
                Some(m) => anyhow::bail!("Postgres: weak sslmode \"{m}\" may not be used with sslrootcert=system (use \"verify-full\")"),
            }
        }
        let mut mode = SslMode::parse(mode.as_deref().unwrap_or("prefer"))?;
        if unix {
            mode = SslMode::Disable;
        }
        let default_root = env("HOME").map(|h| format!("{h}/.postgresql/root.crt"));
        let root = root.or_else(|| default_root.clone().filter(|p| std::path::Path::new(p).is_file()));
        let verify = match mode {
            SslMode::VerifyCa | SslMode::VerifyFull => {
                let Some(r) = root else {
                    anyhow::bail!(
                        "Postgres TLS: sslmode={} needs a root certificate: set sslrootcert or put one in {}",
                        if mode == SslMode::VerifyCa { "verify-ca" } else { "verify-full" },
                        default_root.unwrap_or_else(|| "~/.postgresql/root.crt".into())
                    );
                };
                Some((mode == SslMode::VerifyFull, r))
            }
            SslMode::Require => root.map(|r| (false, r)),
            _ => None,
        };
        let tls = MakeRustls::new(verify)?;
        Ok(PgTarget { config, connector: PgConnector { mode, tls } })
    }

    pub async fn connect(&self) -> Result<(Client, JoinHandle<()>), tokio_postgres::Error> {
        self.connector.connect_with(&self.config).await
    }
}

fn is_local_host(h: &str) -> bool {
    h.is_empty() || h == "localhost" || h.starts_with("127.") || h == "::1" || h.starts_with('/')
}

/// `postgres://u:pw@h/db` without the password, for messages.
pub fn redact(url: &str) -> String {
    match (url.find("://"), url.rfind('@')) {
        (Some(s), Some(at)) if at > s => {
            let cred = &url[s + 3..at];
            match cred.split_once(':') {
                Some((u, _)) => format!("{}{u}:***{}", &url[..s + 3], &url[at..]),
                None => url.to_string(),
            }
        }
        _ => url.to_string(),
    }
}

/// Remove `sslmode`, `sslrootcert` and `requiressl` (which tokio-postgres doesn't know in libpq's
/// meaning) from a URL or a `key=value` conninfo.
fn split_tls_keys(url: &str) -> (String, Option<String>, Option<String>) {
    let (mut mode, mut root) = (None, None);
    let mut take = |k: &str, v: String| -> bool {
        match k {
            "sslmode" => mode = Some(v),
            "sslrootcert" => root = Some(v),
            "requiressl" => mode = Some(if v == "1" { "require".into() } else { "prefer".into() }),
            _ => return false,
        }
        true
    };
    let rest = if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        match url.split_once('?') {
            Some((base, q)) => {
                let keep: Vec<&str> = q
                    .split('&')
                    .filter(|kv| {
                        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                        !take(k, pct_decode(v))
                    })
                    .collect();
                if keep.is_empty() { base.to_string() } else { format!("{base}?{}", keep.join("&")) }
            }
            None => url.to_string(),
        }
    } else {
        url.split_whitespace()
            .filter(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                !take(k.trim(), v.trim_matches('\'').to_string())
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    (rest, mode, root)
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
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

/// Connects with the libpq fallbacks of `allow` and `prefer`; usable as a deadpool `Connect`.
#[derive(Clone)]
pub struct PgConnector {
    mode: SslMode,
    tls: MakeRustls,
}

impl PgConnector {
    async fn attempt(&self, cfg: &Config, m: PgSslMode) -> Result<(Client, JoinHandle<()>), tokio_postgres::Error> {
        let mut cfg = cfg.clone();
        cfg.ssl_mode(m);
        let (client, conn) = cfg.connect(self.tls.clone()).await?;
        let h = tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::warn!("postgres connection closed: {e}");
            }
        });
        Ok((client, h))
    }

    pub async fn connect_with(&self, cfg: &Config) -> Result<(Client, JoinHandle<()>), tokio_postgres::Error> {
        match self.mode {
            SslMode::Disable => self.attempt(cfg, PgSslMode::Disable).await,
            // plain first, TLS when the server refuses it (pg_hba hostssl)
            SslMode::Allow => match self.attempt(cfg, PgSslMode::Disable).await {
                Err(e) if e.as_db_error().is_some() => self.attempt(cfg, PgSslMode::Require).await,
                r => r,
            },
            // TLS when offered; a failed handshake retries without (libpq)
            SslMode::Prefer => match self.attempt(cfg, PgSslMode::Prefer).await {
                Err(e) if e.as_db_error().is_none() && e.to_string().contains("TLS") => self.attempt(cfg, PgSslMode::Disable).await,
                r => r,
            },
            _ => self.attempt(cfg, PgSslMode::Require).await,
        }
    }
}

impl deadpool_postgres::Connect for PgConnector {
    fn connect(&self, pg_config: &Config) -> Pin<Box<dyn Future<Output = Result<(Client, JoinHandle<()>), tokio_postgres::Error>> + Send + '_>> {
        let cfg = pg_config.clone();
        Box::pin(async move { self.connect_with(&cfg).await })
    }
}

// ------------------------------------------------------------------------------- rustls glue

/// The OS trust store (OpenSSL's default file).
fn system_bundle() -> Option<String> {
    if let Ok(f) = std::env::var("SSL_CERT_FILE")
        && !f.is_empty()
    {
        return Some(f);
    }
    ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"]
        .iter()
        .find(|p| std::path::Path::new(p).is_file())
        .map(|p| p.to_string())
}

fn roots(path: &str) -> anyhow::Result<RootCertStore> {
    let file = if path == "system" {
        system_bundle().ok_or_else(|| anyhow::anyhow!("Postgres TLS: sslrootcert=system but no system certificate bundle found"))?
    } else {
        path.to_string()
    };
    let mut store = RootCertStore::empty();
    let certs =
        CertificateDer::pem_file_iter(&file).map_err(|e| anyhow::anyhow!("Postgres TLS: couldn't read root certificate file \"{file}\": {e}"))?;
    for c in certs {
        let c = c.map_err(|e| anyhow::anyhow!("Postgres TLS: bad certificate in \"{file}\": {e}"))?;
        let _ = store.add(c);
    }
    anyhow::ensure!(!store.is_empty(), "Postgres TLS: no root certificates in \"{file}\"");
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
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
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
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// tokio-postgres `MakeTlsConnect` over tokio-rustls.
#[derive(Clone)]
pub struct MakeRustls(Arc<rustls::ClientConfig>);

impl MakeRustls {
    /// `verify`: None = no verification, Some((full, sslrootcert)) = chain (+ name when full).
    fn new(verify: Option<(bool, String)>) -> anyhow::Result<MakeRustls> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier: Arc<dyn ServerCertVerifier> = match verify {
            Some((full, root)) => {
                let w = WebPkiServerVerifier::builder_with_provider(Arc::new(roots(&root)?), provider.clone())
                    .build()
                    .map_err(|e| anyhow::anyhow!("Postgres TLS: {e}"))?;
                if full { w } else { Arc::new(CaOnly(w)) }
            }
            None => Arc::new(NoVerify(provider.signature_verification_algorithms)),
        };
        let cfg = rustls::ClientConfig::builder_with_provider(provider as Arc<CryptoProvider>)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("Postgres TLS: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(MakeRustls(Arc::new(cfg)))
    }
}

impl MakeTlsConnect<Socket> for MakeRustls {
    type Stream = RustlsStream<Socket>;
    type TlsConnect = RustlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> io::Result<RustlsConnect> {
        let name = ServerName::try_from(domain.to_string())
            .or_else(|_| ServerName::try_from("localhost".to_string()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS: bad server name {domain}: {e}")))?;
        Ok(RustlsConnect { cfg: self.0.clone(), name, host: domain.to_string() })
    }
}

pub struct RustlsConnect {
    cfg: Arc<rustls::ClientConfig>,
    name: ServerName<'static>,
    host: String,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> TlsConnect<S> for RustlsConnect {
    type Stream = RustlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<RustlsStream<S>>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let s = tokio_rustls::TlsConnector::from(self.cfg)
                .connect(self.name, stream)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("TLS handshake with {}: {e}", self.host)))?;
            Ok(RustlsStream(Box::new(s)))
        })
    }
}

pub struct RustlsStream<S>(Box<tokio_rustls::client::TlsStream<S>>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> tokio_postgres::tls::TlsStream for RustlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_tls_keys() {
        let (u, m, r) = split_tls_keys("postgres://a:b@h:5/db?sslmode=verify-full&application_name=x&sslrootcert=%2Fca.crt");
        assert_eq!((u.as_str(), m.as_deref(), r.as_deref()), ("postgres://a:b@h:5/db?application_name=x", Some("verify-full"), Some("/ca.crt")));
        let (u, m, r) = split_tls_keys("host=h dbname=d sslmode=require sslrootcert=/x");
        assert_eq!((u.as_str(), m.as_deref(), r.as_deref()), ("host=h dbname=d", Some("require"), Some("/x")));
        let (u, m, _) = split_tls_keys("postgres://h/db?requiressl=1");
        assert_eq!((u.as_str(), m.as_deref()), ("postgres://h/db", Some("require")));
    }

    #[test]
    fn modes_and_defaults() {
        let t = PgTarget::parse("postgres://u@db.example.com/x?sslmode=disable", true).unwrap();
        assert_eq!(t.connector.mode, SslMode::Disable);
        assert!(PgTarget::parse("postgres://u@localhost/x?sslmode=bogus", false).is_err());
        assert!(PgTarget::parse("postgres://u@localhost/x?sslmode=require&sslrootcert=system", false).is_err());
        assert!(PgTarget::parse("postgres://u@localhost/x?sslmode=verify-ca&sslrootcert=/nonexistent/ca.crt", false).is_err());
        let t = PgTarget::parse("postgres://u@localhost/x", true).unwrap();
        assert_eq!(t.connector.mode, SslMode::Prefer);
        let t = PgTarget::parse("postgres://u@/x?host=/var/run/postgresql&sslmode=require", false).unwrap();
        assert_eq!(t.connector.mode, SslMode::Disable, "unix socket");
        assert_eq!(redact("postgres://u:secret@h/db"), "postgres://u:***@h/db");
    }
}
