//! Thin blocking HTTP layer over ureq: url rotation, auth, gzip, backoff.

use crate::{EsConfig, Error};
use base64::Engine;
use flate2::{Compression, write::GzEncoder};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

pub(crate) struct Client {
    agent: ureq::Agent,
    urls: Vec<String>,
    next_url: AtomicUsize,
    auth: Option<String>,
    gzip: bool,
    gzip_level: u32,
    backoff_base: Duration,
    backoff_max: Duration,
    rng: AtomicU64,
}

/// Result of one HTTP exchange that reached the server.
pub(crate) struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Bytes actually put on the wire for one request.
pub(crate) struct Sent {
    pub raw: usize,
    pub wire: usize,
}

impl Client {
    pub fn new(cfg: &EsConfig) -> Result<Client, Error> {
        if cfg.urls.is_empty() {
            return Err(Error::Config("no ES url configured".into()));
        }
        let urls: Vec<String> = cfg.urls.iter().map(|u| u.trim_end_matches('/').to_string()).collect();
        for u in &urls {
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                return Err(Error::Config(format!("bad ES url {u:?}")));
            }
        }
        let auth = if let Some(k) = &cfg.api_key {
            Some(format!("ApiKey {k}"))
        } else {
            cfg.basic_auth.as_ref().map(|(u, p)| {
                format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}")))
            })
        };
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(cfg.connect_timeout)
            .timeout(cfg.request_timeout)
            .max_idle_connections_per_host(cfg.max_in_flight_bulks + 4)
            .build();
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15)
            | 1;
        Ok(Client {
            agent,
            urls,
            next_url: AtomicUsize::new(0),
            auth,
            gzip: cfg.gzip,
            gzip_level: cfg.gzip_level.min(9),
            backoff_base: cfg.retry_backoff_base,
            backoff_max: cfg.retry_backoff_max,
            rng: AtomicU64::new(seed),
        })
    }

    fn rand(&self) -> u64 {
        // xorshift64*, lock-free; quality is irrelevant, it's only for jitter
        let mut x = self.rng.load(Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng.store(x, Ordering::Relaxed);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Exponential backoff with jitter for retry round `round` (0-based):
    /// uniformly in [d/2, d] where d = min(base * 2^round, max).
    pub fn backoff(&self, round: u32) -> Duration {
        let d = self
            .backoff_base
            .checked_mul(1u32 << round.min(20))
            .unwrap_or(self.backoff_max)
            .min(self.backoff_max);
        let ms = d.as_millis() as u64;
        if ms < 2 {
            return d;
        }
        Duration::from_millis(ms / 2 + self.rand() % (ms / 2 + 1))
    }

    /// One request, no retry. `Err` = transport failure (connect, timeout, io).
    pub fn request(
        &self,
        method: &str,
        path_and_query: &str,
        content_type: &str,
        body: Option<&[u8]>,
    ) -> Result<(Reply, Sent), String> {
        let i = self.next_url.fetch_add(1, Ordering::Relaxed) % self.urls.len();
        let url = format!("{}{}", self.urls[i], path_and_query);
        let mut req = self.agent.request(method, &url);
        if let Some(a) = &self.auth {
            req = req.set("Authorization", a);
        }
        let result = match body {
            None => (req.call(), Sent { raw: 0, wire: 0 }),
            Some(b) => {
                req = req.set("Content-Type", content_type);
                if self.gzip && b.len() > 256 {
                    let mut enc = GzEncoder::new(Vec::with_capacity(b.len() / 4), Compression::new(self.gzip_level));
                    enc.write_all(b).map_err(|e| e.to_string())?;
                    let z = enc.finish().map_err(|e| e.to_string())?;
                    let sent = Sent { raw: b.len(), wire: z.len() };
                    (req.set("Content-Encoding", "gzip").send_bytes(&z), sent)
                } else {
                    (req.send_bytes(b), Sent { raw: b.len(), wire: b.len() })
                }
            }
        };
        let (res, sent) = result;
        let resp = match res {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => return Err(format!("{url}: {t}")),
        };
        let status = resp.status();
        let mut out = Vec::new();
        // into_reader has no size cap (into_string caps at 10 MB)
        resp.into_reader()
            .read_to_end(&mut out)
            .map_err(|e| format!("{url}: reading response: {e}"))?;
        Ok((Reply { status, body: out }, sent))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_bounds() {
        let cfg = EsConfig {
            retry_backoff_base: Duration::from_millis(250),
            retry_backoff_max: Duration::from_secs(30),
            ..EsConfig::new("http://x:1")
        };
        let c = Client::new(&cfg).unwrap();
        for _ in 0..100 {
            let b = c.backoff(0);
            assert!(b >= Duration::from_millis(125) && b <= Duration::from_millis(250), "{b:?}");
            let b = c.backoff(30);
            assert!(b >= Duration::from_secs(15) && b <= Duration::from_secs(30), "{b:?}");
        }
        assert!(Client::new(&EsConfig::new("localhost:9200")).is_err());
    }
}
