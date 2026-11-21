//! Path-convention source (PLAN §4.2.1): periodic full scans of template directories. No inotify —
//! the scan is the source of truth (network filesystems).

use crate::config::ScannerConfig;
use crate::error::Result;
use crate::metrics::inc;
use crate::registry::{self, RegisterRequest};
use crate::state::AppState;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A compiled path template.
#[derive(Debug, Clone)]
pub struct Template {
    pub base: PathBuf,
    re: Regex,
    max_depth: Option<usize>,
}

impl Template {
    pub fn compile(t: &str) -> anyhow::Result<Template> {
        let segs: Vec<&str> = t.trim_start_matches('/').split('/').collect();
        let fixed = segs.iter().take_while(|s| !s.contains(['{', '*', '?'])).count();
        anyhow::ensure!(fixed < segs.len(), "template {t:?} has no pattern part");
        let base = PathBuf::from(format!("/{}", segs[..fixed].join("/")));
        let rel = segs[fixed..].join("/");
        let mut re = String::from("^");
        let b = rel.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'{' => {
                    let end = rel[i..].find('}').map(|e| i + e).ok_or_else(|| anyhow::anyhow!("unclosed {{ in {t:?}"))?;
                    let name = &rel[i + 1..end];
                    re.push_str(&match name {
                        "interface" => "(?P<interface>[^/]+)".to_string(),
                        "yyyy" => r"\d{4}".to_string(),
                        "mm" | "dd" | "hh" => r"\d{2}".to_string(),
                        "any" => "[^/]*".to_string(),
                        alts if alts.contains(',') => {
                            let a: Vec<String> = alts.split(',').map(regex::escape).collect();
                            format!("(?:{})", a.join("|"))
                        }
                        other => anyhow::bail!("unknown placeholder {{{other}}} in {t:?}"),
                    });
                    i = end + 1;
                }
                b'*' if b.get(i + 1) == Some(&b'*') => {
                    if b.get(i + 2) == Some(&b'/') {
                        re.push_str("(?:[^/]+/)*");
                        i += 3;
                    } else {
                        re.push_str(".*");
                        i += 2;
                    }
                }
                b'*' => {
                    re.push_str("[^/]*");
                    i += 1;
                }
                b'?' => {
                    re.push_str("[^/]");
                    i += 1;
                }
                _ => {
                    let ch = rel[i..].chars().next().unwrap();
                    re.push_str(&regex::escape(&ch.to_string()));
                    i += ch.len_utf8();
                }
            }
        }
        re.push('$');
        anyhow::ensure!(re.contains("?P<interface>"), "template {t:?} lacks {{interface}}");
        let max_depth = (!rel.contains("**")).then(|| rel.split('/').count());
        Ok(Template { base, re: Regex::new(&re)?, max_depth })
    }

    /// Interface id if `path` matches.
    pub fn matches(&self, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(&self.base).ok()?.to_str()?;
        self.re.captures(rel).map(|c| c["interface"].to_string())
    }
}

#[derive(Debug, Clone)]
struct Found {
    path: PathBuf,
    interface: String,
    size: u64,
    mtime_ns: i64,
    marker: bool,
}

fn walk(t: &Template, cfg: &ScannerConfig, out: &mut Vec<Found>) {
    let mut stack = vec![(t.base.clone(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let name = e.file_name();
            let Some(name_s) = name.to_str() else { continue };
            if name_s.starts_with('.') {
                continue;
            }
            let path = e.path();
            let Ok(ft) = e.file_type() else { continue };
            let is_dir = ft.is_dir() || (ft.is_symlink() && cfg.follow_symlinks && path.is_dir());
            if is_dir {
                if t.max_depth.is_none_or(|m| depth + 1 < m) {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !cfg.done_marker_suffix.is_empty() && name_s.ends_with(&cfg.done_marker_suffix) {
                continue;
            }
            let Some(interface) = t.matches(&path) else { continue };
            let Ok(md) = std::fs::metadata(&path) else { continue };
            if !md.is_file() {
                continue;
            }
            let mtime_ns = md
                .modified()
                .ok()
                .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            let marker = !cfg.done_marker_suffix.is_empty()
                && Path::new(&format!("{}{}", path.display(), cfg.done_marker_suffix)).exists();
            out.push(Found { path, interface, size: md.len(), mtime_ns, marker });
        }
    }
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct ScanStats {
    pub seen: usize,
    pub registered: usize,
    pub not_ready: usize,
    pub errors: usize,
}

pub struct Scanner {
    templates: Vec<Template>,
    /// path → (size, mtime, first time this (size, mtime) was seen)
    seen: HashMap<PathBuf, (u64, i64, Instant)>,
    known: HashSet<(PathBuf, u64, i64)>,
}

impl Scanner {
    pub fn new(cfg: &ScannerConfig) -> anyhow::Result<Scanner> {
        let templates = cfg.templates.iter().map(|t| Template::compile(t)).collect::<anyhow::Result<_>>()?;
        Ok(Scanner { templates, seen: HashMap::new(), known: HashSet::new() })
    }

    /// One full scan. A file is ready when its done marker exists, or (unless markers are required)
    /// when size+mtime were unchanged across two scans and mtime (or the first sighting) is at least
    /// `readyQuietSeconds` old.
    pub async fn scan_once(&mut self, st: &AppState) -> Result<ScanStats> {
        let cfg = st.cfg.scanner.clone();
        let templates = self.templates.clone();
        let cfg2 = cfg.clone();
        let found = tokio::task::spawn_blocking(move || {
            let mut out = vec![];
            for t in &templates {
                walk(t, &cfg2, &mut out);
            }
            out
        })
        .await
        .map_err(|e| crate::error::Error::Internal(e.into()))?;

        // Register in name order per interface: readdir order is arbitrary, and a lease granted
        // between two registrations of one pass would otherwise see a later hourly file first
        // (processed before the earlier one, which then arrives "out of order").
        let mut found = found;
        found.sort_by(|a, b| (&a.interface, &a.path).cmp(&(&b.interface, &b.path)));
        let mut stats = ScanStats { seen: found.len(), ..Default::default() };
        let now_ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as i64).unwrap_or(0);
        let quiet = cfg.ready_quiet_seconds;
        let present: HashSet<PathBuf> = found.iter().map(|f| f.path.clone()).collect();
        self.seen.retain(|p, _| present.contains(p));
        for f in found {
            let key = (f.path.clone(), f.size, f.mtime_ns);
            if self.known.contains(&key) {
                continue;
            }
            let prev = self.seen.get(&f.path).copied();
            let ready = if f.marker {
                true
            } else if cfg.require_done_marker {
                false
            } else {
                match prev {
                    Some((s, m, since)) if s == f.size && m == f.mtime_ns => {
                        now_ns - f.mtime_ns >= quiet as i64 * 1_000_000_000 || since.elapsed().as_secs() >= quiet
                    }
                    _ => false,
                }
            };
            if !matches!(prev, Some((s, m, _)) if s == f.size && m == f.mtime_ns) {
                self.seen.insert(f.path.clone(), (f.size, f.mtime_ns, Instant::now()));
            }
            if !ready {
                stats.not_ready += 1;
                continue;
            }
            let path_s = f.path.to_string_lossy().to_string();
            let c = st.pool.get().await?;
            let exists = c
                .query_opt(
                    "SELECT 1 FROM files_ledger WHERE path = $1 AND size = $2 AND mtime_ns = $3 LIMIT 1",
                    &[&path_s, &(f.size as i64), &f.mtime_ns],
                )
                .await?
                .is_some();
            let tomb = c
                .query_opt(
                    "SELECT 1 FROM interface_tombstones WHERE interface_id = $1
                       AND deleted_at >= to_timestamp($2::float8 / 1e9)",
                    &[&f.interface, &(f.mtime_ns as f64)],
                )
                .await?
                .is_some();
            drop(c);
            if exists || tomb {
                self.known.insert(key);
                continue;
            }
            let req = RegisterRequest { interface: f.interface.clone(), path: path_s.clone(), ..Default::default() };
            match registry::register(st, req, "scanner").await {
                Ok(r) => {
                    if !r.existing {
                        stats.registered += 1;
                    }
                    self.known.insert(key);
                    self.seen.remove(&f.path);
                }
                Err(e) => {
                    stats.errors += 1;
                    inc(&st.metrics.scan_errors);
                    tracing::warn!(path = %path_s, "registration failed: {e}");
                }
            }
        }
        inc(&st.metrics.scans);
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn template() {
        let t = Template::compile("/data/incoming/{interface}/**/*.{pcap,pcapng,pcap.gz,pcap.zst}").unwrap();
        assert_eq!(t.base, PathBuf::from("/data/incoming"));
        assert_eq!(t.matches(Path::new("/data/incoming/eth0/2025/01/02/a.pcap")).as_deref(), Some("eth0"));
        assert_eq!(t.matches(Path::new("/data/incoming/eth0/a.pcap.zst")).as_deref(), Some("eth0"));
        assert_eq!(t.matches(Path::new("/data/incoming/eth0/a.pcap.tmp")), None);
        assert_eq!(t.matches(Path::new("/data/other/eth0/a.pcap")), None);
        let t2 = Template::compile("/d/{yyyy}/{interface}/{any}.pcap").unwrap();
        assert_eq!(t2.matches(Path::new("/d/2025/x1/f.pcap")).as_deref(), Some("x1"));
        assert_eq!(t2.matches(Path::new("/d/25/x1/f.pcap")), None);
        assert_eq!(t2.max_depth, Some(3));
    }
}
