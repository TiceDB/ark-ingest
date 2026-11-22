//! `<prefix>files` documents, as built by capture/db.c
//! `arkime_db_create_file_full` (POST `/<prefix>files/_doc/<node>-<num>`) and
//! `arkime_db_update_file` (POST `/<prefix>files/_update/<node>-<num>`).

use crate::writer::{FileMeta, FileStats};
use serde_json::{Map, Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

/// Inputs for the creation-time files doc.
#[derive(Clone, Debug)]
pub struct FileDocParams<'a> {
    /// File number from the `fn-<node>` sequence (must be >= 1).
    pub num: u32,
    /// Full path the viewer will `open()`.
    pub name: &'a str,
    pub node: &'a str,
    /// First packet timestamp.
    pub first_sec: u64,
    pub first_usec: u32,
    pub locked: bool,
    /// writer-simple omits `filesize` at creation (only the named-file branch
    /// of create_file_full sets it); pass Some to include it.
    pub filesize: Option<u64>,
    /// `Some("gap0")` when the sessions use gap encoding (Arkime default).
    pub packet_pos_encoding: Option<&'a str>,
    /// `startTimestamp` in ms; None = now.
    pub start_timestamp_ms: Option<u64>,
    /// `localPcapIndex`: path of this file's index (`indexFilename`; set `packet_pos_encoding` to
    /// `Some("localIndex")`).
    pub index_filename: Option<&'a str>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Document id `<node>-<num>`.
pub fn files_doc_id(node: &str, num: u32) -> String {
    format!("{node}-{num}")
}

/// Creation-time files doc. Field order and types follow
/// arkime_db_create_file_full + writer-simple's var args.
pub fn files_doc(p: &FileDocParams, meta: &FileMeta) -> Value {
    let mut m = Map::new();
    m.insert("num".into(), json!(p.num));
    m.insert("name".into(), json!(p.name));
    m.insert("first".into(), json!(p.first_sec));
    m.insert("node".into(), json!(p.node));
    if let Some(fs) = p.filesize {
        m.insert("filesize".into(), json!(fs));
    }
    m.insert("locked".into(), json!(p.locked as u8));
    if let Some(e) = &meta.encryption {
        m.insert("encoding".into(), json!(e.encoding));
        if !e.iv.is_empty() {
            m.insert("iv".into(), json!(e.iv));
        }
        m.insert("dek".into(), json!(e.dek));
        m.insert("kekId".into(), json!(e.kek_id));
        if let Some(de) = e.dek_encoding {
            m.insert("dekEncoding".into(), json!(de));
            m.insert("dekSalt".into(), json!(e.dek_salt));
            m.insert("dekIv".into(), json!(e.dek_iv));
            m.insert("dekTag".into(), json!(e.dek_tag));
        }
    }
    if let Some(enc) = p.packet_pos_encoding {
        m.insert("packetPosEncoding".into(), json!(enc));
    }
    if let Some(bits) = meta.uncompressed_bits {
        m.insert("uncompressedBits".into(), json!(bits));
    }
    if let Some(c) = meta.compression {
        m.insert("compression".into(), json!(c));
    }
    if let Some(f) = p.index_filename {
        m.insert("indexFilename".into(), json!(f));
    }
    m.insert("startTimestamp".into(), json!(p.start_timestamp_ms.unwrap_or_else(now_ms)));
    m.insert("firstTimestamp".into(), json!(p.first_sec * 1000 + p.first_usec as u64 / 1000));
    Value::Object(m)
}

/// Close-time update body `{"doc": {...}}` for `_update/<node>-<num>`.
/// `finish_timestamp_ms` None = now.
pub fn files_close_update(stats: &FileStats, sessions_started: u32, sessions_present: u32, finish_timestamp_ms: Option<u64>) -> Value {
    let mut d = Map::new();
    d.insert("filesize".into(), json!(stats.filesize));
    d.insert("packetsSize".into(), json!(stats.packets_size));
    d.insert("packets".into(), json!(stats.packets));
    d.insert("finishTimestamp".into(), json!(finish_timestamp_ms.unwrap_or_else(now_ms)));
    if stats.packets > 0
        && let Some((s, us)) = stats.last_packet
    {
        d.insert("lastTimestamp".into(), json!(s as u64 * 1000 + us as u64 / 1000));
    }
    d.insert("sessionsStarted".into(), json!(sessions_started));
    d.insert("sessionsPresent".into(), json!(sessions_present));
    json!({ "doc": Value::Object(d) })
}

/// `<dir>/<node>-YYMMDD-<num:08><ext>` as capture names files. The date is
/// computed in UTC from `first_sec` (capture uses localtime; identical on UTC
/// hosts). `ext` is usually [`FileMeta::extension`].
pub fn arkime_file_name(dir: &str, node: &str, first_sec: u64, num: u32, ext: &str) -> String {
    let (y, mo, d) = civil_from_days((first_sec / 86400) as i64);
    let dir = dir.strip_suffix('/').unwrap_or(dir);
    format!("{dir}/{node}-{:02}{mo:02}{d:02}-{num:08}{ext}", y.rem_euclid(100))
}

// Howard Hinnant's days -> civil date.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_name() {
        // 2024-02-29 12:00:00 UTC
        assert_eq!(arkime_file_name("/data/", "n1", 1709208000, 7, ".pcap.zst"), "/data/n1-240229-00000007.pcap.zst");
    }
}
