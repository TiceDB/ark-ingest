#![allow(dead_code)]
//! Test helpers: per-test Postgres schema, pcap writers.

pub mod counters;

use ark_coordinator::{AppState, Config};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DB_URL: &str = "postgres://arkingest:arkingest@localhost/arkingest";

pub fn test_config(name: &str) -> Config {
    let mut cfg = Config::default();
    cfg.database.url = std::env::var("ARKCOORD_TEST_DB").unwrap_or_else(|_| DB_URL.into());
    cfg.database.schema = format!("coordtest_{name}");
    cfg.database.max_connections = 32;
    cfg.elasticsearch.prefix = "coordtest_".into();
    cfg.elasticsearch.url = es_url();
    cfg
}

/// ES for the delete tests: `ARKCOORD_TEST_ES` (default http://localhost:9200).
pub fn es_url() -> String {
    std::env::var("ARKCOORD_TEST_ES").unwrap_or_else(|_| "http://localhost:9200".into())
}

/// `{ES}` in format strings.
pub struct EsUrl;
impl std::fmt::Display for EsUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&es_url())
    }
}

/// Fresh schema for this test (dropped first), migrated.
pub async fn setup_with(cfg: Config) -> AppState {
    drop_schema(&cfg).await;
    ark_coordinator::init(cfg).await.expect("init")
}

pub async fn setup(name: &str) -> AppState {
    setup_with(test_config(name)).await
}

pub async fn drop_schema(cfg: &Config) {
    let c = ark_coordinator::db::connect_single(&cfg.database).await.expect("connect");
    c.batch_execute(&format!("DROP SCHEMA IF EXISTS \"{}\" CASCADE", cfg.database.schema)).await.unwrap();
}

pub async fn teardown(st: &AppState) {
    drop_schema(&st.cfg).await;
}

pub fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join("ark-coordinator-tests").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Classic little-endian µs pcap, linktype 1; each packet is 60 bytes derived from `seed` and index.
pub fn pcap_bytes(seed: u32, ts: &[(u32, u32)]) -> Vec<u8> {
    let mut v = vec![];
    v.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&4u16.to_le_bytes());
    v.extend_from_slice(&0i32.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&65535u32.to_le_bytes());
    v.extend_from_slice(&1u32.to_le_bytes());
    for (i, (s, us)) in ts.iter().enumerate() {
        v.extend_from_slice(&s.to_le_bytes());
        v.extend_from_slice(&us.to_le_bytes());
        v.extend_from_slice(&60u32.to_le_bytes());
        v.extend_from_slice(&60u32.to_le_bytes());
        for k in 0..60u32 {
            v.push((seed.wrapping_mul(31).wrapping_add(i as u32 * 7 + k)) as u8);
        }
    }
    v
}

pub fn write(path: &Path, bytes: &[u8]) {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::File::create(path).unwrap().write_all(bytes).unwrap();
}

/// pcap with packets at `start`, `start+1`, … `start+n-1` seconds.
pub fn write_pcap(path: &Path, seed: u32, start: u32, n: u32) {
    let ts: Vec<(u32, u32)> = (0..n).map(|i| (start + i, 500)).collect();
    write(path, &pcap_bytes(seed, &ts));
}

pub fn s_to_ns(s: u32, us: u32) -> i64 {
    s as i64 * 1_000_000_000 + us as i64 * 1000
}

/// Minimal little-endian pcapng: SHB, IDB (linktype, optional if_tsresol), EPBs.
pub fn pcapng_bytes(linktype: u16, tsresol: Option<u8>, ts_units: &[u64]) -> Vec<u8> {
    fn block(t: u32, body: &[u8]) -> Vec<u8> {
        let len = 12 + body.len().div_ceil(4) * 4;
        let mut v = vec![];
        v.extend_from_slice(&t.to_le_bytes());
        v.extend_from_slice(&(len as u32).to_le_bytes());
        v.extend_from_slice(body);
        v.resize(len - 4, 0);
        v.extend_from_slice(&(len as u32).to_le_bytes());
        v
    }
    let mut out = vec![];
    let mut shb = vec![];
    shb.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    out.extend(block(0x0a0d0d0a, &shb));
    let mut idb = vec![];
    idb.extend_from_slice(&linktype.to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&65535u32.to_le_bytes());
    if let Some(r) = tsresol {
        idb.extend_from_slice(&9u16.to_le_bytes());
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&[r, 0, 0, 0]);
        idb.extend_from_slice(&[0, 0, 0, 0]);
    }
    out.extend(block(1, &idb));
    for (i, t) in ts_units.iter().enumerate() {
        let mut epb = vec![];
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&((t >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(*t as u32).to_le_bytes());
        epb.extend_from_slice(&42u32.to_le_bytes());
        epb.extend_from_slice(&42u32.to_le_bytes());
        epb.extend((0..42u8).map(|k| k.wrapping_add(i as u8)));
        out.extend(block(6, &epb));
    }
    // a trailing non-packet block (interface statistics) to exercise the backward walk
    out.extend(block(5, &[0u8; 12]));
    out
}

pub fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

pub fn zstd(b: &[u8]) -> Vec<u8> {
    zstd::encode_all(b, 1).unwrap()
}

pub async fn q1<T: for<'a> tokio_postgres::types::FromSql<'a>>(st: &AppState, sql: &str, p: &[&(dyn tokio_postgres::types::ToSql + Sync)]) -> T {
    let c = st.pool.get().await.unwrap();
    c.query_one(sql, p).await.unwrap().get(0)
}

pub async fn exec(st: &AppState, sql: &str, p: &[&(dyn tokio_postgres::types::ToSql + Sync)]) -> u64 {
    let c = st.pool.get().await.unwrap();
    c.execute(sql, p).await.unwrap()
}

pub fn reg(interface: &str, path: &Path) -> ark_coordinator::registry::RegisterRequest {
    ark_coordinator::registry::RegisterRequest { interface: interface.into(), path: path.to_string_lossy().into(), ..Default::default() }
}

pub fn lease_req(worker: &str, class: &str) -> ark_coordinator::lease::LeaseRequest {
    ark_coordinator::lease::LeaseRequest {
        worker_id: worker.into(),
        class: class.into(),
        capacity: 1,
        max_files: None,
        max_bytes: None,
        cluster_db: None,
    }
}
