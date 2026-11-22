//! TLS of the coordinator's Postgres connections (pgtls.rs). Skipped unless
//!   ARKCOORD_TEST_PG_TLS=postgres://user:pw@localhost:PORT/db  a server whose pg_hba allows 127.0.0.1
//!                                                             only as `hostssl` and whose certificate
//!                                                             names `localhost` (not 127.0.0.1)
//!   ARKCOORD_TEST_PG_TLS_CA=/path/ca.crt                       the CA that signed it
//!   ARKCOORD_TEST_PG_TLS_OTHER_CA=/path/other.crt              (optional) a CA that did not
//! The coordinator database and the cluster db (`clusterDbUrl`) then run over verify-full.
mod common;

use ark_coordinator::pgtls::PgTarget;

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn url(base: &str, host: &str, q: &str) -> String {
    let u = base.replacen("@localhost", &format!("@{host}"), 1);
    let sep = if u.contains('?') { '&' } else { '?' };
    if q.is_empty() { u } else { format!("{u}{sep}{q}") }
}

async fn ssl_in_use(u: &str, cluster: bool) -> Result<bool, String> {
    let t = PgTarget::parse(u, cluster).map_err(|e| format!("{e:#}"))?;
    let (c, _h) = t.connect().await.map_err(|e| format!("{:#}", anyhow::Error::from(e)))?;
    let r = c.query_one("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", &[]).await.map_err(|e| e.to_string())?;
    Ok(r.get::<_, bool>(0))
}

#[tokio::test]
async fn coordinator_pg_tls() {
    let (Some(base), Some(ca)) = (env("ARKCOORD_TEST_PG_TLS"), env("ARKCOORD_TEST_PG_TLS_CA")) else {
        eprintln!("skipped: ARKCOORD_TEST_PG_TLS / ARKCOORD_TEST_PG_TLS_CA not set");
        return;
    };
    // no ~/.postgresql/root.crt: require stays unverified
    unsafe { std::env::set_var("HOME", "/nonexistent") };
    let lo = "127.0.0.1";
    assert_eq!(ssl_in_use(&url(&base, lo, "sslmode=require"), false).await, Ok(true));
    assert_eq!(ssl_in_use(&url(&base, lo, "sslmode=prefer"), false).await, Ok(true));
    assert_eq!(ssl_in_use(&url(&base, "localhost", ""), false).await, Ok(true), "default prefer");
    assert_eq!(ssl_in_use(&url(&base, "localhost", ""), true).await, Ok(true), "cluster db, local: prefer");
    // hostssl only: plain is refused, allow retries with TLS
    let e = ssl_in_use(&url(&base, lo, "sslmode=disable"), false).await.unwrap_err();
    assert!(e.contains("28000") || e.contains("no pg_hba.conf entry"), "{e}");
    assert_eq!(ssl_in_use(&url(&base, lo, "sslmode=allow"), false).await, Ok(true));
    // verify-full: chain and name
    assert_eq!(ssl_in_use(&url(&base, "localhost", &format!("sslmode=verify-full&sslrootcert={ca}")), false).await, Ok(true));
    let e = ssl_in_use(&url(&base, lo, &format!("sslmode=verify-full&sslrootcert={ca}")), true).await.unwrap_err();
    assert!(e.contains("not valid for"), "{e}");
    // verify-ca: chain only; require with a root certificate verifies the chain too
    assert_eq!(ssl_in_use(&url(&base, lo, &format!("sslmode=verify-ca&sslrootcert={ca}")), false).await, Ok(true));
    assert_eq!(ssl_in_use(&url(&base, lo, &format!("sslmode=require&sslrootcert={ca}")), false).await, Ok(true));
    let e = ssl_in_use(&url(&base, lo, "sslmode=verify-ca"), false).await.unwrap_err();
    assert!(e.contains("needs a root certificate"), "{e}");
    if let Some(other) = env("ARKCOORD_TEST_PG_TLS_OTHER_CA") {
        for m in ["verify-full", "verify-ca", "require"] {
            let e = ssl_in_use(&url(&base, "localhost", &format!("sslmode={m}&sslrootcert={other}")), false).await.unwrap_err();
            assert!(e.contains("TLS handshake") && (e.contains("UnknownIssuer") || e.contains("BadSignature")), "{m}: {e}");
        }
    }
    // the coordinator database (migrations, leases) and the cluster db over verify-full
    let full = url(&base, "localhost", &format!("sslmode=verify-full&sslrootcert={ca}"));
    let mut cfg = common::test_config("pgtls");
    cfg.database.url = full.clone();
    cfg.elasticsearch.prefix = "ctcnt_tls_".into();
    cfg.elasticsearch.cluster_db_url = Some(full);
    cfg.interfaces.insert(
        "tls".into(),
        ark_coordinator::config::InterfaceOverride { policies: Some(serde_json::json!({"partitions": 2})), ..Default::default() },
    );
    let st = common::setup_with(cfg).await;
    let c = st.pool.get().await.unwrap();
    let ssl: bool = c.query_one("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", &[]).await.unwrap().get(0);
    assert!(ssl, "pool connection over TLS");
    drop(c);
    common::counters::run_coordinator_applies(&st, "tls").await;
    common::teardown(&st).await;
}
