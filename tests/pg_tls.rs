//! TLS of the Postgres cluster db client (src/pgdb.rs) against a server with `ssl = on`. Skipped unless
//!   ARK_TEST_PG_TLS=postgres://user:pw@localhost:PORT/db  a server whose pg_hba allows 127.0.0.1 only as
//!                                                        `hostssl` and whose certificate names
//!                                                        `localhost` (not 127.0.0.1)
//!   ARK_TEST_PG_TLS_CA=/path/ca.crt                       the CA that signed it
//!   ARK_TEST_PG_TLS_OTHER_CA=/path/other.crt              (optional) a CA that did not
//! See docs/OUTPUTS.md ("Postgres TLS") for a throwaway cluster made with pg_createcluster.

use ark_ingest::pgdb::{ConnInfo, PgCluster, PgConn};

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn url(base: &str, host: &str, q: &str) -> String {
    let u = base.replacen("@localhost", &format!("@{host}"), 1);
    let sep = if u.contains('?') { '&' } else { '?' };
    format!("{u}{sep}{q}")
}

fn ssl_in_use(u: &str) -> Result<bool, String> {
    let ci = ConnInfo::parse(u)?;
    let mut c = PgConn::connect(&ci).map_err(|e| e.to_string())?;
    let r = c.simple("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").map_err(|e| e.to_string())?;
    Ok(r[0][0].as_deref() == Some("t"))
}

#[test]
fn pg_tls_modes() {
    let (Some(base), Some(ca)) = (env("ARK_TEST_PG_TLS"), env("ARK_TEST_PG_TLS_CA")) else {
        eprintln!("skipped: ARK_TEST_PG_TLS / ARK_TEST_PG_TLS_CA not set");
        return;
    };
    // no ~/.postgresql/root.crt: require stays unverified
    unsafe { std::env::set_var("HOME", "/nonexistent") };
    let lo = "127.0.0.1";
    assert_eq!(ssl_in_use(&url(&base, lo, "sslmode=require")), Ok(true));
    assert_eq!(ssl_in_use(&url(&base, lo, "sslmode=prefer")), Ok(true));
    assert_eq!(ssl_in_use(&url(&base, "localhost", "")), Ok(true), "default prefer");
    // hostssl only: plain is refused, allow retries with TLS
    let e = ssl_in_use(&url(&base, lo, "sslmode=disable")).unwrap_err();
    assert!(e.contains("28000"), "{e}");
    assert_eq!(ssl_in_use(&url(&base, lo, "sslmode=allow")), Ok(true));
    // verify-full: chain and name
    assert_eq!(ssl_in_use(&url(&base, "localhost", &format!("sslmode=verify-full&sslrootcert={ca}"))), Ok(true));
    let e = ssl_in_use(&url(&base, lo, &format!("sslmode=verify-full&sslrootcert={ca}"))).unwrap_err();
    assert!(e.contains("TLS handshake") && e.contains("not valid for"), "{e}");
    // verify-ca: chain only; require with a root certificate verifies the chain too
    assert_eq!(ssl_in_use(&url(&base, lo, &format!("sslmode=verify-ca&sslrootcert={ca}"))), Ok(true));
    assert_eq!(ssl_in_use(&url(&base, lo, &format!("sslmode=require&sslrootcert={ca}"))), Ok(true));
    let e = ssl_in_use(&url(&base, lo, "sslmode=verify-ca")).unwrap_err();
    assert!(e.contains("needs a root certificate"), "{e}");
    if let Some(other) = env("ARK_TEST_PG_TLS_OTHER_CA") {
        for m in ["verify-full", "verify-ca", "require"] {
            let e = ssl_in_use(&url(&base, "localhost", &format!("sslmode={m}&sslrootcert={other}"))).unwrap_err();
            assert!(e.contains("TLS handshake"), "{m}: {e}");
        }
    }
    // the cluster db over verify-full
    let prefix = format!("tlstest{}_", std::process::id());
    let u = url(&base, "localhost", &format!("sslmode=verify-full&sslrootcert={ca}"));
    let pg = PgCluster::new(&u, &prefix, "tlsnode").unwrap();
    assert_eq!(pg.next_sequence("fn-tlsnode").unwrap(), 101);
    let mut c = PgConn::connect(&ConnInfo::parse(&u).unwrap()).unwrap();
    let r = c.simple(&format!("SELECT string_agg(tablename, ',') FROM pg_tables WHERE tablename LIKE '{prefix}%'")).unwrap();
    for t in r[0][0].clone().unwrap_or_default().split(',').filter(|t| !t.is_empty()) {
        c.simple(&format!("DROP TABLE {t}")).unwrap();
    }
}
