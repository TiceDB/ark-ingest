use ark_coordinator::{Config, api, db, leader};
use std::path::PathBuf;

const USAGE: &str = "usage: ark-coordinator [--config FILE] [serve|migrate|print-default-config|check-config]";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let mut args = std::env::args().skip(1);
    let mut config: Option<PathBuf> = None;
    let mut cmd = "serve".to_string();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => config = Some(args.next().ok_or_else(|| anyhow::anyhow!(USAGE))?.into()),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "serve" | "migrate" | "print-default-config" | "check-config" => cmd = a,
            other => anyhow::bail!("unknown argument {other:?}\n{USAGE}"),
        }
    }
    if cmd == "print-default-config" {
        print!("{}", serde_yaml::to_string(&Config::default())?);
        return Ok(());
    }
    let cfg = match &config {
        Some(p) => Config::load(p)?,
        None => Config::default(),
    };
    match cmd.as_str() {
        "check-config" => {
            print!("{}", serde_yaml::to_string(&cfg)?);
            Ok(())
        }
        "migrate" => {
            let pool = db::make_pool(&cfg.database)?;
            let applied = db::migrate(&pool, &cfg.database).await?;
            println!("applied migrations: {applied:?}");
            Ok(())
        }
        _ => {
            let listen = cfg.listen.clone();
            let lead = cfg.leader.enabled;
            let st = ark_coordinator::init(cfg).await?;
            if lead {
                tokio::spawn(leader::run(st.clone()));
            }
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            tracing::info!("listening on {listen}");
            axum::serve(listener, api::router(st))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
            Ok(())
        }
    }
}
