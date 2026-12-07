//! mingo.place primary BrowserID IdP.
//!
//! Serves the BrowserID primary-IdP surface for `mingo.place` (discovery doc,
//! `/provision`, `/auth`, cert issuance, handle store) plus the mingo-web SPA
//! same-origin. The broker (browserid.me) discovers this IdP via DNSSEC and
//! loads `/provision` in a hidden iframe to silently mint `<handle>@mingo.place`
//! certs once a mingo session exists. Router construction lives in the library
//! (`mingo_idp::build_router`) so tests can boot the app in-process.

use std::sync::Arc;

use mingo_idp::config::{load_or_generate_keypair, load_or_generate_named_keypair, Config};
use mingo_idp::store::Store;
use mingo_idp::{build_router, AppState, Shared};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mingo_idp=info,tower_http=warn".into()),
        )
        .init();

    let config = Config::from_env();
    let keypair = load_or_generate_keypair(&config.key_file)?;
    tracing::info!(
        domain = %config.domain,
        key_id = %keypair.public_key().key_id(),
        record = %format!("v=browserid2; key={}", keypair.public_key().key_hash()),
        "mingo-idp key loaded (`record` must be the _browserid.{} TXT)",
        config.domain
    );
    if config.agent_provisioning {
        tracing::info!(quota = config.agent_quota, "agent provisioning enabled");
    }
    let poster_key = load_or_generate_named_keypair(
        "MINGO_POSTER_SECRET",
        "MINGO_POSTER_KEY_JSON",
        &config.poster_key_file,
    )?;
    tracing::info!(
        agent = %format!("mingo-poster@{}", config.domain),
        key_id = %poster_key.public_key().key_id(),
        "mingo-poster agent key loaded"
    );
    let store = Store::open(&config.db_path)?;

    let static_dir = config.static_dir.clone();
    let spa_dir = config.spa_dir.clone();
    let bind = config.bind.clone();

    let state: Shared = Arc::new(AppState::new(keypair, poster_key, store, config));
    let app = build_router(state, &static_dir, &spa_dir);

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!("mingo-idp listening on {}", bind);
    axum::serve(listener, app).await?;
    Ok(())
}
