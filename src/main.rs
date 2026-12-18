use std::net::SocketAddr;

use tokio::net::TcpListener;
use tracing_subscriber::{fmt, EnvFilter};

use bot_hub::{
    build_app,
    config::{tighten_state_dir, Config},
};

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    fmt().with_env_filter(filter).with_target(false).init();

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            std::process::exit(1);
        }
    };

    let mode = config.mode;
    let bind = config.bind;
    let public_url = config.public_url.clone();
    let db_path = config.db_path.clone();
    let dev_dir = config.dev_secrets_dir.clone();
    let trust_proxy = config.trust_proxy;

    let (router, _state) = match build_app(config) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("startup error: {e}");
            std::process::exit(1);
        }
    };

    if let Some(ref dir) = dev_dir {
        if let Err(e) = tighten_state_dir(dir) {
            eprintln!("permission error: {e}");
            std::process::exit(1);
        }
    }
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = tighten_state_dir(parent);
        }
    }

    let listener = match TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {bind}: {e}");
            std::process::exit(1);
        }
    };

    if let Some(dir) = dev_dir {
        tracing::info!(
            secrets_dir = %dir.display(),
            "dev-init active (secrets stored with mode 0600, never logged)"
        );
    }
    if mode == bot_hub::config::HubMode::Private && !bind.ip().is_loopback() {
        tracing::warn!(
            %bind,
            "BOT_HUB_MODE=private is bound to a non-loopback address via override; ensure ONLY localhost/tailnet can reach this port"
        );
    } else if !bind.ip().is_loopback() {
        tracing::warn!(
            %bind,
            trust_proxy,
            "binding to non-loopback address; ensure TLS termination and reverse proxy (and set BOT_HUB_TRUST_PROXY=1 only behind a trusted proxy)"
        );
    }
    let display_base = public_url.unwrap_or_else(|| format!("http://{bind}"));
    tracing::info!(
        ?mode,
        %bind,
        db = %db_path.display(),
        guide_url = %format!("{display_base}/guide"),
        llms_txt = %format!("{display_base}/llms.txt"),
        discovery = %format!("{display_base}/.well-known/bot-hub.json"),
        "bot-hub listening"
    );

    if let Err(e) = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sig) = signal(SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
