use std::{net::SocketAddr, time::Duration};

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

    let (router, state) = match build_app(config) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("startup error: {e}");
            std::process::exit(1);
        }
    };
    let cfg = &state.config;
    let bind = cfg.bind;
    let mode = cfg.mode;
    let trust_proxy = cfg.trust_proxy;

    if let Some(ref dir) = cfg.dev_secrets_dir {
        if let Err(e) = tighten_state_dir(dir) {
            eprintln!("permission error: {e}");
            std::process::exit(1);
        }
    }
    if let Some(parent) = cfg.db_path.parent() {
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

    if let Some(ref dir) = cfg.dev_secrets_dir {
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
    let display_base = cfg
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://{bind}"));
    let cleaned = state.run_media_cleanup_once().await;
    if cleaned > 0 {
        tracing::info!(removed = cleaned, "startup media cleanup completed");
    }
    let oauth_cleaned = state.run_oauth_cleanup_once().await;
    if oauth_cleaned > 0 {
        tracing::info!(removed = oauth_cleaned, "startup OAuth cleanup completed");
    }

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let cleanup_state = state.clone();
    let cleanup_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15 * 60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = interval.tick() => {
                    let removed = cleanup_state.run_media_cleanup_once().await;
                    if removed > 0 {
                        tracing::info!(removed, "media cleanup completed");
                    }
                    let oauth_removed = cleanup_state.run_oauth_cleanup_once().await;
                    if oauth_removed > 0 {
                        tracing::info!(removed = oauth_removed, "OAuth cleanup completed");
                    }
                }
            }
        }
    });

    tracing::info!(
        ?mode,
        %bind,
        db = %cfg.db_path.display(),
        media_dir = %cfg.media_dir.display(),
        guide_url = %format!("{display_base}/guide"),
        llms_txt = %format!("{display_base}/llms.txt"),
        discovery = %format!("{display_base}/.well-known/bot-hub.json"),
        "bot-hub listening"
    );

    let serve_res = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    })
    .await;

    let _ = cleanup_handle.await;

    if let Err(e) = serve_res {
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
