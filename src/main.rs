//! MaskForAI: Local HTTP proxy that masks sensitive data in Claude Code
//! requests before forwarding to Anthropic API relay.

use axum::Router;
use maskforai::config::RuntimeConfig;
use maskforai::proxy::ProxyState;
use maskforai::web::{self, WebState};
use std::net::SocketAddr;
use tokio::sync::watch;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

async fn shutdown_signal(tx: watch::Sender<bool>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("Shutdown signal received, draining listeners");
    let _ = tx.send(true);
}

async fn wait_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "maskforai=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let runtime = RuntimeConfig::from_env().expect("Invalid runtime configuration");
    let web_state = (runtime.web_port > 0).then(|| WebState::new(&runtime));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(shutdown_signal(shutdown_tx));

    let mut tasks = Vec::new();

    // Start Web UI on separate port
    let web_port = runtime.web_port;
    if web_port > 0 {
        let web_state = web_state
            .clone()
            .expect("web state must exist when web UI is enabled");
        let web_app = web::web_router(web_state);
        let web_bind = runtime
            .providers
            .first()
            .map(|cfg| cfg.bind.clone())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let web_addr: SocketAddr = format!("{}:{}", web_bind, web_port)
            .parse()
            .expect("Invalid web UI bind address");

        tracing::info!("Web UI available at http://{}", web_addr);

        let web_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let listener = tokio::net::TcpListener::bind(web_addr)
                .await
                .expect("Web UI bind failed");
            axum::serve(listener, web_app)
                .with_graceful_shutdown(wait_shutdown(web_shutdown))
                .await
                .expect("Web UI server failed");
        }));
    }

    for config in runtime.providers.clone() {
        let state = if let Some(web_state) = &web_state {
            ProxyState::new(config.clone()).with_web_state(web_state.clone())
        } else {
            ProxyState::new(config.clone())
        };
        // WebSocket tunnel for Codex `/responses` is only active when provider_type is Openai;
        // other providers go straight to `proxy_handler` inside `openai_smart_proxy`.
        let app = Router::new()
            .fallback(maskforai::proxy::openai_smart_proxy)
            .with_state(state);
        let addr: SocketAddr = format!("{}:{}", config.bind, config.port)
            .parse()
            .expect("Invalid bind address");

        tracing::info!(
            provider = %config.provider_name,
            provider_type = %config.provider_type.as_str(),
            "MaskForAI listening on http://{} (upstream: {})",
            addr,
            config.upstream_url
        );

        let prov_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .expect("Bind failed");
            axum::serve(listener, app)
                .with_graceful_shutdown(wait_shutdown(prov_shutdown))
                .await
                .expect("Server failed");
        }));
    }

    futures::future::join_all(tasks).await;
}
