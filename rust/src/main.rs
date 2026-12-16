use serverhub_core::paths::ServerHubPaths;
use serverhub_core::{auth, build_router, AppState};
use std::env;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::signal;

fn resolve_port() -> u16 {
    env::var("SERVERHUB_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(8086)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 3)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let paths = ServerHubPaths::discover();
    paths.ensure_state_dirs()?;
    // Ensure persistent local-client & session secrets exist cleanly with 0600 permissions
    let _ = auth::local_client_token(&paths);
    let _ = auth::session_secret(&paths);

    let state = AppState::new(paths.clone());
    if auth::setup_required(&state.config) {
        let _ = auth::setup_token(&paths);
    }

    // Warm workload inventory off the request path and run background samplers
    let warmer_state = state.clone();
    tokio::spawn(async move {
        let _ = warmer_state.workloads.full_status(false).await;
    });
    serverhub_core::routes::settings::spawn_background_tasks(state.clone());

    let host = env::var("SERVERHUB_HOST")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = resolve_port();
    let addr: SocketAddr = format!("{host}:{port}").parse()?;

    tracing::info!(
        %addr,
        runtime_root = %paths.runtime_root.display(),
        state_root = %paths.state_root.display(),
        "serverhub-rs listening"
    );

    let listener = TcpListener::bind(addr).await?;
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("serverhub-rs shutting down gracefully");
}
