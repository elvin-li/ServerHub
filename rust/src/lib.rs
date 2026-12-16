pub mod audit;
pub mod auth;
pub mod config;
pub mod dto;
pub mod error;
pub mod middleware;
pub mod native;
pub mod paths;
pub mod probe;
pub mod routes;
pub mod store;

use auth::AuthLimiter;
use config::ConfigStore;
use native::apple_container::AppleContainerClient;
use native::launchd::LaunchdManager;
use native::ports::PortScanner;
use native::workloads::WorkloadsEngine;
use paths::ServerHubPaths;
use reqwest::Client;
use routes::containers::StackJobsState;
use routes::ollama::OllamaPullState;
use routes::status::MaintenanceRunner;
use routes::vms::VmConsoleTickets;
use std::sync::Arc;
use tower_http::compression::predicate::{DefaultPredicate, NotForContentType, Predicate};
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;

#[derive(Clone)]
pub struct AppState {
    pub paths: ServerHubPaths,
    pub config: Arc<ConfigStore>,
    pub store: Arc<store::StateStore>,
    pub limiter: Arc<AuthLimiter>,
    pub workloads: Arc<WorkloadsEngine>,
    pub maintenance: Arc<MaintenanceRunner>,
    pub stack_jobs: Arc<StackJobsState>,
    pub vm_tickets: Arc<VmConsoleTickets>,
    pub ollama_pull: Arc<OllamaPullState>,
    pub http_client: Client,
}

impl AppState {
    pub fn new(paths: ServerHubPaths) -> Self {
        let config = Arc::new(ConfigStore::new(paths.clone()));
        let store = store::StateStore::for_paths(&paths);
        store.migrate_service_policies_from_config(&config);
        let launchd = Arc::new(LaunchdManager::new(paths.clone()));
        let apple = Arc::new(AppleContainerClient::new(paths.clone()));
        let ports = Arc::new(PortScanner::new());
        let http_client = Client::builder()
            .no_proxy()
            .build()
            .unwrap_or_else(|_| Client::new());
        let workloads = Arc::new(WorkloadsEngine::new(
            Arc::clone(&config),
            Arc::clone(&store),
            launchd,
            apple,
            ports,
            http_client.clone(),
        ));
        Self {
            paths,
            config,
            store,
            limiter: Arc::new(AuthLimiter::default()),
            workloads,
            maintenance: Arc::new(MaintenanceRunner::default()),
            stack_jobs: Arc::new(StackJobsState::default()),
            vm_tickets: Arc::new(VmConsoleTickets::default()),
            ollama_pull: Arc::new(OllamaPullState::default()),
            http_client,
        }
    }
}

pub fn build_router(state: AppState) -> axum::Router {
    let assets_dir = state.paths.static_dir.join("assets");
    let compression = CompressionLayer::new()
        .gzip(true)
        .compress_when(DefaultPredicate::new().and(NotForContentType::SSE));

    axum::Router::new()
        .merge(routes::auth::router())
        .merge(routes::accounts::router())
        .merge(routes::api_keys::router())
        .merge(routes::twofa::router())
        .merge(routes::status::router())
        .merge(routes::services::router())
        .merge(routes::apple_containers::router())
        .merge(routes::ops::router())
        .merge(routes::settings::router())
        .merge(routes::unraid_parity::router())
        .merge(routes::storage::router())
        .merge(routes::nas_storage::router())
        .merge(routes::shares::router())
        .merge(routes::files::router())
        .merge(routes::network::router())
        .merge(routes::wireguard::router())
        .merge(routes::cloudflared::router())
        .merge(routes::containers::router())
        .merge(routes::vms::router())
        .merge(routes::modules::router())
        .merge(routes::tools::router())
        .merge(routes::catalog::router())
        .merge(routes::scheduler::router())
        .merge(routes::ollama::router())
        .merge(routes::assistant::router())
        .merge(routes::photoshub::router())
        .merge(routes::terminal::router())
        .nest_service(
            "/assets",
            ServeDir::new(assets_dir)
                .precompressed_br()
                .precompressed_gzip(),
        )
        .fallback(routes::proxy::spa_fallback)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::security_headers_middleware,
        ))
        .layer(compression)
        .with_state(state)
}
