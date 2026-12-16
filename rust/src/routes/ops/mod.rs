mod audit_logs;
mod launcher;
mod notify;
mod power;
mod sites;
mod ups;

pub use power::{collect_power_overview, power_overview_for_parity};
pub use ups::{ups_snapshot, ups_snapshot_for_parity};

use crate::AppState;
use axum::Router;

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(audit_logs::router())
        .merge(launcher::router())
        .merge(sites::router())
        .merge(power::router())
        .merge(ups::router())
        .merge(notify::router())
}
