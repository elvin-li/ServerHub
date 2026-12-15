use crate::audit;
use crate::auth::{AuthContext, AuthKind};
use crate::error::ApiError;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::OnceLock;

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct TailQuery {
    #[serde(default = "default_tail")]
    tail: usize,
}

fn default_tail() -> usize {
    100
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/containers/apple/inventory/{kind}", get(apple_inventory))
        .route(
            "/api/containers/apple/action/{name}/{action}",
            post(apple_action),
        )
        .route("/api/containers/apple/logs/{name}", get(apple_logs))
}

fn valid_apple_name(name: &str) -> Result<(), ApiError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$").unwrap());
    if re.is_match(name) {
        Ok(())
    } else {
        Err(ApiError::from_code("container.bad_container_name"))
    }
}

async fn apple_inventory(
    State(state): State<AppState>,
    _auth: AuthContext,
    Path(kind): Path<String>,
    Query(q): Query<ForceQuery>,
) -> Result<Json<Value>, ApiError> {
    if !matches!(kind.as_str(), "containers" | "image" | "volume" | "network") {
        return Err(ApiError::from_code("container.bad_container_name"));
    }
    let Some(items) = state.workloads.apple.inventory(&kind, q.force).await else {
        return Err(ApiError::from_code("container.apple_unavailable"));
    };
    Ok(Json(json!({ "items": items })))
}

async fn apple_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((name, action)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin || auth.kind != AuthKind::BrowserSession {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    valid_apple_name(&name)?;
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return Err(ApiError::from_code("container.apple_action_failed"));
    }
    state
        .workloads
        .apple
        .container_action(&name, &action)
        .await
        .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?;
    state.workloads.invalidate();
    audit::record(
        &state.paths,
        "container_action",
        &auth.username,
        &auth.client_id,
        &[("action", json!(action)), ("targets", json!(name))],
    );
    Ok(Json(json!({ "ok": true })))
}

async fn apple_logs(
    State(state): State<AppState>,
    _auth: AuthContext,
    Path(name): Path<String>,
    Query(q): Query<TailQuery>,
) -> Result<Json<Value>, ApiError> {
    valid_apple_name(&name)?;
    let out = state
        .workloads
        .apple
        .container_logs(&name, q.tail)
        .await
        .map_err(|_| ApiError::from_code("container.apple_logs_unavailable"))?;
    Ok(Json(json!({ "logs": out })))
}
