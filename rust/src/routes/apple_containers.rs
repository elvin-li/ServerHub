use crate::audit;
use crate::auth::{AuthContext, AuthKind};
use crate::error::ApiError;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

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

#[derive(Deserialize)]
pub struct AppleSystemActionBody {
    action: String,
    #[serde(default)]
    prune_kind: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/containers/apple/system",
            get(apple_system_info).post(apple_system_action),
        )
        .route("/api/containers/apple/inventory/{kind}", get(apple_inventory))
        .route(
            "/api/containers/apple/action/{name}/{action}",
            post(apple_action),
        )
        .route("/api/containers/apple/logs/{name}", get(apple_logs))
}

async fn apple_system_info(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let (status, df, builder) = tokio::join!(
        state.workloads.apple.system_status(),
        crate::routes::containers::apple_df_payload(&state),
        state.workloads.apple.builder_status(),
    );
    let engine_up = status
        .as_ref()
        .and_then(|s| s.get("status"))
        .and_then(|v| v.as_str())
        == Some("running");
    Json(json!({
        "engine_up": engine_up,
        "status": status.unwrap_or(Value::Null),
        "df": df,
        "builder": builder,
    }))
}

async fn apple_system_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<AppleSystemActionBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let act = body.action.trim().to_ascii_lowercase();
    let msg = match act.as_str() {
        "start" | "stop" => state
            .workloads
            .apple
            .system_action(&act)
            .await
            .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?,
        "builder_start" => state
            .workloads
            .apple
            .builder_action("start")
            .await
            .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?,
        "builder_stop" => state
            .workloads
            .apple
            .builder_action("stop")
            .await
            .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?,
        "builder_delete" => state
            .workloads
            .apple
            .builder_action("delete")
            .await
            .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?,
        "prune" => {
            let kind = body.prune_kind.as_deref().unwrap_or("system");
            let (ok, out) = crate::routes::containers::apple_prune(&state, kind).await;
            if !ok {
                return Err(ApiError::with_detail("container.apple_action_failed", out));
            }
            out
        }
        _ => return Err(ApiError::with_detail("container.apple_action_failed", "unsupported system action")),
    };
    state.workloads.invalidate();
    audit::record(
        &state.paths,
        "apple_system_action",
        &auth.username,
        &auth.client_id,
        &[("action", json!(act))],
    );
    Ok(Json(json!({ "ok": true, "message": msg.trim() })))
}

fn valid_apple_name(name: &str) -> Result<(), ApiError> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
    if ok {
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
    if !matches!(action.as_str(), "start" | "stop" | "restart" | "remove" | "rm") {
        return Err(ApiError::from_code("container.apple_action_failed"));
    }
    state
        .workloads
        .apple
        .container_action(&name, &action)
        .await
        .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?;
    let reconciled = if matches!(action.as_str(), "remove" | "rm") {
        crate::routes::containers::auto_reconcile_removed_container(
            &state,
            &name,
            &auth.username,
            &auth.client_id,
        )
        .await
    } else {
        None
    };
    state.workloads.invalidate();
    audit::record(
        &state.paths,
        "container_action",
        &auth.username,
        &auth.client_id,
        &[("action", json!(action)), ("targets", json!(name))],
    );
    Ok(Json(json!({ "ok": true, "reconciled": reconciled })))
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
