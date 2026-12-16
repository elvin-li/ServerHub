use crate::auth::AuthContext;
use crate::dto::AuditListResponse;
use crate::error::ApiError;
use crate::native::exec::tail_lines_file;
use crate::native::launchd::redact_secrets;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/audit/auth", get(audit_auth))
        .route("/api/logs", get(logs_sources))
        .route("/api/logs/{source_id}", get(logs_tail))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
}
fn default_audit_limit() -> usize {
    100
}

#[derive(Deserialize)]
pub struct TailQuery {
    #[serde(default = "default_log_lines")]
    lines: usize,
}
fn default_log_lines() -> usize {
    200
}

async fn audit_auth(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<AuditQuery>,
) -> Result<Json<AuditListResponse>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let limit = q.limit.clamp(1, 500);
    let mut entries = Vec::new();
    for item in state.store.list_auth_audit(limit) {
        if let Value::Object(mut obj) = item {
            for (k, v) in obj.iter_mut() {
                let low = k.to_ascii_lowercase();
                if crate::audit::is_secret_key(&low) {
                    *v = json!("***redacted***");
                } else if let Some(s) = v.as_str() {
                    *v = Value::String(redact_secrets(s));
                }
            }
            entries.push(Value::Object(obj));
        }
    }
    let count = entries.len();
    Ok(Json(AuditListResponse {
        entries,
        count,
        max_limit: 500,
        retained_lines: 5000,
    }))
}

fn collect_log_sources(state: &AppState) -> Vec<Value> {
    let mut sources = Vec::new();
    let doc = state.config.load();
    if let Some(arr) = doc.get("log_sources").and_then(|v| v.as_array()) {
        for (i, item) in arr.iter().enumerate() {
            let Some(obj) = item.as_object() else { continue };
            let id = obj
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("cfg-{i}"));
            let name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&id)
                .to_string();
            let raw_path = obj.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if raw_path.is_empty() {
                continue;
            }
            let path = if let Some(rest) = raw_path.strip_prefix("~/") {
                crate::paths::user_home()
                    .map(|h| h.join(rest).to_string_lossy().to_string())
                    .unwrap_or(raw_path)
            } else {
                raw_path
            };
            let p = PathBuf::from(&path);
            let exists = p.is_file();
            let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            sources.push(json!({
                "id": id,
                "name": name,
                "path": path,
                "exists": exists,
                "size": size,
                "size_bytes": size,
            }));
        }
    }
    if let Some(home) = crate::paths::user_home() {
        let log_dir = home.join("Library").join("Logs");
        if let Ok(entries) = std::fs::read_dir(&log_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("log") && p.is_file() {
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    let id = format!("userlog.{fname}");
                    if !sources.iter().any(|s| s.get("path").and_then(|v| v.as_str()) == Some(&p.to_string_lossy())) {
                        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        sources.push(json!({
                            "id": id,
                            "name": fname,
                            "path": p.to_string_lossy(),
                            "exists": true,
                            "size": size,
                            "size_bytes": size,
                        }));
                    }
                }
            }
        }
    }
    sources
}

async fn logs_sources(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(json!({ "sources": collect_log_sources(&state) })))
}

async fn logs_tail(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(source_id): Path<String>,
    Query(q): Query<TailQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let sources = collect_log_sources(&state);
    let Some(src) = sources
        .into_iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&source_id))
    else {
        return Err(ApiError::with_param("logs.not_found", "id", source_id));
    };
    let path_str = src.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let lines_n = q.lines.clamp(10, 2000);
    let raw_lines = tail_lines_file(std::path::Path::new(path_str), lines_n, 256 * 1024);
    let line_count = raw_lines.len();
    let text = redact_secrets(&raw_lines.join("\n"));
    let size = std::fs::metadata(path_str).map(|m| m.len()).unwrap_or(0);
    Ok(Json(json!({
        "id": source_id,
        "name": src.get("name").cloned().unwrap_or(json!("")),
        "path": path_str,
        "size": size,
        "lines": line_count,
        "log": text,
        "text": text,
    })))
}
