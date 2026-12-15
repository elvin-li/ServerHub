use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped, run_cmd_raw, tail_lines_file};
use crate::native::launchd::redact_secrets;
use crate::probe::validate_probe_url;
use crate::AppState;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Deserialize)]
pub struct PendingQuery {
    #[serde(default = "default_pending_limit")]
    limit: usize,
}
fn default_pending_limit() -> usize {
    120
}

#[derive(Deserialize)]
pub struct IdsBody {
    #[serde(default)]
    ids: Vec<String>,
}

#[derive(Deserialize)]
pub struct ActionBody {
    action: String,
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_log_lines")]
    lines: usize,
}
fn default_log_lines() -> usize {
    150
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/photoshub/status", get(get_status))
        .route("/api/photoshub/pending-delete", get(pending_delete))
        .route(
            "/api/photoshub/pending-delete/thumb/{asset_id}",
            get(pending_delete_thumb),
        )
        .route("/api/photoshub/pending-delete/remove", post(pending_remove))
        .route("/api/photoshub/action", post(run_action))
        .route("/api/photoshub/config", get(get_config).patch(patch_config))
        .route("/api/photoshub/logs/{name}", get(logs))
}

fn hub_dir() -> PathBuf {
    crate::paths::user_home()
        .unwrap_or_else(|| PathBuf::from("/var/empty"))
        .join("PhotosHub")
}

fn load_cfg() -> Value {
    read_json_capped(&hub_dir().join("config").join("config.json"), 256 * 1024)
        .unwrap_or_else(|| json!({}))
}

fn load_state_json(name: &str) -> Value {
    read_json_capped(&hub_dir().join("state").join(name), 256 * 1024).unwrap_or(Value::Null)
}

fn valid_uuid(id: &str) -> bool {
    let s = id.trim();
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn sanitize_photoshub_cfg(mut cfg: Value) -> Value {
    if let Some(m) = cfg.get_mut("immich").and_then(|v| v.as_object_mut()) {
        let has_key = m
            .get("api_key")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
            || m.get("has_api_key").and_then(|v| v.as_bool()) == Some(true);
        m.insert("has_api_key".to_string(), json!(has_key));
        m.remove("api_key");
    }
    cfg
}

async fn get_status(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let cfg = load_cfg();
    let safe_cfg = sanitize_photoshub_cfg(cfg.clone());
    let hub_exists = hub_dir().is_dir();
    let originals = load_state_json("originals_status.json");
    let orig_ready = originals.get("mounted").and_then(|v| v.as_bool()).unwrap_or(false);
    let people = cfg.get("people").cloned().unwrap_or_else(|| json!({ "yuanbao": "", "erbao": "" }));
    let host_ip = state.config.host_ip();
    Json(json!({
        "ts": chrono::Utc::now().timestamp(),
        "photoshub_ok": hub_exists,
        "installed": hub_exists,
        "hub_dir": hub_dir().to_string_lossy(),
        "config": safe_cfg,
        "originals": originals,
        "bridge": load_state_json("bridge_status.json"),
        "delete_review": load_state_json("delete_review_status.json"),
        "cleanup": load_state_json("cleanup_status.json"),
        "backup": load_state_json("backup_status.json"),
        "external_backup": load_state_json("external_backup_status.json"),
        "inventory": load_state_json("inventory_status.json"),
        "gates": {
            "allow_delete_channel": cfg.pointer("/gates/allow_delete_channel").and_then(|v| v.as_bool()).unwrap_or(false),
            "allow_cleanup": cfg.pointer("/gates/allow_cleanup").and_then(|v| v.as_bool()).unwrap_or(false),
            "originals_ready": orig_ready,
        },
        "people": people,
        "links": {
            "immich": format!("http://{host_ip}:2283"),
            "panel": format!("http://{host_ip}:8086"),
            "handbook": Value::Null,
        },
    }))
}

async fn pending_delete(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<PendingQuery>,
) -> Json<Value> {
    let cfg = load_cfg();
    let immich_url = cfg
        .get("immich")
        .and_then(|v| v.get("base_url"))
        .and_then(|v| v.as_str())
        .unwrap_or("http://127.0.0.1:2283");
    let album_id = cfg
        .get("immich")
        .and_then(|v| v.get("album_pending_delete_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let api_key = cfg
        .get("immich")
        .and_then(|v| v.get("api_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if album_id.is_empty() || api_key.is_empty() || validate_probe_url(immich_url).is_err() {
        return Json(json!({ "assets": [], "count": 0, "total": 0, "gated": true }));
    }
    let url = format!("{}/api/albums/{album_id}", immich_url.trim_end_matches('/'));
    if let Ok(resp) = state
        .http_client
        .get(&url)
        .header("x-api-key", api_key)
        .timeout(Duration::from_secs(6))
        .send()
        .await
    {
        if let Ok(val) = resp.json::<Value>().await {
            let assets = val
                .get("assets")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let total = assets.len();
            let sliced: Vec<Value> = assets.into_iter().take(q.limit.clamp(1, 500)).collect();
            return Json(json!({ "assets": sliced, "count": sliced.len(), "total": total, "gated": false }));
        }
    }
    Json(json!({ "assets": [], "count": 0, "total": 0, "gated": false }))
}

async fn pending_delete_thumb(
    State(state): State<AppState>,
    _auth: AuthContext,
    Path(asset_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !valid_uuid(&asset_id) {
        return Err(ApiError::from_code("photoshub.bad_asset_id"));
    }
    let cfg = load_cfg();
    let immich_url = cfg
        .get("immich")
        .and_then(|v| v.get("base_url"))
        .and_then(|v| v.as_str())
        .unwrap_or("http://127.0.0.1:2283");
    let api_key = cfg
        .get("immich")
        .and_then(|v| v.get("api_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    validate_probe_url(immich_url).map_err(|_| ApiError::from_code("photoshub.bad_url"))?;
    let url = format!(
        "{}/api/assets/{asset_id}/thumbnail",
        immich_url.trim_end_matches('/')
    );
    let resp = state
        .http_client
        .get(&url)
        .header("x-api-key", api_key)
        .timeout(Duration::from_secs(6))
        .send()
        .await
        .map_err(|e| ApiError::with_detail("photoshub.unavailable", e.to_string()))?;
    let ctype = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("image/jpeg")
        .to_string();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| ApiError::with_detail("photoshub.unavailable", e.to_string()))?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, ctype)],
        Body::from(bytes),
    ))
}

async fn pending_remove(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<IdsBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let clean: Vec<String> = body.ids.into_iter().filter(|id| valid_uuid(id)).collect();
    if clean.is_empty() {
        return Ok(Json(json!({ "ok": true, "removed": 0, "failed": [] })));
    }
    let cfg = load_cfg();
    let immich_url = cfg
        .get("immich")
        .and_then(|v| v.get("base_url"))
        .and_then(|v| v.as_str())
        .unwrap_or("http://127.0.0.1:2283");
    let album_id = cfg
        .get("immich")
        .and_then(|v| v.get("album_pending_delete_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let api_key = cfg
        .get("immich")
        .and_then(|v| v.get("api_key"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut ok = true;
    let mut removed = 0usize;
    let mut failed: Vec<Value> = Vec::new();
    if !album_id.is_empty() && !api_key.is_empty() && validate_probe_url(immich_url).is_ok() {
        let url = format!("{}/api/albums/{album_id}/assets", immich_url.trim_end_matches('/'));
        match state
            .http_client
            .delete(&url)
            .header("x-api-key", api_key)
            .json(&json!({ "ids": clean }))
            .timeout(Duration::from_secs(8))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                removed = clean.len();
            }
            Ok(resp) => {
                ok = false;
                let msg = format!("HTTP {}", resp.status().as_u16());
                for id in &clean {
                    failed.push(json!({ "id": id, "error": msg }));
                }
            }
            Err(e) => {
                ok = false;
                let msg = e.to_string();
                for id in &clean {
                    failed.push(json!({ "id": id, "error": msg }));
                }
            }
        }
    }
    Ok(Json(json!({ "ok": ok, "removed": removed, "failed": failed })))
}

async fn run_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ActionBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let args: Vec<&str> = match body.action.as_str() {
        "status" => vec!["status"],
        "originals" => vec!["originals"],
        "sync" => vec!["sync"],
        "doctor" => vec!["doctor"],
        "panel" => vec!["panel"],
        "inbox" => vec!["inbox"],
        "delete-review" => vec!["delete-review"],
        "cleanup" => vec!["cleanup"],
        "external-backup" => vec!["external-backup", "--once"],
        "backup" => vec!["backup"],
        "enable-delete" => vec!["enable-delete"],
        "enable-cleanup" => vec!["enable-cleanup"],
        "configure-people" => vec!["configure-people"],
        other => return Err(ApiError::with_param("photoshub.bad_action", "action", other)),
    };
    let bin = hub_dir().join("bin").join("photoctl");
    if !bin.is_file() {
        return Err(ApiError::from_code("photoshub.not_installed"));
    }
    let (rc, out, err) = run_cmd_raw(&bin.to_string_lossy(), &args, 120).await;
    let stdout_s = redact_secrets(&out);
    let stderr_s = redact_secrets(&err);
    let combined = if stderr_s.is_empty() {
        stdout_s.clone()
    } else {
        format!("{stdout_s}\n{stderr_s}")
    };
    audit::record(&state.paths, "photoshub_action", &auth.username, &auth.client_id, &[("action", json!(body.action))]);
    Ok(Json(json!({
        "ok": rc == 0,
        "action": body.action,
        "stdout": stdout_s,
        "stderr": stderr_s,
        "output": combined,
        "status_after": get_status(State(state), auth).await.0,
    })))
}

async fn get_config(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(sanitize_photoshub_cfg(load_cfg())))
}

async fn patch_config(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let cfg_path = hub_dir().join("config").join("config.json");
    let mut current: Map<String, Value> = load_cfg().as_object().cloned().unwrap_or_default();
    if let Some(patch) = body.as_object() {
        for (k, v) in patch {
            if let (Some(sub_new), Some(sub_cur)) = (v.as_object(), current.get_mut(k).and_then(|x| x.as_object_mut())) {
                for (sk, sv) in sub_new {
                    sub_cur.insert(sk.clone(), sv.clone());
                }
            } else {
                current.insert(k.clone(), v.clone());
            }
        }
    }
    let new_cfg = Value::Object(current);
    let bytes = serde_json::to_vec_pretty(&new_cfg)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&cfg_path, &bytes)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    audit::record(&state.paths, "photoshub_config", &auth.username, &auth.client_id, &[]);
    let mut safe = sanitize_photoshub_cfg(new_cfg);
    if let Some(m) = safe.as_object_mut() {
        m.insert("ok".to_string(), json!(true));
    }
    Ok(Json(safe))
}

async fn logs(
    _auth: AuthContext,
    Path(name): Path<String>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<Value>, ApiError> {
    if !matches!(name.as_str(), "bridge" | "delete" | "cleanup" | "external" | "backup" | "errors") {
        return Err(ApiError::with_param("photoshub.bad_log", "name", name));
    }
    let log_file = hub_dir().join("logs").join(format!("{name}.log"));
    let lines: Vec<String> = tail_lines_file(&log_file, q.lines.clamp(10, 1000), 256 * 1024)
        .into_iter()
        .map(|l| redact_secrets(&l))
        .collect();
    Ok(Json(json!({
        "name": name,
        "path": log_file.to_string_lossy(),
        "lines": lines,
    })))
}
