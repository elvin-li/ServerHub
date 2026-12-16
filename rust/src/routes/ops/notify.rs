use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped};
use crate::probe::validate_probe_url;
use crate::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Local;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::time::Duration;

#[derive(Deserialize)]
pub struct ChannelBody {
    id: Option<String>,
    #[serde(rename = "type")]
    channel_type: String,
    name: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_min_level")]
    min_level: String,
    #[serde(default = "default_true")]
    notify_resolve: bool,
    #[serde(default)]
    config: Map<String, Value>,
    #[serde(default)]
    secrets: Map<String, Value>,
}
fn default_min_level() -> String {
    "warn".to_string()
}
fn default_true() -> bool {
    true
}

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/alerts/channels",
            get(notify_list_channels).post(notify_create_channel),
        )
        .route(
            "/api/alerts/channels/{cid}",
            put(notify_update_channel).delete(notify_delete_channel),
        )
        .route("/api/alerts/channels/{cid}/test", post(notify_test_channel))
}

fn channel_types_schema() -> Value {
    json!({
        "email": { "fields": ["host", "port", "tls", "username", "from_addr", "to"], "secrets": ["password"], "required": ["host", "to"], "secret_required": [] },
        "ntfy": { "fields": ["server", "topic"], "secrets": ["token"], "required": ["server", "topic"], "secret_required": [] },
        "bark": { "fields": ["server"], "secrets": ["device_key"], "required": ["server"], "secret_required": ["device_key"] },
        "pushover": { "fields": [], "secrets": ["user_key", "api_token"], "required": [], "secret_required": ["user_key", "api_token"] },
        "telegram": { "fields": ["chat_id"], "secrets": ["bot_token"], "required": ["chat_id"], "secret_required": ["bot_token"] },
        "slack": { "fields": [], "secrets": ["webhook_url"], "required": [], "secret_required": ["webhook_url"] },
        "discord": { "fields": [], "secrets": ["webhook_url"], "required": [], "secret_required": ["webhook_url"] },
        "wecom": { "fields": [], "secrets": ["webhook_url"], "required": [], "secret_required": ["webhook_url"] },
        "dingtalk": { "fields": [], "secrets": ["webhook_url", "secret"], "required": [], "secret_required": ["webhook_url"] },
        "feishu": { "fields": [], "secrets": ["webhook_url", "secret"], "required": [], "secret_required": ["webhook_url"] },
        "webhook": { "fields": ["method"], "secrets": ["url", "headers"], "required": [], "secret_required": ["url"] }
    })
}

fn load_notify_secrets(state: &AppState) -> Map<String, Value> {
    read_json_capped(&state.paths.notify_secrets_file(), 256 * 1024)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save_notify_secrets(state: &AppState, map: &Map<String, Value>) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec_pretty(&Value::Object(map.clone()))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&state.paths.notify_secrets_file(), &bytes)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))
}

fn public_channel_view(rec: &Value, all_secrets: &Map<String, Value>) -> Value {
    let cid = rec.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let ctype = rec.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let sec_for = all_secrets.get(cid).and_then(|v| v.as_object());
    let mut has = Map::new();
    if let Some(schema) = channel_types_schema().get(ctype).and_then(|v| v.get("secrets")).and_then(|v| v.as_array()) {
        for sf in schema {
            if let Some(k) = sf.as_str() {
                let present = sec_for
                    .and_then(|m| m.get(k))
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                has.insert(k.to_string(), Value::Bool(present));
            }
        }
    }
    let mut out = rec.as_object().cloned().unwrap_or_default();
    if !out.contains_key("config") {
        let mut cfg = Map::new();
        for (k, v) in &out {
            if !matches!(k.as_str(), "id" | "type" | "name" | "enabled" | "min_level" | "notify_resolve" | "has" | "config") {
                cfg.insert(k.clone(), v.clone());
            }
        }
        out.insert("config".to_string(), Value::Object(cfg));
    }
    out.insert("has".to_string(), Value::Object(has));
    Value::Object(out)
}

fn valid_channel_id(cid: &str) -> bool {
    !cid.is_empty()
        && cid.len() <= 64
        && cid.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
        && (cid.as_bytes()[0].is_ascii_lowercase() || cid.as_bytes()[0].is_ascii_digit())
}

async fn notify_list_channels(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let channels_raw = state
        .config
        .settings()
        .get("notify")
        .and_then(|v| v.get("channels"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let secrets = load_notify_secrets(&state);
    let channels: Vec<Value> = channels_raw
        .iter()
        .map(|c| public_channel_view(c, &secrets))
        .collect();
    Ok(Json(json!({
        "channels": channels,
        "types": channel_types_schema(),
    })))
}

async fn notify_create_channel(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ChannelBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let types = channel_types_schema();
    if types.get(&body.channel_type).is_none() {
        return Err(ApiError::with_param("notify.bad_type", "type", body.channel_type));
    }
    if !matches!(body.min_level.as_str(), "info" | "warn" | "down") {
        return Err(ApiError::from_code("notify.bad_level"));
    }
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
    let cid = body
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("channel-{suffix}"));
    if !valid_channel_id(&cid) {
        return Err(ApiError::from_code("notify.bad_id"));
    }
    for (k, v) in &body.secrets {
        if let Some(u) = v.as_str() {
            if matches!(k.as_str(), "webhook_url" | "url") && !u.is_empty() && validate_probe_url(u).is_err() {
                return Err(ApiError::with_param("notify.bad_url", "field", k.clone()));
            }
        }
    }
    let mut rec = Map::new();
    rec.insert("id".to_string(), json!(cid));
    rec.insert("type".to_string(), json!(body.channel_type));
    rec.insert(
        "name".to_string(),
        json!(body.name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&cid)),
    );
    rec.insert("enabled".to_string(), json!(body.enabled));
    rec.insert("min_level".to_string(), json!(body.min_level));
    rec.insert("notify_resolve".to_string(), json!(body.notify_resolve));
    let mut cfg_map = Map::new();
    for (k, v) in body.config {
        if !v.is_null() {
            cfg_map.insert(k, v);
        }
    }
    rec.insert("config".to_string(), Value::Object(cfg_map));
    let rec_val = Value::Object(rec);

    if !body.secrets.is_empty() {
        let mut all_sec = load_notify_secrets(&state);
        all_sec.insert(cid.clone(), Value::Object(body.secrets));
        save_notify_secrets(&state, &all_sec)?;
    }

    let rec_clone = rec_val.clone();
    let cid_clone = cid.clone();
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let settings = root
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            let notify = settings
                .entry("notify")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("notify");
            let arr = notify
                .entry("channels")
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .expect("channels");
            arr.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(&cid_clone));
            arr.push(rec_clone);
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let all_sec = load_notify_secrets(&state);
    Ok(Json(json!({ "ok": true, "channel": public_channel_view(&rec_val, &all_sec) })))
}

async fn notify_update_channel(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(cid): Path<String>,
    Json(body): Json<ChannelBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_channel_id(&cid) {
        return Err(ApiError::from_code("notify.bad_id"));
    }
    if !matches!(body.min_level.as_str(), "info" | "warn" | "down") {
        return Err(ApiError::from_code("notify.bad_level"));
    }
    if !body.secrets.is_empty() {
        let mut all_sec = load_notify_secrets(&state);
        let entry = all_sec
            .entry(cid.clone())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("entry");
        for (k, v) in body.secrets {
            if v.as_str() == Some("") {
                entry.remove(&k);
            } else if !v.is_null() {
                entry.insert(k, v);
            }
        }
        save_notify_secrets(&state, &all_sec)?;
    }

    let mut rec = Map::new();
    rec.insert("id".to_string(), json!(cid));
    rec.insert("type".to_string(), json!(body.channel_type));
    rec.insert(
        "name".to_string(),
        json!(body.name.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(&cid)),
    );
    rec.insert("enabled".to_string(), json!(body.enabled));
    rec.insert("min_level".to_string(), json!(body.min_level));
    rec.insert("notify_resolve".to_string(), json!(body.notify_resolve));
    let mut cfg_map = Map::new();
    for (k, v) in body.config {
        if !v.is_null() {
            cfg_map.insert(k, v);
        }
    }
    rec.insert("config".to_string(), Value::Object(cfg_map));
    let rec_val = Value::Object(rec);
    let rec_clone = rec_val.clone();
    let cid_clone = cid.clone();
    let found = state
        .config
        .mutate(move |doc| {
            let Some(arr) = doc
                .get_mut("settings")
                .and_then(|v| v.get_mut("notify"))
                .and_then(|v| v.get_mut("channels"))
                .and_then(|v| v.as_array_mut())
            else {
                return Ok(false);
            };
            if let Some(pos) = arr.iter().position(|x| x.get("id").and_then(|v| v.as_str()) == Some(&cid_clone)) {
                arr[pos] = rec_clone;
                Ok(true)
            } else {
                Ok(false)
            }
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    if !found {
        return Err(ApiError::with_param("notify.not_found", "id", cid));
    }
    let all_sec = load_notify_secrets(&state);
    Ok(Json(json!({ "ok": true, "channel": public_channel_view(&rec_val, &all_sec) })))
}

async fn notify_delete_channel(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(cid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let cid_clone = cid.clone();
    let removed = state
        .config
        .mutate(move |doc| {
            let Some(arr) = doc
                .get_mut("settings")
                .and_then(|v| v.get_mut("notify"))
                .and_then(|v| v.get_mut("channels"))
                .and_then(|v| v.as_array_mut())
            else {
                return Ok(false);
            };
            let before = arr.len();
            arr.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(&cid_clone));
            Ok(arr.len() < before)
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    if !removed {
        return Err(ApiError::with_param("notify.not_found", "id", cid));
    }
    let mut all_sec = load_notify_secrets(&state);
    if all_sec.remove(&cid).is_some() {
        let _ = save_notify_secrets(&state, &all_sec);
    }
    Ok(Json(json!({ "ok": true })))
}

async fn notify_test_channel(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(cid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let channels_raw = state
        .config
        .settings()
        .get("notify")
        .and_then(|v| v.get("channels"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let Some(ch) = channels_raw
        .into_iter()
        .find(|c| c.get("id").and_then(|v| v.as_str()) == Some(&cid))
    else {
        return Err(ApiError::with_param("notify.not_found", "id", cid));
    };
    let all_sec = load_notify_secrets(&state);
    let sec = all_sec.get(&cid).and_then(|v| v.as_object());
    let msg = format!("Notification channel test {}", Local::now().format("%H:%M:%S"));
    let url_opt = sec
        .and_then(|m| m.get("webhook_url").or_else(|| m.get("url")))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let mut ok = true;
    let mut detail = format!(
        "Dispatched test to channel {}",
        ch.get("name").and_then(|v| v.as_str()).unwrap_or(&cid)
    );
    if let Some(u) = url_opt {
        if let Ok(resp) = state
            .http_client
            .post(u)
            .timeout(Duration::from_secs(8))
            .json(&json!({ "title": "ServerHub test", "text": msg, "msgtype": "text" }))
            .send()
            .await
        {
            ok = resp.status().is_success();
            detail = format!("HTTP {}", resp.status().as_u16());
        } else {
            ok = false;
            detail = "HTTP delivery failed".to_string();
        }
    }
    Ok(Json(json!({ "ok": ok, "detail": detail, "message": detail })))
}
