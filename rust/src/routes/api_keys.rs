use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped};
use crate::AppState;
use axum::extract::{Path, State};
use axum::routing::{delete, get};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_KEYS: usize = 50;
const MAX_NAME_LEN: usize = 64;

#[derive(Deserialize)]
pub struct ApiKeyCreateBody {
    name: String,
    #[serde(default = "default_member_role")]
    role: String,
    #[serde(default)]
    expires_days: Option<i64>,
}

fn default_member_role() -> String {
    "member".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/api-keys", get(api_keys_list).post(api_keys_create))
        .route("/api/api-keys/{key_id}", delete(api_keys_revoke))
}

fn load_rows(path: &std::path::Path) -> Vec<Value> {
    let Some(val) = read_json_capped(path, 256 * 1024) else {
        return Vec::new();
    };
    match val {
        Value::Array(arr) => arr,
        Value::Object(mut m) => match m.remove("keys") {
            Some(Value::Array(arr)) => arr,
            Some(Value::Object(obj)) => obj.into_values().collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn public_view(row: &Value) -> Value {
    json!({
        "id": row.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        "name": row.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "role": row.get("role").and_then(|v| v.as_str()).unwrap_or("member"),
        "created": row.get("created").cloned().unwrap_or(Value::Null),
        "expires": row.get("expires").cloned().unwrap_or(Value::Null),
        "last_used": row.get("last_used").cloned().unwrap_or(Value::Null),
    })
}

async fn api_keys_list(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let rows = load_rows(&state.paths.api_keys_file());
    let keys: Vec<Value> = rows.iter().map(public_view).collect();
    Ok(Json(json!({ "keys": keys })))
}

async fn api_keys_create(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ApiKeyCreateBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let cleaned = body.name.trim().to_string();
    if cleaned.is_empty() || cleaned.len() > MAX_NAME_LEN {
        return Err(ApiError::from_code("apikeys.name_required"));
    }
    if !matches!(body.role.as_str(), "admin" | "member") {
        return Err(ApiError::from_code("apikeys.bad_role"));
    }
    let now = chrono::Utc::now().timestamp();
    let expires: Option<i64> = match body.expires_days {
        Some(days) => {
            if !(1..=3650).contains(&days) {
                return Err(ApiError::from_code("apikeys.bad_expiry"));
            }
            Some(now + days * 86400)
        }
        None => None,
    };

    let mut rows = load_rows(&state.paths.api_keys_file());
    if rows.len() >= MAX_KEYS {
        return Err(ApiError::from_code("apikeys.too_many"));
    }

    let mut rand_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let plaintext = format!("shk_{}", URL_SAFE_NO_PAD.encode(rand_bytes));
    let digest = hex::encode(Sha256::digest(plaintext.as_bytes()));

    let mut id_bytes = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut id_bytes);
    let kid = format!("ak_{}", hex::encode(id_bytes));

    let record = json!({
        "id": kid,
        "name": cleaned,
        "role": body.role,
        "digest": digest,
        "created": now,
        "expires": expires,
        "last_used": Value::Null,
    });
    rows.push(record.clone());

    let serialized = serde_json::to_vec_pretty(&json!({ "keys": rows }))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&state.paths.api_keys_file(), &serialized)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let pub_rec = public_view(&record);
    audit::record(
        &state.paths,
        "apikey_created",
        &auth.username,
        &auth.client_id,
        &[
            ("kid", pub_rec.get("id").cloned().unwrap_or(Value::Null)),
            ("name", pub_rec.get("name").cloned().unwrap_or(Value::Null)),
            ("role", pub_rec.get("role").cloned().unwrap_or(Value::Null)),
            ("expires", pub_rec.get("expires").cloned().unwrap_or(Value::Null)),
            ("outcome", json!("success")),
        ],
    );

    Ok(Json(json!({
        "ok": true,
        "key": plaintext,
        "record": pub_rec,
    })))
}

async fn api_keys_revoke(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(key_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut rows = load_rows(&state.paths.api_keys_file());
    let Some(idx) = rows
        .iter()
        .position(|r| r.get("id").and_then(|v| v.as_str()) == Some(&key_id))
    else {
        return Err(ApiError::from_code("apikeys.not_found"));
    };
    let removed = rows.remove(idx);
    let serialized = serde_json::to_vec_pretty(&json!({ "keys": rows }))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&state.paths.api_keys_file(), &serialized)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let pub_rec = public_view(&removed);
    audit::record(
        &state.paths,
        "apikey_revoked",
        &auth.username,
        &auth.client_id,
        &[
            ("kid", pub_rec.get("id").cloned().unwrap_or(Value::Null)),
            ("name", pub_rec.get("name").cloned().unwrap_or(Value::Null)),
            ("role", pub_rec.get("role").cloned().unwrap_or(Value::Null)),
            ("outcome", json!("success")),
        ],
    );
    Ok(Json(json!({ "ok": true })))
}
