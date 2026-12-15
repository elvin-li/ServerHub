use crate::audit;
use crate::auth::{
    accounts_map, hash_password, twofa_enabled_for, valid_username, AuthContext, MIN_PASSWORD_LENGTH,
};
use crate::error::ApiError;
use crate::AppState;
use axum::extract::{Path, State};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashSet;

const MAX_ACCOUNTS: usize = 32;

#[derive(Deserialize)]
pub struct AccountCreateBody {
    username: String,
    password: String,
    #[serde(default)]
    resources: Vec<String>,
}

#[derive(Deserialize)]
pub struct AccountResourcesBody {
    #[serde(default)]
    resources: Vec<String>,
}

#[derive(Deserialize)]
pub struct AccountPasswordBody {
    new_password: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/auth/accounts",
            get(accounts_list).post(accounts_create),
        )
        .route(
            "/api/auth/accounts/{username}/resources",
            put(accounts_set_resources),
        )
        .route(
            "/api/auth/accounts/{username}/password",
            post(accounts_reset_password),
        )
        .route("/api/auth/accounts/{username}", delete(accounts_delete))
}

fn clean_resources(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in items.iter().take(200) {
        let t = raw.trim().to_string();
        if !t.is_empty() && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

async fn accounts_list(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut views: Vec<Value> = accounts_map(&state.config)
        .into_values()
        .map(|a| {
            let twofa = twofa_enabled_for(&state.paths, &a.username);
            json!({
                "username": a.username,
                "role": a.role,
                "resources": a.resources,
                "twofa_enabled": twofa,
            })
        })
        .collect();
    views.sort_by(|a, b| {
        let ra = a.get("role").and_then(|v| v.as_str()) != Some("admin");
        let rb = b.get("role").and_then(|v| v.as_str()) != Some("admin");
        let ua = a.get("username").and_then(|v| v.as_str()).unwrap_or("");
        let ub = b.get("username").and_then(|v| v.as_str()).unwrap_or("");
        (ra, ua).cmp(&(rb, ub))
    });
    Ok(Json(json!({ "accounts": views })))
}

async fn accounts_create(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<AccountCreateBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let uname = body.username.trim().to_string();
    if !valid_username(&uname) || uname.contains(':') {
        return Err(ApiError::from_code("accounts.bad_username"));
    }
    if body.password.len() < MIN_PASSWORD_LENGTH {
        return Err(ApiError::with_param(
            "auth.password_too_short",
            "min",
            MIN_PASSWORD_LENGTH,
        ));
    }
    let current = accounts_map(&state.config);
    if current.contains_key(&uname) {
        return Err(ApiError::from_code("accounts.exists"));
    }
    if current.len() >= MAX_ACCOUNTS {
        return Err(ApiError::from_code("accounts.too_many"));
    }
    let res_clean = clean_resources(&body.resources);
    let phash = hash_password(&body.password);
    let uname_clone = uname.clone();
    let res_clone = res_clean.clone();

    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let settings = root
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            let auth_obj = settings
                .entry("auth")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("auth");
            let arr = auth_obj
                .entry("accounts")
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .expect("accounts");
            arr.push(json!({
                "username": uname_clone,
                "password_hash": phash,
                "role": "member",
                "resources": res_clone,
            }));
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    audit::record(
        &state.paths,
        "account_created",
        &auth.username,
        &auth.client_id,
        &[
            ("target", json!(uname)),
            ("role", json!("member")),
            ("resources", json!(res_clean)),
            ("outcome", json!("success")),
        ],
    );

    Ok(Json(json!({
        "ok": true,
        "account": {
            "username": uname,
            "role": "member",
            "resources": res_clean,
            "twofa_enabled": false,
        }
    })))
}

async fn accounts_set_resources(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(username): Path<String>,
    Json(body): Json<AccountResourcesBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let accts = accounts_map(&state.config);
    let Some(target) = accts.get(&username) else {
        return Err(ApiError::from_code("accounts.not_found"));
    };
    if target.role == "admin" {
        return Err(ApiError::from_code("accounts.not_member"));
    }
    let cleaned = clean_resources(&body.resources);
    let uname_clone = username.clone();
    let res_clone = cleaned.clone();
    state
        .config
        .mutate(move |doc| {
            let Some(arr) = doc
                .get_mut("settings")
                .and_then(|v| v.get_mut("auth"))
                .and_then(|v| v.get_mut("accounts"))
                .and_then(|v| v.as_array_mut())
            else {
                return Ok(());
            };
            for row in arr.iter_mut() {
                if row.get("username").and_then(|v| v.as_str()) == Some(&uname_clone) {
                    if let Some(m) = row.as_object_mut() {
                        m.insert("resources".to_string(), json!(res_clone));
                    }
                    break;
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    audit::record(
        &state.paths,
        "account_resources_changed",
        &auth.username,
        &auth.client_id,
        &[
            ("target", json!(username)),
            ("resources", json!(cleaned)),
            ("outcome", json!("success")),
        ],
    );
    Ok(Json(json!({ "ok": true, "resources": cleaned })))
}

async fn accounts_reset_password(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(username): Path<String>,
    Json(body): Json<AccountPasswordBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let accts = accounts_map(&state.config);
    let Some(target) = accts.get(&username) else {
        return Err(ApiError::from_code("accounts.not_found"));
    };
    if target.role == "admin" {
        return Err(ApiError::from_code("accounts.not_member"));
    }
    if body.new_password.len() < MIN_PASSWORD_LENGTH {
        return Err(ApiError::with_param(
            "auth.password_too_short",
            "min",
            MIN_PASSWORD_LENGTH,
        ));
    }
    let phash = hash_password(&body.new_password);
    let uname_clone = username.clone();
    state
        .config
        .mutate(move |doc| {
            if let Some(arr) = doc
                .get_mut("settings")
                .and_then(|v| v.get_mut("auth"))
                .and_then(|v| v.get_mut("accounts"))
                .and_then(|v| v.as_array_mut())
            {
                for row in arr.iter_mut() {
                    if row.get("username").and_then(|v| v.as_str()) == Some(&uname_clone) {
                        if let Some(m) = row.as_object_mut() {
                            m.insert("password_hash".to_string(), Value::String(phash));
                        }
                        break;
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    audit::record(
        &state.paths,
        "account_password_reset",
        &auth.username,
        &auth.client_id,
        &[("target", json!(username)), ("outcome", json!("success"))],
    );
    Ok(Json(json!({ "ok": true })))
}

async fn accounts_delete(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(username): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let accts = accounts_map(&state.config);
    let Some(target) = accts.get(&username) else {
        return Err(ApiError::from_code("accounts.not_found"));
    };
    if target.role == "admin" {
        return Err(ApiError::from_code("accounts.not_member"));
    }
    let uname_clone = username.clone();
    state
        .config
        .mutate(move |doc| {
            if let Some(arr) = doc
                .get_mut("settings")
                .and_then(|v| v.get_mut("auth"))
                .and_then(|v| v.get_mut("accounts"))
                .and_then(|v| v.as_array_mut())
            {
                arr.retain(|row| row.get("username").and_then(|v| v.as_str()) != Some(&uname_clone));
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    crate::routes::twofa::disable_account(&state.paths, &username);
    audit::record(
        &state.paths,
        "account_deleted",
        &auth.username,
        &auth.client_id,
        &[("target", json!(username)), ("outcome", json!("success"))],
    );
    Ok(Json(json!({ "ok": true })))
}
