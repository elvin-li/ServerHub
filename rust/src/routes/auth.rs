use crate::audit;
use crate::auth::{
    accounts_map, auth_enabled, authenticate_request, create_pending_totp_token,
    create_session_token, hash_password, is_https_request, peer_is_direct_loopback,
    request_client_id, session_epoch, setup_required, setup_token, suggested_setup_username,
    twofa_enabled_for, valid_username, verify_account_password, AuthContext, AuthKind,
    OptionalPeerAddr, COOKIE_NAME, MIN_PASSWORD_LENGTH, SESSION_TTL,
};
use crate::error::ApiError;
use crate::AppState;
use axum::extract::State;
use axum::http::header::{HeaderMap, SET_COOKIE};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Deserialize)]
pub struct LoginBody {
    #[serde(default = "default_admin_user")]
    username: String,
    password: String,
}

fn default_admin_user() -> String {
    "admin".to_string()
}

#[derive(Deserialize)]
pub struct SetupBody {
    #[serde(default = "default_admin_user")]
    username: String,
    password: String,
    #[serde(default)]
    setup_token: String,
}

#[derive(Deserialize)]
pub struct ChangePasswordBody {
    username: String,
    current_password: String,
    new_password: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/ready", get(ready))
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/setup-token", get(auth_setup_token))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/auth/change-password", post(auth_change_password))
        .route("/api/auth/sessions/revoke-all", post(auth_revoke_all))
}

async fn ready() -> Json<Value> {
    Json(json!({ "ok": true }))
}

fn session_cookie_header(token: &str, max_age: i64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{COOKIE_NAME}={token}; Max-Age={max_age}; Path=/; HttpOnly; SameSite=Strict{sec}")
}

async fn auth_status(
    State(state): State<AppState>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    headers: HeaderMap,
) -> Json<Value> {
    let setup_req = setup_required(&state.config);
    let auth_res = authenticate_request(&state, &headers, peer_addr, "GET", "/api/auth/status");
    let authenticated = matches!(
        auth_res.as_ref().map(|a| &a.kind),
        Ok(AuthKind::BrowserSession)
    );
    let username = if authenticated {
        auth_res.as_ref().map(|a| a.username.clone()).unwrap_or_default()
    } else if setup_req {
        suggested_setup_username(&state.config)
    } else {
        String::new()
    };
    let is_admin = auth_res.as_ref().map(|a| a.is_admin).unwrap_or(false);
    let role = if authenticated {
        auth_res.as_ref().ok().map(|a| Value::String(a.role.clone())).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    let resources = if authenticated {
        auth_res
            .as_ref()
            .map(|a| a.allowed_resources.clone())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let tok_required = setup_req && !peer_is_direct_loopback(peer_addr, &headers);
    Json(json!({
        "setup_required": setup_req,
        "setup_token_required": tok_required,
        "setup_token_mode": if peer_is_direct_loopback(peer_addr, &headers) { "loopback" } else { "file" },
        "auth_required": auth_enabled(&state.config) || setup_req,
        "authenticated": authenticated,
        "username": username,
        "role": role,
        "resources": resources,
        "can_manage": authenticated && is_admin,
    }))
}

async fn auth_setup_token(
    State(state): State<AppState>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    if !setup_required(&state.config) {
        return Err(ApiError::from_code("auth.already_setup"));
    }
    if !peer_is_direct_loopback(peer_addr, &headers) {
        return Err(ApiError::from_code("auth.setup_token_localhost_only"));
    }
    Ok(Json(json!({
        "setup_token": setup_token(&state.paths),
    })))
}

async fn auth_setup(
    State(state): State<AppState>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    headers: HeaderMap,
    Json(body): Json<SetupBody>,
) -> Result<impl IntoResponse, ApiError> {
    if !setup_required(&state.config) {
        return Err(ApiError::from_code("auth.already_setup"));
    }
    let uname = body.username.trim();
    if !valid_username(uname) || uname.contains(':') {
        return Err(ApiError::from_code("accounts.bad_username"));
    }
    if body.password.len() < MIN_PASSWORD_LENGTH {
        return Err(ApiError::with_param(
            "auth.password_too_short",
            "min",
            MIN_PASSWORD_LENGTH,
        ));
    }
    let client = request_client_id(peer_addr, &headers);
    if !peer_is_direct_loopback(peer_addr, &headers) {
        let expected = setup_token(&state.paths);
        if body.setup_token.trim() != expected {
            audit::record(
                &state.paths,
                "setup_rejected",
                uname,
                &client,
                &[("outcome", json!("failure"))],
            );
            return Err(ApiError::from_code("auth.bad_setup_token"));
        }
    }
    let new_hash = hash_password(&body.password);
    let uname_owned = uname.to_string();
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root object");
            let settings = root
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()));
            if !settings.is_object() {
                *settings = Value::Object(Map::new());
            }
            let auth_val = settings
                .as_object_mut()
                .unwrap()
                .entry("auth")
                .or_insert_with(|| Value::Object(Map::new()));
            if !auth_val.is_object() {
                *auth_val = Value::Object(Map::new());
            }
            let a = auth_val.as_object_mut().unwrap();
            a.insert("enabled".to_string(), Value::Bool(true));
            a.insert("username".to_string(), Value::String(uname_owned));
            a.insert("password_hash".to_string(), Value::String(new_hash));
            a.remove("password");
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let _ = std::fs::remove_file(state.paths.setup_token_file());
    let tok = create_session_token(&state.paths, &state.config, uname);
    let cookie = session_cookie_header(&tok, SESSION_TTL, is_https_request(&headers));
    audit::record(
        &state.paths,
        "setup_claimed",
        uname,
        &client,
        &[("outcome", json!("success"))],
    );
    Ok((
        StatusCode::OK,
        [(SET_COOKIE, cookie)],
        Json(json!({ "ok": true, "username": uname })),
    ))
}

async fn auth_login(
    State(state): State<AppState>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Result<impl IntoResponse, ApiError> {
    if setup_required(&state.config) {
        return Err(ApiError::from_code("auth.setup_required"));
    }
    let client = request_client_id(peer_addr, &headers);
    if let Err(retry) = state.limiter.check_and_reserve(&client) {
        audit::record(
            &state.paths,
            "login_rate_limited",
            body.username.trim(),
            &client,
            &[("outcome", json!("failure")), ("retry_after", json!(retry))],
        );
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }

    let uname = body.username.trim();
    if body.password.is_empty() || !verify_account_password(&state.config, uname, &body.password) {
        audit::record(
            &state.paths,
            "login_failed",
            uname,
            &client,
            &[("outcome", json!("failure"))],
        );
        return Err(ApiError::from_code("auth.bad_credentials"));
    }

    if twofa_enabled_for(&state.paths, uname) {
        state.limiter.release_last(&client);
        let pending = create_pending_totp_token(&state.paths, &state.config, uname);
        return Ok((
            StatusCode::OK,
            HeaderMap::new(),
            Json(json!({
                "ok": false,
                "totp_required": true,
                "pending": pending,
            })),
        ));
    }

    state.limiter.clear(&client);
    let accts = accounts_map(&state.config);
    let acct = accts.get(uname).cloned();
    let tok = create_session_token(&state.paths, &state.config, uname);
    let cookie = session_cookie_header(&tok, SESSION_TTL, is_https_request(&headers));
    audit::record(
        &state.paths,
        "login_ok",
        uname,
        &client,
        &[("outcome", json!("success"))],
    );
    let mut hdrs = HeaderMap::new();
    if let Ok(hv) = cookie.parse() {
        hdrs.insert(SET_COOKIE, hv);
    }
    Ok((
        StatusCode::OK,
        hdrs,
        Json(json!({
            "ok": true,
            "username": uname,
            "role": acct.as_ref().map(|a| a.role.as_str()).unwrap_or("member"),
            "resources": acct.as_ref().map(|a| a.resources.clone()).unwrap_or_default(),
            "can_manage": acct.as_ref().map(|a| a.role == "admin").unwrap_or(false),
        })),
    ))
}

async fn auth_logout(
    State(state): State<AppState>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Ok(ctx) = authenticate_request(&state, &headers, peer_addr, "POST", "/api/auth/logout") {
        let client = request_client_id(peer_addr, &headers);
        audit::record(
            &state.paths,
            "logout",
            &ctx.username,
            &client,
            &[("outcome", json!("success"))],
        );
    }
    let cookie = session_cookie_header("", 0, is_https_request(&headers));
    ([(SET_COOKIE, cookie)], Json(json!({ "ok": true })))
}

async fn auth_change_password(
    State(state): State<AppState>,
    auth: AuthContext,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordBody>,
) -> Result<impl IntoResponse, ApiError> {
    if auth.kind != AuthKind::BrowserSession {
        return Err(ApiError::from_code("auth.login_required"));
    }
    let target = body.username.trim();
    if target.is_empty() {
        return Err(ApiError::from_code("auth.username_required"));
    }
    if !auth.is_admin && target != auth.username {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if body.new_password.len() < MIN_PASSWORD_LENGTH {
        return Err(ApiError::with_param(
            "auth.password_too_short",
            "min",
            MIN_PASSWORD_LENGTH,
        ));
    }
    if !verify_account_password(&state.config, &auth.username, &body.current_password) {
        return Err(ApiError::from_code("auth.bad_credentials"));
    }
    if verify_account_password(&state.config, &auth.username, &body.new_password) {
        return Err(ApiError::from_code("auth.password_reused"));
    }

    let new_hash = hash_password(&body.new_password);
    let cur_user = auth.username.clone();
    let target_owned = target.to_string();
    let is_admin = auth.is_admin;

    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root object");
            let settings = root
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings obj");
            let auth_obj = settings
                .entry("auth")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("auth obj");

            let legacy_name = auth_obj
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("admin")
                .to_string();
            if cur_user == legacy_name || (is_admin && target_owned != cur_user) {
                auth_obj.insert("username".to_string(), Value::String(target_owned.clone()));
                auth_obj.insert("password_hash".to_string(), Value::String(new_hash.clone()));
                auth_obj.remove("password");
            }
            if let Some(arr) = auth_obj.get_mut("accounts").and_then(|v| v.as_array_mut()) {
                for row in arr.iter_mut() {
                    if row.get("username").and_then(|v| v.as_str()) == Some(&cur_user) {
                        if let Some(m) = row.as_object_mut() {
                            m.insert("password_hash".to_string(), Value::String(new_hash.clone()));
                        }
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let tok = create_session_token(&state.paths, &state.config, target);
    let cookie = session_cookie_header(&tok, SESSION_TTL, is_https_request(&headers));
    audit::record(
        &state.paths,
        "password_changed",
        target,
        &auth.client_id,
        &[("outcome", json!("success"))],
    );
    Ok((
        StatusCode::OK,
        [(SET_COOKIE, cookie)],
        Json(json!({ "ok": true, "username": target })),
    ))
}

async fn auth_revoke_all(
    State(state): State<AppState>,
    auth: AuthContext,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    if auth.kind != AuthKind::BrowserSession {
        return Err(ApiError::from_code("auth.login_required"));
    }
    let next_epoch = session_epoch(&state.config, &auth.username).saturating_add(1);
    let uname = auth.username.clone();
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
            let epochs = auth_obj
                .entry("session_epochs")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("epochs");
            epochs.insert(uname, json!(next_epoch));
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let tok = create_session_token(&state.paths, &state.config, &auth.username);
    let cookie = session_cookie_header(&tok, SESSION_TTL, is_https_request(&headers));
    Ok((
        StatusCode::OK,
        [(SET_COOKIE, cookie)],
        Json(json!({ "ok": true })),
    ))
}
