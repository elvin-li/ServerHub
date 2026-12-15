use crate::audit;
use crate::auth::{
    accounts_map, bump_session_epoch, constant_time_eq, create_session_token, is_https_request,
    request_client_id, setup_required, verify_pending_totp_token, AuthContext, AuthKind,
    OptionalPeerAddr, COOKIE_NAME, SESSION_TTL,
};
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped};
use crate::paths::ServerHubPaths;
use crate::AppState;
use axum::extract::State;
use axum::http::header::{HeaderMap, SET_COOKIE};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const RECOVERY_COUNT: usize = 10;
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

#[derive(Deserialize)]
pub struct TotpVerifyBody {
    pending: String,
    code: String,
}

#[derive(Deserialize)]
pub struct TotpCodeBody {
    code: String,
}

#[derive(Deserialize)]
pub struct TotpAdminDisableBody {
    username: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/totp/verify", post(totp_verify))
        .route("/api/auth/totp", get(totp_status))
        .route("/api/auth/totp/enroll", post(totp_enroll))
        .route("/api/auth/totp/confirm", post(totp_confirm))
        .route("/api/auth/totp/disable", post(totp_disable))
        .route("/api/auth/totp/recovery", post(totp_regenerate_recovery))
        .route("/api/auth/totp/admin-disable", post(totp_admin_disable))
}

// ── RFC 3174 SHA-1 + HMAC-SHA1 + RFC 4648 Base32 (for RFC 6238 TOTP) ──────────

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0u8; 64];
    let mut o_pad = [0u8; 64];
    for i in 0..64 {
        i_pad[i] = k_block[i] ^ 0x36;
        o_pad[i] = k_block[i] ^ 0x5C;
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&i_pad);
    inner.extend_from_slice(data);
    let inner_hash = sha1(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&o_pad);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

const B32_ALPHA: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHA[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHA[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

fn base32_decode(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '='))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in cleaned.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => (ch - b'2') + 26,
            _ => return None,
        };
        buf = (buf << 5) | (val as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn hotp(key: &[u8], counter: u64) -> String {
    let mac = hmac_sha1(key, &counter.to_be_bytes());
    let offset = (mac[19] & 0x0F) as usize;
    let bin = ((mac[offset] as u32 & 0x7F) << 24)
        | ((mac[offset + 1] as u32) << 16)
        | ((mac[offset + 2] as u32) << 8)
        | (mac[offset + 3] as u32);
    format!("{:06}", bin % 1_000_000)
}

pub fn totp_code_now(secret: &str) -> Option<String> {
    let key = base32_decode(secret)?;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    Some(hotp(&key, now / 30))
}

fn verify_totp_window(secret: &str, code: &str) -> Option<u64> {
    let supplied: String = code.trim().replace(' ', "");
    if supplied.len() != 6 || !supplied.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let key = base32_decode(secret)?;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let step = now / 30;
    let mut matched = None;
    for cand in step.saturating_sub(1)..=step.saturating_add(1) {
        if constant_time_eq(&hotp(&key, cand), &supplied) {
            matched = Some(cand);
        }
    }
    matched
}

// ── Storage helpers compatible with data/twofa.json ───────────────────────────

fn load_store(paths: &ServerHubPaths) -> Map<String, Value> {
    let Some(Value::Object(map)) = read_json_capped(&paths.twofa_file(), 256 * 1024) else {
        return Map::new();
    };
    map
}

fn save_store(paths: &ServerHubPaths, map: &Map<String, Value>) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec_pretty(&Value::Object(map.clone()))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&paths.twofa_file(), &bytes)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))
}

fn hash_recovery(code: &str) -> String {
    let norm: String = code
        .replace(['-', ' '], "")
        .to_ascii_uppercase();
    hex::encode(Sha256::digest(norm.as_bytes()))
}

fn generate_recovery_codes() -> Vec<String> {
    let mut rng = rand::thread_rng();
    (0..RECOVERY_COUNT)
        .map(|_| {
            let mut s = String::with_capacity(11);
            for i in 0..10 {
                if i == 5 {
                    s.push('-');
                }
                let idx = rng.gen_range(0..RECOVERY_ALPHABET.len());
                s.push(RECOVERY_ALPHABET[idx] as char);
            }
            s
        })
        .collect()
}

fn status_for_user(paths: &ServerHubPaths, username: &str) -> Value {
    let map = load_store(paths);
    let entry = map
        .get(username)
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let enabled = entry.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    let pending = !enabled
        && entry
            .get("pending_secret")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false);
    let recovery_remaining = entry
        .get("recovery")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter(|x| x.is_string()).count())
        .unwrap_or(0);
    let confirmed_at = entry.get("confirmed_at").cloned().unwrap_or(Value::Null);
    json!({
        "enabled": enabled,
        "pending": pending,
        "recovery_remaining": recovery_remaining,
        "confirmed_at": confirmed_at,
    })
}

fn verify_second_factor(paths: &ServerHubPaths, username: &str, code: &str) -> Option<&'static str> {
    let mut map = load_store(paths);
    let entry = map.get_mut(username)?.as_object_mut()?;
    if !entry.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    let secret = entry.get("secret").and_then(|v| v.as_str()).unwrap_or("");
    if let Some(matched) = verify_totp_window(secret, code) {
        let last = entry
            .get("last_counter")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if matched > last {
            entry.insert("last_counter".to_string(), json!(matched));
            let _ = save_store(paths, &map);
            return Some("totp");
        }
        return None;
    }
    let supplied_hash = hash_recovery(code);
    let mut matched_idx: Option<usize> = None;
    if let Some(arr) = entry.get_mut("recovery").and_then(|v| v.as_array_mut()) {
        for (idx, item) in arr.iter().enumerate() {
            if let Some(h) = item.as_str() {
                if constant_time_eq(h, &supplied_hash) {
                    matched_idx = Some(idx);
                }
            }
        }
        if let Some(idx) = matched_idx {
            arr.remove(idx);
            let _ = save_store(paths, &map);
            return Some("recovery");
        }
    }
    None
}

pub fn disable_account(paths: &ServerHubPaths, username: &str) -> bool {
    let mut map = load_store(paths);
    let was = map
        .get(username)
        .and_then(|v| v.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if map.remove(username).is_some() {
        let _ = save_store(paths, &map);
    }
    was
}

fn url_encode_strict(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn require_browser_user(state: &AppState, auth: &AuthContext) -> Result<String, ApiError> {
    if setup_required(&state.config) {
        return Err(ApiError::from_code("auth.setup_required"));
    }
    if auth.kind != AuthKind::BrowserSession {
        return Err(ApiError::from_code("auth.login_required"));
    }
    Ok(auth.username.clone())
}

fn session_cookie(token: &str, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{COOKIE_NAME}={token}; Max-Age={SESSION_TTL}; Path=/; HttpOnly; SameSite=Strict{sec}")
}

// ── HTTP Handlers ─────────────────────────────────────────────────────────────

async fn totp_verify(
    State(state): State<AppState>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    headers: HeaderMap,
    Json(body): Json<TotpVerifyBody>,
) -> Result<impl IntoResponse, ApiError> {
    if setup_required(&state.config) {
        return Err(ApiError::from_code("auth.setup_required"));
    }
    let client = request_client_id(peer_addr, &headers);
    if let Err(retry) = state.limiter.check_and_reserve(&client) {
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }
    let Some(username) = verify_pending_totp_token(&state.paths, &state.config, &body.pending)
    else {
        return Err(ApiError::from_code("auth.totp_pending_invalid"));
    };
    let acct_bucket = format!("totp-account:{username}");
    if let Err(retry) = state.limiter.check_and_reserve(&acct_bucket) {
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }
    let Some(method) = verify_second_factor(&state.paths, &username, &body.code) else {
        audit::record(
            &state.paths,
            "login_failed",
            &username,
            &client,
            &[("outcome", json!("failure")), ("method", json!("totp"))],
        );
        return Err(ApiError::from_code("auth.bad_totp"));
    };
    state.limiter.clear(&client);
    state.limiter.clear(&acct_bucket);

    let tok = create_session_token(&state.paths, &state.config, &username);
    let cookie = session_cookie(&tok, is_https_request(&headers));
    let accts = accounts_map(&state.config);
    let acct = accts.get(&username);
    let role = acct.map(|a| a.role.as_str()).unwrap_or("member");
    let resources = acct.map(|a| a.resources.clone()).unwrap_or_default();

    if method == "recovery" {
        let st = status_for_user(&state.paths, &username);
        audit::record(
            &state.paths,
            "twofa_recovery_used",
            &username,
            &client,
            &[
                ("outcome", json!("success")),
                ("remaining", st.get("recovery_remaining").cloned().unwrap_or(json!(0))),
            ],
        );
    }
    audit::record(
        &state.paths,
        "login_ok",
        &username,
        &client,
        &[("outcome", json!("success")), ("method", json!(method))],
    );
    Ok((
        StatusCode::OK,
        [(SET_COOKIE, cookie)],
        Json(json!({
            "ok": true,
            "username": username,
            "role": role,
            "resources": resources,
            "can_manage": role == "admin",
        })),
    ))
}

async fn totp_status(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    let username = require_browser_user(&state, &auth)?;
    let mut st = status_for_user(&state.paths, &username);
    if let Some(m) = st.as_object_mut() {
        m.insert("username".to_string(), json!(username));
    }
    Ok(Json(st))
}

async fn totp_enroll(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    let username = require_browser_user(&state, &auth)?;
    let mut map = load_store(&state.paths);
    let mut entry = map
        .get(&username)
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    if entry.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(ApiError::from_code("auth.totp_already_enabled"));
    }
    let mut raw = [0u8; 20];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut raw);
    let secret = base32_encode(&raw);
    entry.insert("pending_secret".to_string(), json!(secret));
    map.insert(username.clone(), Value::Object(entry));
    save_store(&state.paths, &map)?;

    let label = url_encode_strict(&format!("ServerHub:{username}"));
    let otpauth_uri = format!(
        "otpauth://totp/{label}?secret={secret}&issuer=ServerHub&algorithm=SHA1&digits=6&period=30"
    );
    let manual: String = secret
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(Json(json!({
        "ok": true,
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "manual_entry": manual,
    })))
}

async fn totp_confirm(
    State(state): State<AppState>,
    auth: AuthContext,
    headers: HeaderMap,
    Json(body): Json<TotpCodeBody>,
) -> Result<impl IntoResponse, ApiError> {
    let username = require_browser_user(&state, &auth)?;
    if let Err(retry) = state.limiter.check_and_reserve(&auth.client_id) {
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }
    let mut map = load_store(&state.paths);
    let entry = map
        .get(&username)
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let enabled = entry.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    let pending = entry
        .get("pending_secret")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if enabled || pending.is_empty() {
        return Err(ApiError::from_code("auth.totp_not_pending"));
    }
    let Some(matched) = verify_totp_window(&pending, &body.code) else {
        return Err(ApiError::from_code("auth.bad_totp"));
    };
    state.limiter.clear(&auth.client_id);

    let codes = generate_recovery_codes();
    let hashed: Vec<Value> = codes.iter().map(|c| json!(hash_recovery(c))).collect();
    map.insert(
        username.clone(),
        json!({
            "secret": pending,
            "enabled": true,
            "confirmed_at": chrono::Utc::now().timestamp(),
            "recovery": hashed,
            "last_counter": matched,
        }),
    );
    save_store(&state.paths, &map)?;

    bump_session_epoch(&state.config, &username);
    let tok = create_session_token(&state.paths, &state.config, &username);
    let cookie = session_cookie(&tok, is_https_request(&headers));
    audit::record(
        &state.paths,
        "twofa_enabled",
        &username,
        &auth.client_id,
        &[("outcome", json!("success"))],
    );
    Ok((
        StatusCode::OK,
        [(SET_COOKIE, cookie)],
        Json(json!({ "ok": true, "recovery_codes": codes })),
    ))
}

async fn totp_disable(
    State(state): State<AppState>,
    auth: AuthContext,
    headers: HeaderMap,
    Json(body): Json<TotpCodeBody>,
) -> Result<impl IntoResponse, ApiError> {
    let username = require_browser_user(&state, &auth)?;
    if let Err(retry) = state.limiter.check_and_reserve(&auth.client_id) {
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }
    let acct_bucket = format!("totp-account:{username}");
    if let Err(retry) = state.limiter.check_and_reserve(&acct_bucket) {
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }
    let st = status_for_user(&state.paths, &username);
    if !st.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(ApiError::from_code("auth.totp_not_enabled"));
    }
    let Some(method) = verify_second_factor(&state.paths, &username, &body.code) else {
        audit::record(
            &state.paths,
            "twofa_disabled",
            &username,
            &auth.client_id,
            &[("outcome", json!("failure")), ("reason", json!("bad_code"))],
        );
        return Err(ApiError::from_code("auth.bad_totp"));
    };
    state.limiter.clear(&auth.client_id);
    state.limiter.clear(&acct_bucket);
    disable_account(&state.paths, &username);
    bump_session_epoch(&state.config, &username);
    let tok = create_session_token(&state.paths, &state.config, &username);
    let cookie = session_cookie(&tok, is_https_request(&headers));
    audit::record(
        &state.paths,
        "twofa_disabled",
        &username,
        &auth.client_id,
        &[("outcome", json!("success")), ("method", json!(method))],
    );
    Ok((StatusCode::OK, [(SET_COOKIE, cookie)], Json(json!({ "ok": true }))))
}

async fn totp_regenerate_recovery(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<TotpCodeBody>,
) -> Result<Json<Value>, ApiError> {
    let username = require_browser_user(&state, &auth)?;
    if let Err(retry) = state.limiter.check_and_reserve(&auth.client_id) {
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }
    let acct_bucket = format!("totp-account:{username}");
    if let Err(retry) = state.limiter.check_and_reserve(&acct_bucket) {
        return Err(ApiError::with_param("auth.rate_limited", "retry", retry));
    }
    let st = status_for_user(&state.paths, &username);
    if !st.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(ApiError::from_code("auth.totp_not_enabled"));
    }
    let Some(method) = verify_second_factor(&state.paths, &username, &body.code) else {
        return Err(ApiError::from_code("auth.bad_totp"));
    };
    state.limiter.clear(&acct_bucket);

    let codes = generate_recovery_codes();
    let mut map = load_store(&state.paths);
    let Some(entry) = map.get_mut(&username).and_then(|v| v.as_object_mut()) else {
        return Err(ApiError::from_code("auth.totp_not_enabled"));
    };
    let hashed: Vec<Value> = codes.iter().map(|c| json!(hash_recovery(c))).collect();
    entry.insert("recovery".to_string(), Value::Array(hashed));
    save_store(&state.paths, &map)?;

    audit::record(
        &state.paths,
        "twofa_recovery_regenerated",
        &username,
        &auth.client_id,
        &[("outcome", json!("success")), ("method", json!(method))],
    );
    Ok(Json(json!({ "ok": true, "recovery_codes": codes })))
}

async fn totp_admin_disable(
    State(state): State<AppState>,
    auth: AuthContext,
    headers: HeaderMap,
    Json(body): Json<TotpAdminDisableBody>,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let target = body.username.trim().to_string();
    if !disable_account(&state.paths, &target) {
        return Err(ApiError::from_code("auth.totp_not_enabled"));
    }
    bump_session_epoch(&state.config, &target);
    let mut hdrs = HeaderMap::new();
    if target == auth.username {
        let tok = create_session_token(&state.paths, &state.config, &auth.username);
        if let Ok(hv) = session_cookie(&tok, is_https_request(&headers)).parse() {
            hdrs.insert(SET_COOKIE, hv);
        }
    }
    audit::record(
        &state.paths,
        "twofa_force_disabled",
        &auth.username,
        &auth.client_id,
        &[("target", json!(target)), ("outcome", json!("success"))],
    );
    Ok((StatusCode::OK, hdrs, Json(json!({ "ok": true }))))
}
