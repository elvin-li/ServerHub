use crate::config::ConfigStore;
use crate::error::ApiError;
use crate::paths::ServerHubPaths;
use crate::AppState;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

type HmacSha256 = Hmac<Sha256>;

pub const COOKIE_NAME: &str = "serverhub_session";
pub const LOCAL_TOKEN_HEADER: &str = "x-serverhub-local-token";
pub const MIN_PASSWORD_LENGTH: usize = 10;
pub const SESSION_TTL: i64 = 7 * 24 * 3600;
pub const PENDING_TOTP_TTL: i64 = 300;
const PENDING_TOTP_MARK: &str = "totp-pending";
const ROLE_ADMIN: &str = "admin";
const ROLE_MEMBER: &str = "member";
const LOGIN_WINDOW_SECS: f64 = 300.0;
const LOGIN_MAX_ATTEMPTS: usize = 5;
const LOGIN_MAX_BUCKETS: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub resources: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthKind {
    BrowserSession,
    ApiKey,
    LocalClient,
    LocalhostExempt,
}

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub username: String,
    pub role: String,
    pub is_admin: bool,
    pub kind: AuthKind,
    pub client_id: String,
    pub allowed_resources: Vec<String>,
}

#[derive(Default)]
pub struct AuthLimiter {
    attempts: Mutex<HashMap<String, Vec<Instant>>>,
}

impl AuthLimiter {
    pub fn check_and_reserve(&self, client: &str) -> Result<(), u64> {
        let now = Instant::now();
        let window = Duration::from_secs_f64(LOGIN_WINDOW_SECS);
        let mut guard = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > LOGIN_MAX_BUCKETS {
            guard.retain(|_, ts| ts.iter().any(|t| now.duration_since(*t) < window));
        }
        let entries = guard.entry(client.to_string()).or_default();
        entries.retain(|t| now.duration_since(*t) < window);
        if entries.len() >= LOGIN_MAX_ATTEMPTS {
            let oldest = entries[0];
            let retry = window
                .saturating_sub(now.duration_since(oldest))
                .as_secs()
                .max(1);
            return Err(retry);
        }
        entries.push(now);
        Ok(())
    }

    pub fn release_last(&self, client: &str) {
        let mut guard = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entries) = guard.get_mut(client) {
            entries.pop();
        }
    }

    pub fn clear(&self, client: &str) {
        let mut guard = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(client);
    }
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let params = scrypt::Params::new(14, 8, 1, 32).expect("valid scrypt params");
    let mut dk = [0u8; 32];
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk).expect("scrypt");
    format!(
        "scrypt$16384$8$1${}${}",
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(dk)
    )
}

pub fn verify_scrypt(encoded: &str, password: &str) -> bool {
    let parts: Vec<&str> = encoded.splitn(6, '$').collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let Ok(n) = parts[1].parse::<u64>() else {
        return false;
    };
    if !n.is_power_of_two() || n < 2 {
        return false;
    }
    let log_n = n.trailing_zeros() as u8;
    let Ok(r) = parts[2].parse::<u32>() else {
        return false;
    };
    let Ok(p) = parts[3].parse::<u32>() else {
        return false;
    };
    let Ok(salt) = decode_b64_urlsafe(parts[4]) else {
        return false;
    };
    let Ok(expected) = decode_b64_urlsafe(parts[5]) else {
        return false;
    };
    let Ok(params) = scrypt::Params::new(log_n, r, p, expected.len()) else {
        return false;
    };
    let mut actual = vec![0u8; expected.len()];
    if scrypt::scrypt(password.as_bytes(), &salt, &params, &mut actual).is_err() {
        return false;
    }
    actual.as_slice().ct_eq(expected.as_slice()).into()
}

fn decode_b64_urlsafe(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(raw.trim_end_matches('='))
}

fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        let mut buf = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut buf);
        hash_password(&URL_SAFE_NO_PAD.encode(buf))
    })
}

pub fn auth_cfg(cfg: &ConfigStore) -> Map<String, Value> {
    cfg.settings()
        .get("auth")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default()
}

pub fn auth_enabled(cfg: &ConfigStore) -> bool {
    let a = auth_cfg(cfg);
    a.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true)
}

pub fn allow_localhost(cfg: &ConfigStore) -> bool {
    let a = auth_cfg(cfg);
    a.get("allow_localhost")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn accounts_map(cfg: &ConfigStore) -> HashMap<String, Account> {
    let a = auth_cfg(cfg);
    let mut out = HashMap::new();
    let legacy_name = a
        .get("username")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin")
        .to_string();
    let legacy_hash = a
        .get("password_hash")
        .or_else(|| a.get("password"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !legacy_hash.is_empty() && !legacy_name.contains(':') {
        out.insert(
            legacy_name.clone(),
            Account {
                username: legacy_name,
                password_hash: legacy_hash,
                role: ROLE_ADMIN.to_string(),
                resources: Vec::new(),
            },
        );
    }

    if let Some(rows) = a.get("accounts").and_then(|v| v.as_array()) {
        for row in rows {
            let Some(obj) = row.as_object() else {
                continue;
            };
            let Some(uname) = obj
                .get("username")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains(':'))
            else {
                continue;
            };
            let phash = obj
                .get("password_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let role = obj
                .get("role")
                .and_then(|v| v.as_str())
                .map(|r| if r == ROLE_ADMIN { ROLE_ADMIN } else { ROLE_MEMBER })
                .unwrap_or(ROLE_MEMBER)
                .to_string();
            let resources = obj
                .get("resources")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            out.insert(
                uname.to_string(),
                Account {
                    username: uname.to_string(),
                    password_hash: phash,
                    role,
                    resources,
                },
            );
        }
    }
    out
}

pub fn setup_required(cfg: &ConfigStore) -> bool {
    let a = auth_cfg(cfg);
    if !accounts_map(cfg).is_empty() {
        return false;
    }
    let has_hash = a
        .get("password_hash")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let legacy = a
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let has_legacy = !legacy.is_empty() && legacy != "change-me";
    !(has_hash || has_legacy)
}

pub fn suggested_setup_username(cfg: &ConfigStore) -> String {
    let a = auth_cfg(cfg);
    let raw = a
        .get("username")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains(':'))
        .unwrap_or("admin");
    raw.to_string()
}

pub fn valid_username(username: &str) -> bool {
    let b = username.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'@' | b'+' | b'-'))
}

pub fn session_epoch(cfg: &ConfigStore, username: &str) -> u64 {
    let a = auth_cfg(cfg);
    let Some(epochs) = a.get("session_epochs").and_then(|v| v.as_object()) else {
        return 0;
    };
    epochs
        .get(username)
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
}

pub fn account_session_version(cfg: &ConfigStore, accts: &HashMap<String, Account>, username: &str) -> String {
    let basis_hash = accts
        .get(username)
        .map(|a| a.password_hash.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("legacy");
    let epoch = session_epoch(cfg, username);
    let basis = if epoch > 0 {
        format!("{basis_hash}|{epoch}")
    } else {
        basis_hash.to_string()
    };
    let digest = Sha256::digest(basis.as_bytes());
    hex::encode(digest)[..16].to_string()
}

pub fn session_secret(paths: &ServerHubPaths) -> Vec<u8> {
    let path = paths.session_secret_file();
    if let Ok(meta) = fs::metadata(&path) {
        if meta.is_file() && meta.len() > 0 && meta.len() <= 64 {
            if let Ok(bytes) = fs::read(&path) {
                if !bytes.is_empty() {
                    return bytes;
                }
            }
        }
    }
    let _ = paths.ensure_state_dirs();
    let mut secret = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret);
    let tmp = paths.data_dir.join(format!(".session-secret.tmp.{}", std::process::id()));
    if let Ok(mut fh) = OpenOptions::new().create_new(true).write(true).open(&tmp) {
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if fh.write_all(&secret).is_ok() {
            let _ = fh.sync_all();
            let _ = fs::rename(&tmp, &path);
        }
    }
    secret
}

fn persistent_token(paths: &ServerHubPaths, path: std::path::PathBuf) -> String {
    if let Ok(meta) = fs::metadata(&path) {
        if meta.is_file() && meta.len() > 0 && meta.len() <= 128 {
            if let Ok(text) = fs::read_to_string(&path) {
                let t = text.trim().to_string();
                if !t.is_empty() {
                    return t;
                }
            }
        }
    }
    let _ = paths.ensure_state_dirs();
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let tok = URL_SAFE_NO_PAD.encode(raw);
    if let Ok(mut fh) = OpenOptions::new().create(true).write(true).truncate(true).open(&path) {
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        let _ = writeln!(fh, "{tok}");
    }
    tok
}

pub fn local_client_token(paths: &ServerHubPaths) -> String {
    persistent_token(paths, paths.local_token_file())
}

pub fn setup_token(paths: &ServerHubPaths) -> String {
    persistent_token(paths, paths.setup_token_file())
}

pub fn hmac_sign(secret: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac accepts any key len");
    mac.update(payload);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn split_signed(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if raw.len() < 33 || raw[raw.len() - 33] != b'.' {
        return None;
    }
    let split_at = raw.len() - 33;
    Some((&raw[..split_at], &raw[split_at + 1..]))
}

pub fn create_session_token(paths: &ServerHubPaths, cfg: &ConfigStore, username: &str) -> String {
    let accts = accounts_map(cfg);
    let exp = chrono::Utc::now().timestamp() + SESSION_TTL;
    let ver = account_session_version(cfg, &accts, username);
    let payload = format!("{username}|{exp}|{ver}");
    let sig = hmac_sign(&session_secret(paths), payload.as_bytes());
    let mut combined = Vec::with_capacity(payload.len() + 1 + 32);
    combined.extend_from_slice(payload.as_bytes());
    combined.push(b'.');
    combined.extend_from_slice(&sig);
    URL_SAFE_NO_PAD.encode(combined)
}

pub fn verify_session_token(
    paths: &ServerHubPaths,
    cfg: &ConfigStore,
    token: &str,
) -> Option<Account> {
    let decoded = decode_b64_urlsafe(token).ok()?;
    let (payload_bytes, sig) = split_signed(&decoded)?;
    let expected_sig = hmac_sign(&session_secret(paths), payload_bytes);
    if !bool::from(sig.ct_eq(&expected_sig)) {
        return None;
    }
    let payload_str = std::str::from_utf8(payload_bytes).ok()?;
    let mut rev_parts = payload_str.rsplitn(3, '|');
    let version = rev_parts.next()?;
    let exp_s = rev_parts.next()?;
    let username = rev_parts.next()?;
    let exp: i64 = exp_s.parse().ok()?;
    if exp <= chrono::Utc::now().timestamp() {
        return None;
    }
    let accts = accounts_map(cfg);
    let acct = accts.get(username)?.clone();
    let expected_ver = account_session_version(cfg, &accts, username);
    if !constant_time_eq(version, &expected_ver) {
        return None;
    }
    Some(acct)
}

pub fn create_pending_totp_token(paths: &ServerHubPaths, cfg: &ConfigStore, username: &str) -> String {
    let accts = accounts_map(cfg);
    let exp = chrono::Utc::now().timestamp() + PENDING_TOTP_TTL;
    let ver = account_session_version(cfg, &accts, username);
    let payload = format!("{PENDING_TOTP_MARK}|{username}|{exp}|{ver}");
    let sig = hmac_sign(&session_secret(paths), payload.as_bytes());
    let mut combined = Vec::with_capacity(payload.len() + 1 + 32);
    combined.extend_from_slice(payload.as_bytes());
    combined.push(b'.');
    combined.extend_from_slice(&sig);
    URL_SAFE_NO_PAD.encode(combined)
}

pub fn verify_pending_totp_token(paths: &ServerHubPaths, cfg: &ConfigStore, token: &str) -> Option<String> {
    let decoded = decode_b64_urlsafe(token).ok()?;
    let (payload_bytes, sig) = split_signed(&decoded)?;
    let expected_sig = hmac_sign(&session_secret(paths), payload_bytes);
    if !bool::from(sig.ct_eq(&expected_sig)) {
        return None;
    }
    let payload_str = std::str::from_utf8(payload_bytes).ok()?;
    let mut parts = payload_str.rsplitn(4, '|');
    let ver = parts.next()?;
    let exp_s = parts.next()?;
    let username = parts.next()?;
    let mark = parts.next()?;
    if mark != PENDING_TOTP_MARK {
        return None;
    }
    let exp: i64 = exp_s.parse().ok()?;
    if exp <= chrono::Utc::now().timestamp() {
        return None;
    }
    let accts = accounts_map(cfg);
    if !accts.contains_key(username) {
        return None;
    }
    let expected_ver = account_session_version(cfg, &accts, username);
    if !constant_time_eq(ver, &expected_ver) {
        return None;
    }
    Some(username.to_string())
}

pub fn bump_session_epoch(cfg: &ConfigStore, username: &str) {
    let next_epoch = session_epoch(cfg, username).saturating_add(1);
    let uname = username.to_string();
    let _ = cfg.mutate(move |doc| {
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
        epochs.insert(uname, serde_json::json!(next_epoch));
        Ok(())
    });
}

pub fn twofa_enabled_for(paths: &ServerHubPaths, username: &str) -> bool {
    let path = paths.twofa_file();
    let Ok(meta) = fs::metadata(&path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return false;
    }
    let Ok(text) = fs::read_to_string(&path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    if let Some(entry) = val.get(username).and_then(|v| v.as_object()) {
        return entry.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    }
    if let Some(accounts) = val.get("accounts").and_then(|v| v.as_object()) {
        if let Some(entry) = accounts.get(username).and_then(|v| v.as_object()) {
            return entry.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        }
        return false;
    }
    // Legacy single-admin shape
    val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false)
}

pub fn verify_account_password(cfg: &ConfigStore, username: &str, password: &str) -> bool {
    let accts = accounts_map(cfg);
    let Some(acct) = accts.get(username) else {
        let _ = verify_scrypt(dummy_hash(), password);
        return false;
    };
    if acct.password_hash.starts_with("scrypt$") {
        verify_scrypt(&acct.password_hash, password)
    } else if !acct.password_hash.is_empty() && acct.password_hash != "change-me" {
        constant_time_eq(password, &acct.password_hash)
    } else {
        let _ = verify_scrypt(dummy_hash(), password);
        false
    }
}

pub fn verify_api_key(paths: &ServerHubPaths, token: &str) -> Option<(String, String)> {
    if !token.starts_with("shk_") {
        return None;
    }
    let store = paths.api_keys_file();
    let meta = fs::metadata(&store).ok()?;
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return None;
    }
    let val: Value = serde_json::from_str(&fs::read_to_string(&store).ok()?).ok()?;
    let rows = val.get("keys").and_then(|v| v.as_array())?;
    let supplied_hex = hex::encode(Sha256::digest(token.as_bytes()));
    let now = chrono::Utc::now().timestamp();
    for row in rows {
        let Some(obj) = row.as_object() else {
            continue;
        };
        if obj.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        if let Some(exp) = obj.get("expires").and_then(|v| v.as_i64()) {
            if exp <= now {
                continue;
            }
        }
        let stored_hash = obj
            .get("digest")
            .or_else(|| obj.get("hash"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if stored_hash.len() == supplied_hex.len() && constant_time_eq(stored_hash, &supplied_hex) {
            let name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("api-key");
            let role = obj
                .get("role")
                .and_then(|v| v.as_str())
                .map(|r| if r == ROLE_ADMIN { ROLE_ADMIN } else { ROLE_MEMBER })
                .unwrap_or(ROLE_MEMBER);
            let identity = if role == ROLE_ADMIN {
                "admin".to_string()
            } else {
                format!("key:{name}")
            };
            return Some((identity, role.to_string()));
        }
    }
    None
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut parts = pair.trim().splitn(2, '=');
        let k = parts.next()?.trim();
        let v = parts.next()?.trim();
        if k == name {
            return Some(v.to_string());
        }
    }
    None
}

pub fn peer_is_direct_loopback(peer: Option<SocketAddr>, headers: &HeaderMap) -> bool {
    let Some(addr) = peer else {
        return false;
    };
    if !addr.ip().is_loopback() {
        return false;
    }
    // Proxy forwarding headers indicate this arrived through nginx/cloudflared
    !headers.contains_key("x-forwarded-for")
        && !headers.contains_key("x-real-ip")
        && !headers.contains_key("cf-connecting-ip")
}

pub fn request_client_id(peer: Option<SocketAddr>, headers: &HeaderMap) -> String {
    let peer_ip = peer
        .map(|s| s.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if peer.map(|s| s.ip().is_loopback()).unwrap_or(false) {
        if let Some(cf) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
            let t = cf.trim();
            if t.parse::<IpAddr>().is_ok() {
                return t.to_string();
            }
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next().map(str::trim) {
                if first.parse::<IpAddr>().is_ok() {
                    return first.to_string();
                }
            }
        }
    }
    peer_ip
}

pub fn local_client_authorized(method: &str, path: &str) -> bool {
    let norm = path.trim_end_matches('/');
    let norm = if norm.is_empty() { "/" } else { norm };
    let m = method.to_ascii_uppercase();
    if matches!(
        (m.as_str(), norm),
        ("GET", "/api/health")
            | ("GET", "/api/status")
            | ("GET", "/api/maintenance")
            | ("GET", "/api/launcher")
            | ("GET", "/api/containers")
            | ("GET", "/api/images")
            | ("GET", "/api/volumes")
            | ("GET", "/api/networks")
            | ("GET", "/api/docker/df")
            | ("GET", "/api/containers/apple/system")
            | ("GET", "/api/ollama/status")
            | ("GET", "/api/ollama/pull/log")
            | ("POST", "/api/action")
            | ("POST", "/api/services/reconcile")
            | ("POST", "/api/containers/run")
            | ("POST", "/api/containers/all")
            | ("POST", "/api/containers/apple/system")
            | ("POST", "/api/images/pull")
            | ("POST", "/api/images/remove")
            | ("POST", "/api/volumes/create")
            | ("POST", "/api/volumes/remove")
            | ("POST", "/api/networks/create")
            | ("POST", "/api/networks/remove")
            | ("POST", "/api/prune")
            | ("POST", "/api/ollama/service")
            | ("POST", "/api/ollama/models/switch")
            | ("POST", "/api/ollama/models/unload")
            | ("POST", "/api/ollama/models/delete")
            | ("POST", "/api/ollama/pull")
            | ("POST", "/api/ollama/test")
            | ("POST", "/api/ollama/chat")
    ) {
        return true;
    }
    let parts: Vec<&str> = norm.trim_start_matches('/').split('/').collect();
    if m == "GET" && parts.len() == 4 && parts[0] == "api" && parts[1] == "maintenance" && !parts[2].is_empty() && parts[3] == "log" {
        return true;
    }
    if m == "GET" && parts.len() == 4 && parts[0] == "api" && parts[1] == "containers" && !parts[2].is_empty() && parts[3] == "inspect" {
        return true;
    }
    if m == "GET"
        && parts.len() == 5
        && parts[0] == "api"
        && parts[1] == "containers"
        && parts[2] == "apple"
        && matches!(parts[3], "inventory" | "logs")
        && !parts[4].is_empty()
    {
        return true;
    }
    if m == "POST"
        && parts.len() == 4
        && parts[0] == "api"
        && parts[1] == "containers"
        && !parts[2].is_empty()
        && matches!(parts[3], "action" | "exec")
    {
        return true;
    }
    if m == "PUT"
        && parts.len() == 4
        && parts[0] == "api"
        && parts[1] == "services"
        && !parts[2].is_empty()
        && parts[3] == "policy"
    {
        return true;
    }
    m == "POST"
        && parts.len() == 4
        && parts[0] == "api"
        && parts[1] == "services"
        && !parts[2].is_empty()
        && matches!(parts[3], "probe-action" | "hide")
}

pub fn member_request_authorized(method: &str, path: &str, resources: &[String]) -> bool {
    if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS") {
        return false;
    }
    let norm = path.trim_end_matches('/');
    let norm = if norm.is_empty() { "/" } else { norm };
    if matches!(norm, "/api/health" | "/api/status" | "/api/services") {
        return true;
    }
    let parts: Vec<&str> = norm.trim_start_matches('/').split('/').collect();
    if parts.len() == 4 && parts[0] == "api" && parts[1] == "services" && parts[3] == "detail" {
        let allowed: HashSet<&str> = resources.iter().map(String::as_str).collect();
        return allowed.contains(parts[2]);
    }
    false
}

pub fn is_https_request(headers: &HeaderMap) -> bool {
    if let Some(fp) = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) {
        if fp.split(',').next().map(str::trim).unwrap_or("").eq_ignore_ascii_case("https") {
            return true;
        }
    }
    if let Some(fwd) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        for element in fwd.split(',') {
            for param in element.split(';') {
                let mut kv = param.splitn(2, '=');
                let k = kv.next().unwrap_or("").trim();
                let v = kv.next().unwrap_or("").trim().trim_matches('"');
                if k.eq_ignore_ascii_case("proto") && v.eq_ignore_ascii_case("https") {
                    return true;
                }
            }
        }
    }
    false
}

pub fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    method: &str,
    path: &str,
) -> Result<AuthContext, ApiError> {
    let client_id = request_client_id(peer, headers);

    if setup_required(&state.config) {
        return Err(ApiError::from_code("auth.setup_required"));
    }

    if let Some(cookie) = extract_cookie(headers, COOKIE_NAME) {
        if let Some(acct) = verify_session_token(&state.paths, &state.config, &cookie) {
            let is_admin = acct.role == ROLE_ADMIN;
            if !is_admin && !member_request_authorized(method, path, &acct.resources) {
                return Err(ApiError::from_code("auth.admin_required"));
            }
            return Ok(AuthContext {
                username: acct.username,
                role: acct.role,
                is_admin,
                kind: AuthKind::BrowserSession,
                client_id,
                allowed_resources: acct.resources,
            });
        }
    }

    if let Some(auth_hdr) = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(bearer) = auth_hdr.strip_prefix("Bearer ").or_else(|| auth_hdr.strip_prefix("bearer ")) {
            if let Some((identity, role)) = verify_api_key(&state.paths, bearer.trim()) {
                let is_admin = role == ROLE_ADMIN;
                if !is_admin && !member_request_authorized(method, path, &[]) {
                    return Err(ApiError::from_code("auth.admin_required"));
                }
                return Ok(AuthContext {
                    username: identity,
                    role,
                    is_admin,
                    kind: AuthKind::ApiKey,
                    client_id,
                    allowed_resources: Vec::new(),
                });
            }
            return Err(ApiError::from_code("auth.bad_api_key"));
        }
    }

    if let Some(tok) = headers.get(LOCAL_TOKEN_HEADER).and_then(|v| v.to_str().ok()) {
        let expected = local_client_token(&state.paths);
        if peer_is_direct_loopback(peer, headers) && !tok.is_empty() && constant_time_eq(tok.trim(), &expected) {
            if !local_client_authorized(method, path) {
                return Err(ApiError::from_code("auth.admin_required"));
            }
            return Ok(AuthContext {
                username: suggested_setup_username(&state.config),
                role: ROLE_ADMIN.to_string(),
                is_admin: true,
                kind: AuthKind::LocalClient,
                client_id,
                allowed_resources: Vec::new(),
            });
        }
    }

    if !auth_enabled(&state.config) && allow_localhost(&state.config) && peer_is_direct_loopback(peer, headers) {
        return Ok(AuthContext {
            username: suggested_setup_username(&state.config),
            role: ROLE_ADMIN.to_string(),
            is_admin: true,
            kind: AuthKind::LocalhostExempt,
            client_id,
            allowed_resources: Vec::new(),
        });
    }

    Err(ApiError::from_code("auth.login_required"))
}

impl AuthContext {
    pub fn require_admin_browser(&self, code: &str) -> Result<(), ApiError> {
        if self.kind != AuthKind::BrowserSession || !self.is_admin {
            return Err(ApiError::from_code(code));
        }
        Ok(())
    }
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        let method = parts.method.as_str();
        let path = parts.uri.path();
        authenticate_request(state, &parts.headers, peer, method, path)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OptionalPeerAddr(pub Option<SocketAddr>);

impl FromRequestParts<AppState> for OptionalPeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        Ok(Self(addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_username_enforces_ascii_bounds() {
        assert!(valid_username("admin"));
        assert!(valid_username("user_1.test+dev@local-01"));
        assert!(!valid_username(""));
        assert!(!valid_username("-admin"));
        assert!(!valid_username("_admin"));
        assert!(!valid_username("admin space"));
        assert!(!valid_username(&"a".repeat(65)));
    }
}
