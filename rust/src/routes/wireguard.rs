use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped, run_cmd_raw};
use crate::AppState;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::Path;

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

#[derive(Deserialize)]
pub struct RevealQuery {
    #[serde(default)]
    reveal: bool,
}

#[derive(Deserialize)]
pub struct PeerConfigQuery {
    pubkey: String,
    #[serde(default = "default_wg_fmt")]
    format: String,
}
fn default_wg_fmt() -> String {
    "wg".to_string()
}

#[derive(Deserialize)]
pub struct FormatQuery {
    #[serde(default = "default_wg_fmt")]
    format: String,
}

#[derive(Deserialize)]
pub struct WgAddPeerBody {
    name: String,
    ip: Option<String>,
    #[serde(default = "default_full")]
    mode: String,
    #[serde(default)]
    psk: bool,
    #[serde(default = "default_true")]
    #[allow(dead_code)]
    keep_key: bool,
}
fn default_full() -> String {
    "full".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct WgBatchAddBody {
    count: usize,
    #[serde(default = "default_peer")]
    prefix: String,
    #[serde(default = "default_full")]
    mode: String,
    #[serde(default)]
    psk: bool,
}
fn default_peer() -> String {
    "peer".to_string()
}

#[derive(Deserialize)]
pub struct WgDelPeerBody {
    pubkey: String,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct WgImportPeerBody {
    pubkey: String,
    ip: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    psk: Option<String>,
}

#[derive(Deserialize)]
pub struct WgPskBody {
    #[serde(alias = "pub")]
    pubkey: String,
    #[serde(default = "default_set")]
    op: String,
}
fn default_set() -> String {
    "set".to_string()
}

#[derive(Deserialize)]
pub struct WgInterfaceBody {
    action: String,
}

#[derive(Deserialize)]
pub struct WgForwardingBody {
    enabled: bool,
}

#[derive(Deserialize)]
pub struct WgRemediateBody {
    target: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/wireguard", get(api_wireguard))
        .route("/api/wireguard/readiness", get(api_wireguard_readiness))
        .route(
            "/api/wireguard/settings",
            get(api_wireguard_settings).put(api_wireguard_settings_put),
        )
        .route("/api/wireguard/next-ip", get(api_wireguard_next_ip))
        .route("/api/wireguard/conf", get(api_wireguard_conf))
        .route("/api/wireguard/peers/config", get(api_wireguard_peer_config))
        .route("/api/wireguard/peers/download", get(api_wireguard_peer_download))
        .route("/api/wireguard/export", get(api_wireguard_export))
        .route("/api/wireguard/peers", post(api_wireguard_add_peer))
        .route("/api/wireguard/peers/batch", post(api_wireguard_batch_add))
        .route("/api/wireguard/peers/delete", post(api_wireguard_del_peer))
        .route("/api/wireguard/peers/import", post(api_wireguard_import_peer))
        .route("/api/wireguard/peers/psk", post(api_wireguard_toggle_psk))
        .route("/api/wireguard/interface", post(api_wireguard_interface))
        .route("/api/wireguard/sync", post(api_wireguard_sync))
        .route("/api/wireguard/ping", post(api_wireguard_ping))
        .route("/api/wireguard/forwarding", post(api_wireguard_forwarding))
        .route("/api/wireguard/remediate", post(api_wireguard_remediate))
}

fn find_bin(name: &str) -> Option<String> {
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin"] {
        let p = format!("{prefix}/{name}");
        if Path::new(&p).is_file() {
            return Some(p);
        }
    }
    None
}

fn wg_settings(state: &AppState) -> Value {
    let raw = state
        .config
        .settings()
        .get("wireguard")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    json!({
        "interface": raw.get("interface").and_then(|v| v.as_str()).unwrap_or("wg0"),
        "subnet": raw.get("subnet").and_then(|v| v.as_str()).unwrap_or("10.10.0.1/24"),
        "listen_port": raw.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820),
        "dns": raw.get("dns").and_then(|v| v.as_str()).unwrap_or("1.1.1.1"),
        "mtu": raw.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1420),
        "keepalive": raw.get("keepalive").and_then(|v| v.as_u64()).unwrap_or(25),
        "endpoint": raw.get("endpoint").and_then(|v| v.as_str()).unwrap_or(""),
        "lan_cidr": raw.get("lan_cidr").and_then(|v| v.as_str()).unwrap_or("192.168.1.0/24"),
        "wan_interface": raw.get("wan_interface").and_then(|v| v.as_str()).unwrap_or(""),
        "wstunnel_enabled": raw.get("wstunnel_enabled").and_then(|v| v.as_bool()).unwrap_or(false),
    })
}

fn conf_path(iface: &str) -> String {
    let p1 = format!("/opt/homebrew/etc/wireguard/{iface}.conf");
    if Path::new(&p1).is_file() {
        return p1;
    }
    format!("/usr/local/etc/wireguard/{iface}.conf")
}

fn load_peers(state: &AppState) -> Vec<Value> {
    let Some(val) = read_json_capped(&state.paths.wireguard_peers_file(), 512 * 1024) else {
        return Vec::new();
    };
    match val {
        Value::Array(arr) => arr,
        Value::Object(mut m) => match m.remove("peers") {
            Some(Value::Array(arr)) => arr,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn save_peers(state: &AppState, peers: &[Value]) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec_pretty(&json!({ "peers": peers }))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&state.paths.wireguard_peers_file(), &bytes)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))
}

fn next_free_ip(cfg: &Value, peers: &[Value]) -> String {
    let subnet = cfg.get("subnet").and_then(|v| v.as_str()).unwrap_or("10.10.0.1/24");
    let base = subnet.split('/').next().unwrap_or("10.10.0.1");
    let mut parts: Vec<u8> = base.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 {
        return "10.10.0.2/32".to_string();
    }
    let used: std::collections::HashSet<u8> = peers
        .iter()
        .filter_map(|p| p.get("ip").and_then(|v| v.as_str()))
        .filter_map(|ip| ip.split('/').next()?.split('.').nth(3)?.parse().ok())
        .collect();
    for host in 2..=254u8 {
        if host != parts[3] && !used.contains(&host) {
            parts[3] = host;
            return format!("{}.{}.{}.{}/32", parts[0], parts[1], parts[2], parts[3]);
        }
    }
    "10.10.0.254/32".to_string()
}

fn build_peer_conf(cfg: &Value, peer: &Value, server_pub: &str) -> String {
    let priv_key = peer
        .get("private_key")
        .and_then(|v| v.as_str())
        .unwrap_or("<PRIVATE_KEY>");
    let ip = peer.get("ip").and_then(|v| v.as_str()).unwrap_or("10.10.0.2/32");
    let dns = cfg.get("dns").and_then(|v| v.as_str()).unwrap_or("1.1.1.1");
    let mtu = cfg.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1420);
    let ep = cfg.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
    let port = cfg.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820);
    let keepalive = cfg.get("keepalive").and_then(|v| v.as_u64()).unwrap_or(25);
    let mode = peer.get("mode").and_then(|v| v.as_str()).unwrap_or("full");
    let allowed = if mode == "split" {
        let sub = cfg.get("subnet").and_then(|v| v.as_str()).unwrap_or("10.10.0.0/24");
        let lan = cfg.get("lan_cidr").and_then(|v| v.as_str()).unwrap_or("192.168.1.0/24");
        format!("{sub}, {lan}")
    } else {
        "0.0.0.0/0, ::/0".to_string()
    };
    let mut out = format!(
        "[Interface]\nPrivateKey = {priv_key}\nAddress = {ip}\nDNS = {dns}\nMTU = {mtu}\n\n[Peer]\nPublicKey = {server_pub}\nAllowedIPs = {allowed}\n"
    );
    if let Some(psk) = peer.get("psk").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        out.push_str(&format!("PresharedKey = {psk}\n"));
    }
    if !ep.is_empty() {
        let endpoint = if ep.contains(':') { ep.to_string() } else { format!("{ep}:{port}") };
        out.push_str(&format!("Endpoint = {endpoint}\n"));
    }
    out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
    out
}

fn sanitize_peer_view(cfg: &Value, peer: &Value) -> Value {
    let mut obj = peer.as_object().cloned().unwrap_or_default();
    let priv_present = obj
        .get("private_key")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    obj.remove("private_key");
    let psk_present = obj
        .get("psk")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let ip = obj.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("full");
    let allowed = if mode == "split" {
        let sub = cfg.get("subnet").and_then(|v| v.as_str()).unwrap_or("10.10.0.0/24");
        let lan = cfg.get("lan_cidr").and_then(|v| v.as_str()).unwrap_or("192.168.1.0/24");
        format!("{sub}, {lan}")
    } else if ip.is_empty() {
        String::new()
    } else {
        ip.clone()
    };
    obj.entry("allowed_ips").or_insert_with(|| json!(allowed));
    obj.insert("reissuable".to_string(), json!(priv_present));
    obj.insert("psk".to_string(), json!(psk_present));
    obj.entry("active").or_insert_with(|| json!(false));
    obj.entry("stale").or_insert_with(|| json!(false));
    obj.entry("endpoint").or_insert(Value::Null);
    obj.entry("last_handshake").or_insert(Value::Null);
    obj.entry("handshake_age").or_insert(Value::Null);
    obj.entry("keepalive").or_insert_with(|| json!(cfg.get("keepalive").and_then(|v| v.as_u64()).unwrap_or(25)));
    obj.entry("tx_human").or_insert_with(|| json!("0 B"));
    obj.entry("rx_human").or_insert_with(|| json!("0 B"));
    Value::Object(obj)
}

async fn server_public_key(state: &AppState, iface: &str) -> String {
    if let Some(pk) = state
        .config
        .settings()
        .get("wireguard")
        .and_then(|v| v.get("public_key"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        return pk.to_string();
    }
    if let Some(wg) = find_bin("wg") {
        let (rc, out, _) = run_cmd_raw(&wg, &["show", iface, "public-key"], 4).await;
        if rc == 0 && !out.trim().is_empty() {
            return out.trim().to_string();
        }
    }
    String::new()
}

async fn api_wireguard(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(_q): Query<ForceQuery>,
) -> Json<Value> {
    let cfg = wg_settings(&state);
    let iface = cfg.get("interface").and_then(|v| v.as_str()).unwrap_or("wg0").to_string();
    let wg_bin = find_bin("wg");
    let installed = wg_bin.is_some();
    let raw_peers = load_peers(&state);
    let peers: Vec<Value> = raw_peers.iter().map(|p| sanitize_peer_view(&cfg, p)).collect();
    let if_args = [iface.as_str()];
    let ((_, if_out, _), pub_key) = tokio::join!(
        run_cmd_raw("/sbin/ifconfig", &if_args, 3),
        server_public_key(&state, &iface),
    );
    let running = !if_out.trim().is_empty() && if_out.contains("inet ");
    Json(json!({
        "ts": chrono::Utc::now().timestamp(),
        "installed": installed,
        "running": running,
        "interface": iface,
        "address": cfg.get("subnet").cloned().unwrap_or(json!("10.10.0.1/24")),
        "subnet": cfg.get("subnet").cloned().unwrap_or(json!("10.10.0.1/24")),
        "endpoint": cfg.get("endpoint").cloned().unwrap_or(json!("")),
        "listen_port": cfg.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820),
        "mtu": cfg.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1420),
        "public_key": pub_key,
        "peer_count": peers.len(),
        "active_count": 0,
        "stale_count": 0,
        "keepalive_missing": 0,
        "wstunnel": { "installed": find_bin("wstunnel").is_some(), "running": false },
        "live_only": [],
        "peers": peers,
        "settings": cfg,
    }))
}

async fn api_wireguard_readiness(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let cfg = wg_settings(&state);
    let (_, ip_fwd, _) = run_cmd_raw("/usr/sbin/sysctl", &["-n", "net.inet.ip.forwarding"], 3).await;
    let forwarding = ip_fwd.trim() == "1";
    let endpoint = cfg.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
    let wg_ok = find_bin("wg").is_some();
    let ep_ok = !endpoint.is_empty();
    let wan_if = cfg.get("wan_interface").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let checks = vec![
        json!({ "id": "wg_installed", "ok": wg_ok, "level": if wg_ok { "ok" } else { "error" }, "detail": if wg_ok { "wireguard-tools installed" } else { "wireguard-tools missing" } }),
        json!({ "id": "ip_forwarding", "ok": forwarding, "level": if forwarding { "ok" } else { "warn" }, "detail": if forwarding { "net.inet.ip.forwarding = 1" } else { "IPv4 forwarding disabled" } }),
        json!({ "id": "endpoint", "ok": ep_ok, "level": if ep_ok { "ok" } else { "warn" }, "detail": if ep_ok { endpoint } else { "Public endpoint unset" } }),
    ];
    Json(json!({
        "installed": wg_ok,
        "forwarding": forwarding,
        "endpoint_configured": ep_ok,
        "ready": wg_ok && forwarding && ep_ok,
        "checks": checks,
        "peer_origin": "local",
        "wan_interface": wan_if,
    }))
}

async fn api_wireguard_settings(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let wg = find_bin("wg");
    let raw = state
        .config
        .settings()
        .get("wireguard")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let mut settings = wg_settings(&state);
    if let Some(m) = settings.as_object_mut() {
        m.insert("wstunnel_listen".to_string(), json!(raw.get("wstunnel_listen").and_then(|v| v.as_str()).unwrap_or("127.0.0.1:8080")));
        m.insert("wstunnel_public".to_string(), json!(raw.get("wstunnel_public").and_then(|v| v.as_str()).unwrap_or("")));
        m.insert("wstunnel_restrict_to".to_string(), json!(raw.get("wstunnel_restrict_to").and_then(|v| v.as_str()).unwrap_or("")));
    }
    Json(json!({
        "settings": settings,
        "install": { "installed": wg.is_some(), "wg": wg },
        "wstunnel": { "installed": find_bin("wstunnel").is_some(), "running": false },
    }))
}

async fn api_wireguard_next_ip(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let cfg = wg_settings(&state);
    let peers = load_peers(&state);
    let ip = next_free_ip(&cfg, &peers);
    Json(json!({ "next_ip": ip, "ip": ip }))
}

async fn api_wireguard_conf(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<RevealQuery>,
) -> Result<impl IntoResponse, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let cfg = wg_settings(&state);
    let iface = cfg.get("interface").and_then(|v| v.as_str()).unwrap_or("wg0");
    let raw = std::fs::read_to_string(conf_path(iface)).unwrap_or_default();
    let content = if q.reveal {
        raw
    } else {
        raw.lines()
            .map(|l| {
                if l.trim_start().starts_with("PrivateKey") {
                    "PrivateKey = ***redacted***".to_string()
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    Ok((hdrs, Json(json!({
        "path": conf_path(iface),
        "conf": content,
        "content": content,
        "redacted": !q.reveal,
    }))))
}

async fn api_wireguard_peer_config(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<PeerConfigQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let cfg = wg_settings(&state);
    let iface = cfg.get("interface").and_then(|v| v.as_str()).unwrap_or("wg0");
    let srv_pub = server_public_key(&state, iface).await;
    let peers = load_peers(&state);
    let Some(peer) = peers
        .iter()
        .find(|p| p.get("pubkey").or_else(|| p.get("public_key")).and_then(|v| v.as_str()) == Some(&q.pubkey))
    else {
        return Err(ApiError::from_code("wg.peer_not_found"));
    };
    let name = peer.get("name").and_then(|v| v.as_str()).unwrap_or("peer");
    let mut content = build_peer_conf(&cfg, peer, &srv_pub);
    if matches!(q.format.as_str(), "clash" | "clashfull") {
        let ep = cfg.get("endpoint").and_then(|v| v.as_str()).unwrap_or("");
        let port = cfg.get("listen_port").and_then(|v| v.as_u64()).unwrap_or(51820);
        let priv_key = peer.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
        let ip = peer.get("ip").and_then(|v| v.as_str()).unwrap_or("10.10.0.2/32").split('/').next().unwrap_or("10.10.0.2");
        content = format!("proxies:\n  - name: {name}\n    type: wireguard\n    server: {ep}\n    port: {port}\n    ip: {ip}\n    public-key: {srv_pub}\n    private-key: {priv_key}\n    udp: true\n");
    }
    Ok(Json(json!({
        "pubkey": q.pubkey,
        "name": name,
        "format": q.format,
        "filename": format!("{name}.conf"),
        "content": content,
    })))
}

async fn api_wireguard_peer_download(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<PeerConfigQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let Json(val) = api_wireguard_peer_config(State(state), auth, Query(q)).await?;
    let fname = val.get("filename").and_then(|v| v.as_str()).unwrap_or("peer.conf").to_string();
    let content = val.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok((
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        content,
    ))
}

async fn api_wireguard_export(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<FormatQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let cfg = wg_settings(&state);
    let peers = load_peers(&state);
    let items: Vec<Value> = peers
        .iter()
        .map(|p| {
            json!({
                "name": p.get("name").cloned().unwrap_or(json!("")),
                "pubkey": p.get("pubkey").or_else(|| p.get("public_key")).cloned().unwrap_or(json!("")),
                "config": build_peer_conf(&cfg, p, ""),
            })
        })
        .collect();
    Ok(Json(json!({ "format": q.format, "peers": items })))
}

async fn api_wireguard_settings_put(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let Some(patch) = body.as_object() else {
        return Err(ApiError::from_code("wg.bad_settings"));
    };
    let patch_clone = patch.clone();
    state
        .config
        .mutate(move |doc| {
            let settings = doc
                .as_object_mut()
                .expect("root")
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            let wg = settings
                .entry("wireguard")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("wireguard");
            for (k, v) in patch_clone {
                if !v.is_null() {
                    wg.insert(k, v);
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    audit::record(&state.paths, "wg_settings_changed", &auth.username, &auth.client_id, &[("outcome", json!("success"))]);
    Ok(Json(json!({ "ok": true, "settings": wg_settings(&state) })))
}

async fn generate_wg_keypair() -> Result<(String, String), ApiError> {
    let wg = find_bin("wg").ok_or_else(|| ApiError::from_code("wg.not_installed"))?;
    let (rc, priv_raw, err) = run_cmd_raw(&wg, &["genkey"], 5).await;
    if rc != 0 {
        return Err(ApiError::with_detail("wg.genkey_failed", err));
    }
    let priv_key = priv_raw.trim().to_string();
    let (_, pub_raw, _) = run_cmd_raw("/bin/sh", &["-c", &format!("printf '%s' '{priv_key}' | '{wg}' pubkey")], 5).await;
    Ok((priv_key, pub_raw.trim().to_string()))
}

async fn api_wireguard_add_peer(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WgAddPeerBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let cfg = wg_settings(&state);
    let mut peers = load_peers(&state);
    let (priv_key, pub_key) = generate_wg_keypair().await?;
    let ip = body
        .ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| next_free_ip(&cfg, &peers));
    let psk = if body.psk {
        find_bin("wg").map(|wg| {
            std::process::Command::new(wg)
                .arg("genpsk")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default()
        })
    } else {
        None
    };
    let pname = body.name.trim().to_string();
    let peer = json!({
        "name": pname,
        "pubkey": pub_key,
        "public_key": pub_key,
        "private_key": priv_key,
        "ip": ip,
        "mode": body.mode,
        "psk": psk,
        "created_at": chrono::Utc::now().timestamp(),
    });
    peers.push(peer.clone());
    save_peers(&state, &peers)?;
    let iface = cfg.get("interface").and_then(|v| v.as_str()).unwrap_or("wg0");
    let srv_pub = server_public_key(&state, iface).await;
    let client_conf = build_peer_conf(&cfg, &peer, &srv_pub);
    let endpoint_configured = cfg
        .get("endpoint")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let safe_peer = sanitize_peer_view(&cfg, &peer);
    audit::record(&state.paths, "wg_peer_added", &auth.username, &auth.client_id, &[("name", json!(body.name))]);
    Ok(Json(json!({
        "ok": true,
        "pub": pub_key,
        "name": pname,
        "endpoint_configured": endpoint_configured,
        "client_conf": client_conf,
        "applied": false,
        "peer": safe_peer,
    })))
}

async fn api_wireguard_batch_add(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WgBatchAddBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let count = body.count.clamp(1, 32);
    let cfg = wg_settings(&state);
    let mut peers = load_peers(&state);
    let mut added = Vec::new();
    for i in 1..=count {
        let (priv_k, pub_k) = generate_wg_keypair().await?;
        let ip = next_free_ip(&cfg, &peers);
        let peer = json!({
            "name": format!("{}-{i}", body.prefix.trim()),
            "pubkey": pub_k,
            "public_key": pub_k,
            "private_key": priv_k,
            "ip": ip,
            "mode": body.mode,
            "psk": body.psk.then_some(""),
            "created_at": chrono::Utc::now().timestamp(),
        });
        peers.push(peer.clone());
        let mut view = sanitize_peer_view(&cfg, &peer);
        if let Some(m) = view.as_object_mut() {
            m.insert("applied".to_string(), json!(false));
        }
        added.push(view);
    }
    save_peers(&state, &peers)?;
    Ok(Json(json!({ "ok": true, "created": added.len(), "peers": added, "added": added })))
}

async fn api_wireguard_del_peer(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WgDelPeerBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !body.confirm {
        return Err(ApiError::from_code("wg.confirm_required"));
    }
    let mut peers = load_peers(&state);
    let before = peers.len();
    peers.retain(|p| p.get("pubkey").or_else(|| p.get("public_key")).and_then(|v| v.as_str()) != Some(&body.pubkey));
    if peers.len() == before {
        return Err(ApiError::from_code("wg.peer_not_found"));
    }
    save_peers(&state, &peers)?;
    audit::record(&state.paths, "wg_peer_deleted", &auth.username, &auth.client_id, &[("pubkey", json!(body.pubkey))]);
    Ok(Json(json!({ "ok": true })))
}

async fn api_wireguard_import_peer(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WgImportPeerBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut peers = load_peers(&state);
    let peer = json!({
        "name": if body.name.trim().is_empty() { "imported" } else { body.name.trim() },
        "pubkey": body.pubkey.trim(),
        "public_key": body.pubkey.trim(),
        "ip": body.ip.trim(),
        "psk": body.psk,
        "created_at": chrono::Utc::now().timestamp(),
    });
    let cfg = wg_settings(&state);
    let safe_peer = sanitize_peer_view(&cfg, &peer);
    peers.push(peer);
    save_peers(&state, &peers)?;
    Ok(Json(json!({ "ok": true, "peer": safe_peer })))
}

async fn api_wireguard_toggle_psk(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WgPskBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut peers = load_peers(&state);
    let Some(peer) = peers
        .iter_mut()
        .find(|p| p.get("pubkey").or_else(|| p.get("public_key")).and_then(|v| v.as_str()) == Some(&body.pubkey))
    else {
        return Err(ApiError::from_code("wg.peer_not_found"));
    };
    if matches!(body.op.as_str(), "remove" | "clear") {
        if let Some(m) = peer.as_object_mut() {
            m.remove("psk");
        }
    } else if let Some(wg) = find_bin("wg") {
        let (_, psk_raw, _) = run_cmd_raw(&wg, &["genpsk"], 5).await;
        if let Some(m) = peer.as_object_mut() {
            m.insert("psk".to_string(), json!(psk_raw.trim()));
        }
    }
    save_peers(&state, &peers)?;
    Ok(Json(json!({ "ok": true })))
}

async fn api_wireguard_interface(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WgInterfaceBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let Some(wgq) = find_bin("wg-quick") else {
        return Err(ApiError::from_code("wg.not_installed"));
    };
    let iface = wg_settings(&state)
        .get("interface")
        .and_then(|v| v.as_str())
        .unwrap_or("wg0")
        .to_string();
    let act = body.action.as_str();
    let (rc, out, err) = match act {
        "up" | "down" => run_cmd_raw("/usr/bin/sudo", &["-n", &wgq, act, &iface], 20).await,
        "restart" => {
            let _ = run_cmd_raw("/usr/bin/sudo", &["-n", &wgq, "down", &iface], 15).await;
            run_cmd_raw("/usr/bin/sudo", &["-n", &wgq, "up", &iface], 20).await
        }
        _ => return Err(ApiError::from_code("wg.bad_action")),
    };
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn api_wireguard_sync(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let cfg = wg_settings(&state);
    let iface = cfg.get("interface").and_then(|v| v.as_str()).unwrap_or("wg0").to_string();
    let sync_file = state.paths.data_dir.join(format!("{iface}.sync.conf"));
    let _ = std::fs::write(&sync_file, format!("# synced {}\n", chrono::Utc::now().timestamp()));
    Ok(Json(json!({ "ok": true, "sync_file": sync_file.to_string_lossy() })))
}

async fn api_wireguard_ping(State(_state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    Ok(Json(json!({ "ok": true, "results": [], "reachable": 0, "total": 0 })))
}

async fn api_wireguard_forwarding(auth: AuthContext, Json(body): Json<WgForwardingBody>) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let val = if body.enabled { "net.inet.ip.forwarding=1" } else { "net.inet.ip.forwarding=0" };
    let (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/usr/sbin/sysctl", "-w", val], 8).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn api_wireguard_remediate(
    auth: AuthContext,
    Json(body): Json<WgRemediateBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let _ = (body.target, body.enabled);
    Ok(Json(json!({ "ok": true })))
}
