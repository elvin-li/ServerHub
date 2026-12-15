use crate::audit;
use crate::auth::{extract_cookie, verify_session_token, AuthContext, AuthKind, COOKIE_NAME};
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, Query, State, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct ConsoleTicket {
    pub console_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct VmConsoleTickets {
    inner: Mutex<HashMap<String, ConsoleTicket>>,
}

#[derive(Deserialize)]
pub struct VmActionBody {
    action: String,
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct VmCreateBody {
    distro: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arch: Option<String>,
}

#[derive(Deserialize)]
pub struct ConsoleWsQuery {
    #[serde(default)]
    ticket: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/vms", get(list_vms))
        .route("/api/vms/create", post(vm_create))
        .route("/api/vms/{vm_id}/action", post(vm_action))
        .route(
            "/api/vms/{console_id}/console/session",
            post(vm_console_session),
        )
        .route("/api/vms/{console_id}/console/ws", get(vm_console_ws))
}

fn utmctl_bin() -> Option<&'static str> {
    [
        "/Applications/UTM.app/Contents/MacOS/utmctl",
        "/usr/local/bin/utmctl",
        "/opt/homebrew/bin/utmctl",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
}

fn map_vm_state(raw: &str) -> &'static str {
    let low = raw.trim().to_ascii_lowercase();
    if matches!(low.as_str(), "started" | "running" | "up") {
        "ok"
    } else if matches!(low.as_str(), "paused" | "suspended" | "starting" | "stopping") {
        "warn"
    } else if matches!(low.as_str(), "stopped" | "off") {
        "stopped"
    } else {
        "down"
    }
}

async fn list_utm_vms() -> Vec<Value> {
    let Some(bin) = utmctl_bin() else {
        return Vec::new();
    };
    let (rc, out, _) = run_cmd_raw(bin, &["list"], 8).await;
    if rc != 0 {
        return Vec::new();
    }
    let mut vms = Vec::new();
    for line in out.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            let uuid = cols[0];
            let raw_status = cols[1];
            let name = cols[2..].join(" ");
            let state = map_vm_state(raw_status);
            let running = state == "ok";
            let actions: Vec<&str> = if running {
                vec!["stop", "suspend", "restart", "kill"]
            } else {
                vec!["start"]
            };
            vms.push(json!({
                "id": format!("utm:{uuid}"),
                "uuid": uuid,
                "name": name,
                "backend": "utm",
                "hypervisor": "utm",
                "state": state,
                "status": raw_status,
                "detail": raw_status,
                "running": running,
                "ips": [],
                "url": Value::Null,
                "actions": actions,
                "console": { "available": false, "protocol": "vnc", "view_only": false },
                "console_id": format!("utm:{uuid}"),
            }));
        }
    }
    vms
}

async fn list_orb_vms() -> Vec<Value> {
    let orb = "/opt/homebrew/bin/orb";
    if !std::path::Path::new(orb).is_file() {
        return Vec::new();
    }
    let (rc, out, _) = run_cmd_raw(orb, &["list", "-f", "json"], 8).await;
    if rc != 0 {
        return Vec::new();
    }
    let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&out) else {
        return Vec::new();
    };
    let mut vms = Vec::new();
    for row in arr {
        let Some(name) = row.get("name").and_then(|v| v.as_str()) else { continue };
        let raw_state = row.get("state").and_then(|v| v.as_str()).unwrap_or("stopped");
        let state = map_vm_state(raw_state);
        let running = state == "ok";
        let actions: Vec<&str> = if running {
            vec!["stop", "restart", "shell", "delete"]
        } else {
            vec!["start", "delete"]
        };
        let ip = row
            .pointer("/config/default_ip")
            .or_else(|| row.get("ip4"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let ips: Vec<&str> = ip.into_iter().collect();
        vms.push(json!({
            "id": format!("orb:{name}"),
            "name": name,
            "backend": "orb",
            "hypervisor": "orb",
            "state": state,
            "status": raw_state,
            "detail": row.pointer("/image/distro").and_then(|v| v.as_str()).unwrap_or(raw_state),
            "running": running,
            "ips": ips,
            "url": Value::Null,
            "actions": actions,
            "console": { "available": false, "protocol": "ssh", "view_only": false },
            "console_id": Value::Null,
        }));
    }
    vms
}

async fn list_vms(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let (utm, orb) = tokio::join!(list_utm_vms(), list_orb_vms());
    let utm_avail = utmctl_bin().is_some();
    let orb_avail = std::path::Path::new("/opt/homebrew/bin/orb").is_file();
    let mut all = utm.clone();
    all.extend(orb.clone());
    Json(json!({
        "utm_available": utm_avail,
        "orb_available": orb_avail,
        "utm_installed": utm_avail,
        "orb_installed": orb_avail,
        "host_ip": state.config.host_ip(),
        "orb_distros": ["ubuntu", "debian", "alpine", "arch", "fedora"],
        "utm": utm,
        "orb": orb,
        "vms": all,
    }))
}

async fn vm_create(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<VmCreateBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let orb = "/opt/homebrew/bin/orb";
    if !std::path::Path::new(orb).is_file() {
        return Err(ApiError::from_code("vms.orb_not_installed"));
    }
    let vm_name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{}-{}", body.distro.trim(), &uuid::Uuid::new_v4().simple().to_string()[..6]));
    let mut args = vec!["create", &body.distro, &vm_name];
    let arch_s;
    if let Some(ref a) = body.arch {
        if !a.trim().is_empty() {
            arch_s = a.trim().to_string();
            args.push("--arch");
            args.push(&arch_s);
        }
    }
    let (rc, out, err) = run_cmd_raw(orb, &args, 60).await;
    audit::record(&state.paths, "vm_changed", &auth.username, &auth.client_id, &[("action", json!("create")), ("name", json!(vm_name))]);
    Ok(Json(json!({ "ok": rc == 0, "name": vm_name, "message": format!("{out}{err}").trim() })))
}

async fn vm_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(vm_id): Path<String>,
    Json(body): Json<VmActionBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (rc, out, err) = if let Some(orb_name) = vm_id.strip_prefix("orb:") {
        let orb = "/opt/homebrew/bin/orb";
        if !std::path::Path::new(orb).is_file() {
            return Err(ApiError::from_code("vms.orb_not_installed"));
        }
        let args: Vec<&str> = match body.action.as_str() {
            "start" => vec!["start", orb_name],
            "stop" => vec!["stop", orb_name],
            "restart" => vec!["restart", orb_name],
            "delete" => vec!["delete", "-f", orb_name],
            other => return Err(ApiError::with_param("vms.bad_action", "action", other)),
        };
        run_cmd_raw(orb, &args, 45).await
    } else {
        let Some(bin) = utmctl_bin() else {
            return Err(ApiError::from_code("vms.utm_not_installed"));
        };
        let raw_id = vm_id.strip_prefix("utm:").unwrap_or(&vm_id);
        let args: Vec<&str> = if (body.action == "stop" && body.force) || body.action == "kill" {
            vec!["stop", "--kill", raw_id]
        } else {
            let act = match body.action.as_str() {
                "start" => "start",
                "stop" => "stop",
                "suspend" => "suspend",
                "restart" => "stop",
                "delete" => "delete",
                "ip" => "ip-address",
                other => return Err(ApiError::with_param("vms.bad_action", "action", other)),
            };
            vec![act, raw_id]
        };
        let res = run_cmd_raw(bin, &args, 30).await;
        if body.action == "restart" && res.0 == 0 {
            run_cmd_raw(bin, &["start", raw_id], 30).await
        } else {
            res
        }
    };
    audit::record(&state.paths, "vm_changed", &auth.username, &auth.client_id, &[("action", json!(body.action)), ("vm", json!(vm_id))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

fn resolve_console_allowlist(state: &AppState, console_id: &str) -> Option<(String, u16)> {
    let allow = state
        .config
        .settings()
        .get("vm_console")
        .and_then(|v| v.get("allowlist"))
        .and_then(|v| v.as_object())?
        .clone();
    let entry = allow.get(console_id)?.as_object()?;
    let host = entry.get("host").and_then(|v| v.as_str()).unwrap_or("127.0.0.1");
    let port = entry.get("port").and_then(|v| v.as_u64())? as u16;
    // Security boundary: console bridge only ever connects to loopback listeners
    let is_lo = host == "localhost"
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if !is_lo || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

async fn vm_console_session(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(console_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if auth.kind != AuthKind::BrowserSession || !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some((host, port)) = resolve_console_allowlist(&state, &console_id) else {
        return Err(ApiError::from_code("vm_console.unavailable"));
    };
    let ticket = uuid::Uuid::new_v4().simple().to_string();
    {
        let mut map = state.vm_tickets.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        map.insert(
            ticket.clone(),
            ConsoleTicket {
                console_id: console_id.clone(),
                host,
                port,
                username: auth.username.clone(),
                expires_at: now + Duration::from_secs(30),
            },
        );
    }
    let ws_path = format!("/api/vms/{console_id}/console/ws?ticket={ticket}");
    Ok(Json(json!({
        "ok": true,
        "console_id": console_id,
        "ticket": ticket,
        "ws_path": ws_path,
        "ws_url": ws_path,
        "expires_in": 30,
        "max_session_seconds": 3600,
        "view_only": false,
    })))
}

async fn vm_console_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(console_id): Path<String>,
    Query(q): Query<ConsoleWsQuery>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, ApiError> {
    let cookie = extract_cookie(&headers, COOKIE_NAME)
        .ok_or_else(|| ApiError::from_code("auth.login_required"))?;
    let acct = verify_session_token(&state.paths, &state.config, &cookie)
        .ok_or_else(|| ApiError::from_code("auth.login_required"))?;
    if acct.role != "admin" {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let ticket = {
        let mut map = state.vm_tickets.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&q.ticket)
    }
    .ok_or_else(|| ApiError::from_code("vm_console.unavailable"))?;
    if ticket.expires_at < Instant::now() || ticket.console_id != console_id || ticket.username != acct.username {
        return Err(ApiError::from_code("vm_console.unavailable"));
    }
    Ok(ws.on_upgrade(move |socket| bridge_vnc_ws(socket, ticket.host, ticket.port)))
}

async fn bridge_vnc_ws(socket: WebSocket, host: String, port: u16) {
    let Ok(Ok(stream)) = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    else {
        return;
    };
    let (mut tcp_r, mut tcp_w) = stream.into_split();
    let (mut ws_tx, mut ws_rx) = socket.split();

    let to_ws = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx.send(Message::Binary(buf[..n].to_vec().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let to_tcp = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(data) => {
                    if tcp_w.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    tokio::select! {
        _ = to_ws => {}
        _ = to_tcp => {}
    }
}
