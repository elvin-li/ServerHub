use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_text, run_cmd_raw, tail_lines_file};
use crate::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;

const TUNNEL_LABEL: &str = "local.cloudflared-tunnel";

#[derive(Deserialize)]
pub struct CreateBody {
    name: String,
}

#[derive(Deserialize)]
pub struct StartTunnelBody {
    tunnel: String,
}

#[derive(Deserialize)]
pub struct StartTokenBody {
    token: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
pub struct RouteDnsBody {
    tunnel: String,
    hostname: String,
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_tail")]
    lines: usize,
}
fn default_tail() -> usize {
    120
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/cloudflared/status", get(cf_status))
        .route("/api/cloudflared/login", post(cf_login))
        .route("/api/cloudflared/login/poll", get(cf_login_poll))
        .route("/api/cloudflared/create", post(cf_create))
        .route("/api/cloudflared/start", post(cf_start_tunnel))
        .route("/api/cloudflared/start-token", post(cf_start_token))
        .route("/api/cloudflared/stop", post(cf_stop))
        .route("/api/cloudflared/restart", post(cf_restart))
        .route("/api/cloudflared/route-dns", post(cf_route))
        .route("/api/cloudflared/logs", get(cf_logs))
        .route("/api/cloudflared/uninstall-service", post(cf_uninstall_service))
}

fn cf_bin() -> Option<&'static str> {
    ["/opt/homebrew/bin/cloudflared", "/usr/local/bin/cloudflared"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
}

fn cf_dir() -> PathBuf {
    crate::paths::user_home()
        .unwrap_or_else(|| PathBuf::from("/var/empty"))
        .join(".cloudflared")
}

async fn cf_status_val(state: &AppState) -> Value {
    let bin = cf_bin();
    let cert = cf_dir().join("cert.pem");
    let plist = state.paths.agents_dir.join(format!("{TUNNEL_LABEL}.plist"));
    let (_, pgrep, _) = run_cmd_raw("/usr/bin/pgrep", &["-x", "cloudflared"], 3).await;
    let running = !pgrep.trim().is_empty();
    let ver = if let Some(b) = bin {
        let (_, v, _) = run_cmd_raw(b, &["--version"], 4).await;
        v.trim().to_string()
    } else {
        String::new()
    };
    json!({
        "installed": bin.is_some(),
        "binary": bin.unwrap_or(""),
        "version": ver,
        "logged_in": cert.is_file(),
        "cert_path": cert.to_string_lossy(),
        "running": running,
        "service_installed": plist.is_file(),
        "plist": plist.is_file(),
        "active_tunnel": Value::Null,
        "has_token": false,
        "token_ok": false,
        "crash_loop": false,
        "login_url": Value::Null,
        "tunnels": [],
        "tunnels_error": Value::Null,
    })
}

async fn cf_status(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    Json(cf_status_val(&state).await)
}

async fn cf_login(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some(b) = cf_bin() else {
        return Err(ApiError::from_code("cloudflared.not_installed"));
    };
    let cert = cf_dir().join("cert.pem");
    if cert.is_file() {
        return Ok(Json(json!({
            "ok": true,
            "already": true,
            "logged_in": true,
            "login_url": Value::Null,
        })));
    }
    let bin_owned = b.to_string();
    tokio::spawn(async move {
        let _ = run_cmd_raw(&bin_owned, &["tunnel", "login"], 180).await;
    });
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("login_started"))]);
    Ok(Json(json!({
        "ok": true,
        "already": false,
        "logged_in": false,
        "login_url": Value::Null,
        "message": "Login started",
    })))
}

async fn cf_login_poll(_auth: AuthContext) -> Json<Value> {
    let cert = cf_dir().join("cert.pem");
    Json(json!({ "logged_in": cert.is_file(), "cert_path": cert.to_string_lossy() }))
}

async fn cf_create(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<CreateBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some(b) = cf_bin() else {
        return Err(ApiError::from_code("cloudflared.not_installed"));
    };
    let (rc, out, err) = run_cmd_raw(b, &["tunnel", "create", body.name.trim()], 15).await;
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("create")), ("tunnel", json!(body.name))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn install_cf_plist(state: &AppState, bin: &str, args: Vec<String>) -> Result<Value, ApiError> {
    let plist_path = state.paths.agents_dir.join(format!("{TUNNEL_LABEL}.plist"));
    let log_dir = crate::paths::user_home()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("Library")
        .join("Logs");
    let _ = std::fs::create_dir_all(&log_dir);
    let out_log = log_dir.join("cloudflared.out.log").to_string_lossy().to_string();
    let err_log = log_dir.join("cloudflared.err.log").to_string_lossy().to_string();

    let mut prog_args = vec![plist::Value::String(bin.to_string())];
    for a in args {
        prog_args.push(plist::Value::String(a));
    }
    let mut dict = plist::Dictionary::new();
    dict.insert("Label".to_string(), plist::Value::String(TUNNEL_LABEL.to_string()));
    dict.insert("ProgramArguments".to_string(), plist::Value::Array(prog_args));
    dict.insert("RunAtLoad".to_string(), plist::Value::Boolean(true));
    dict.insert("KeepAlive".to_string(), plist::Value::Boolean(true));
    dict.insert("StandardOutPath".to_string(), plist::Value::String(out_log));
    dict.insert("StandardErrorPath".to_string(), plist::Value::String(err_log));
    let mut buf = Vec::new();
    plist::Value::Dictionary(dict)
        .to_writer_xml(&mut buf)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_text(&plist_path, &buf, 0o644)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    let uid = unsafe { libc::getuid() };
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{TUNNEL_LABEL}");
    let _ = run_cmd_raw("/bin/launchctl", &["bootout", &target], 8).await;
    let (rc, _, err) = run_cmd_raw("/bin/launchctl", &["bootstrap", &domain, &plist_path.to_string_lossy()], 10).await;
    Ok(json!({ "ok": rc == 0, "message": if rc == 0 { "Tunnel started".to_string() } else { err } }))
}

async fn cf_start_tunnel(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<StartTunnelBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let b = cf_bin().ok_or_else(|| ApiError::from_code("cloudflared.not_installed"))?;
    let res = install_cf_plist(&state, b, vec!["tunnel".into(), "run".into(), body.tunnel.clone()]).await?;
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("start")), ("tunnel", json!(body.tunnel))]);
    Ok(Json(res))
}

async fn cf_start_token(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<StartTokenBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let b = cf_bin().ok_or_else(|| ApiError::from_code("cloudflared.not_installed"))?;
    let res = install_cf_plist(&state, b, vec!["tunnel".into(), "run".into(), "--token".into(), body.token.clone()]).await?;
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("start_token")), ("label", json!(body.label.unwrap_or_default()))]);
    Ok(Json(res))
}

async fn cf_stop(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{TUNNEL_LABEL}");
    let (rc, out, err) = run_cmd_raw("/bin/launchctl", &["bootout", &target], 10).await;
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("stop"))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn cf_restart(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{TUNNEL_LABEL}");
    let (rc, out, err) = run_cmd_raw("/bin/launchctl", &["kickstart", "-k", &target], 10).await;
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("restart"))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn cf_route(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RouteDnsBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let b = cf_bin().ok_or_else(|| ApiError::from_code("cloudflared.not_installed"))?;
    let (rc, out, err) = run_cmd_raw(b, &["tunnel", "route", "dns", &body.tunnel, &body.hostname], 15).await;
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("route_dns")), ("hostname", json!(body.hostname))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn cf_logs(_auth: AuthContext, Query(q): Query<LogsQuery>) -> Json<Value> {
    let log_path = crate::paths::user_home()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("Library")
        .join("Logs")
        .join("cloudflared.err.log");
    let lines = tail_lines_file(&log_path, q.lines.clamp(10, 1000), 256 * 1024).join("\n");
    Json(json!({ "lines": lines, "path": log_path.to_string_lossy() }))
}

async fn cf_uninstall_service(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{TUNNEL_LABEL}");
    let _ = run_cmd_raw("/bin/launchctl", &["bootout", &target], 10).await;
    let plist_path = state.paths.agents_dir.join(format!("{TUNNEL_LABEL}.plist"));
    let _ = std::fs::remove_file(&plist_path);
    audit::record(&state.paths, "tunnel_changed", &auth.username, &auth.client_id, &[("action", json!("uninstall"))]);
    Ok(Json(json!({ "ok": true })))
}
