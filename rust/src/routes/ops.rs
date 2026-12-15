use crate::audit;
use crate::auth::AuthContext;
use crate::config::default_route_interface;
use crate::error::ApiError;
use crate::native::exec::{
    app_bundle_path, atomic_write_secret, atomic_write_text, read_json_capped,
    resolve_launcher_agent, resolve_legacy_menubar_agent, resolve_panel_agent, run_cmd_raw,
    tail_lines_file,
};
use crate::native::launchd::redact_secrets;
use crate::probe::validate_probe_url;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Local;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Deserialize)]
pub struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
}
fn default_audit_limit() -> usize {
    100
}

#[derive(Deserialize)]
pub struct LoginItemPatch {
    enabled: bool,
}

#[derive(Deserialize)]
pub struct TailQuery {
    #[serde(default = "default_log_lines")]
    lines: usize,
}
fn default_log_lines() -> usize {
    200
}

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct PowerBody {
    action: String,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct WolBody {
    #[serde(default = "default_true")]
    enabled: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct UpsShutdownPatch {
    enabled: Option<bool>,
    trigger_pct: Option<Value>,
    trigger_remaining_min: Option<Value>,
    require_both: Option<bool>,
    stacks: Option<Value>,
    stop_scripts: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct UpsSettingsPatch {
    alerts_enabled: Option<bool>,
    low_battery_pct: Option<u64>,
    shutdown: Option<UpsShutdownPatch>,
}

#[derive(Deserialize)]
pub struct UpsHaltPatch {
    haltlevel: i64,
}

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

pub fn router() -> Router<AppState> {
    Router::new()
        // Audit
        .route("/api/audit/auth", get(audit_auth))
        // Launcher
        .route("/api/launcher", get(launcher_status))
        .route("/api/launcher/open", post(launcher_open))
        .route("/api/launcher/login", put(launcher_login))
        .route("/api/launcher/panel/{action}", post(launcher_panel))
        // Logs
        .route("/api/logs", get(logs_sources))
        .route("/api/logs/{source_id}", get(logs_tail))
        // Sites
        .route("/api/sites", get(sites_list))
        .route("/api/sites/{site_id}/config", get(sites_config))
        // Power & Screen Sharing
        .route("/api/system/power", get(power_overview))
        .route("/api/system/power/action", post(power_action))
        .route("/api/system/power/wol", put(power_wol))
        .route("/api/system/screensharing", get(screensharing_status))
        .route("/api/system/screensharing/enable", post(screensharing_enable))
        .route("/api/system/screensharing/disable", post(screensharing_disable))
        // UPS
        .route("/api/ups", get(ups_status))
        .route("/api/ups/settings", put(ups_settings_put))
        .route("/api/ups/shutdown/plan", get(ups_shutdown_plan))
        .route("/api/ups/shutdown/drill", post(ups_shutdown_drill))
        .route("/api/ups/halt", put(ups_halt))
        // Notify channels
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

// ── Audit ─────────────────────────────────────────────────────────────────────

async fn audit_auth(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let limit = q.limit.clamp(1, 500);
    let lines = tail_lines_file(&state.paths.audit_log_file(), limit, 1024 * 1024);
    let mut entries = Vec::new();
    for ln in lines {
        let trimmed = ln.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(trimmed) {
            for (k, v) in obj.iter_mut() {
                let low = k.to_ascii_lowercase();
                if crate::audit::is_secret_key(&low) {
                    *v = json!("***redacted***");
                } else if let Some(s) = v.as_str() {
                    *v = Value::String(redact_secrets(s));
                }
            }
            entries.push(Value::Object(obj));
        }
    }
    Ok(Json(json!({
        "entries": entries,
        "count": entries.len(),
        "max_limit": 500,
        "retained_lines": 5000,
    })))
}

// ── Launcher ──────────────────────────────────────────────────────────────────

async fn launchd_job_state(label: &str) -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let (rc, out, _) = run_cmd_raw("/bin/launchctl", &["print", &format!("gui/{uid}/{label}")], 5).await;
    if rc != 0 {
        return None;
    }
    let mut depth = 0i32;
    for line in out.lines() {
        let s = line.trim();
        if depth == 1 {
            if let Some(rest) = s.strip_prefix("state = ") {
                return Some(rest.trim().to_string());
            }
        }
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
    }
    Some("unknown".to_string())
}

async fn launcher_status(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> Json<Value> {
    let app = app_bundle_path();
    let (panel_plist, panel_label) = resolve_panel_agent(&state.paths);
    let (launcher_plist, launcher_label) = resolve_launcher_agent(&state.paths);
    let (_, legacy_label) = resolve_legacy_menubar_agent(&state.paths);

    let uid_str = unsafe { libc::getuid() }.to_string();
    let app_fut = async {
        let Some(ref p) = app else {
            return false;
        };
        let exe = p.join("Contents").join("MacOS").join("ServerHub");
        let exe_str = exe.to_string_lossy().to_string();
        let (rc, _, _) = run_cmd_raw("/usr/bin/pgrep", &["-u", &uid_str, "-f", "-x", &exe_str], 5).await;
        rc == 0
    };
    let (app_running, panel_state, launcher_state, legacy_state) = tokio::join!(
        app_fut,
        launchd_job_state(&panel_label),
        launchd_job_state(&launcher_label),
        launchd_job_state(&legacy_label),
    );

    Json(json!({
        "app_installed": app.is_some(),
        "app_path": app.as_ref().map(|p| p.to_string_lossy().to_string()),
        "app_running": app_running,
        "panel_running": panel_state.as_deref() == Some("running"),
        "panel_job_state": panel_state,
        "panel_registered": panel_plist.is_file(),
        "login_enabled": launcher_plist.is_file(),
        "launcher_registered": launcher_state.is_some(),
        "legacy_menubar_registered": legacy_state.is_some(),
        "runtime_path": state.paths.runtime_root.to_string_lossy(),
    }))
}

async fn launcher_open(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("launcher.admin_required")?;
    let Some(app) = app_bundle_path() else {
        return Ok(Json(json!({ "ok": false, "code": "launcher.not_installed" })));
    };
    let app_str = app.to_string_lossy().to_string();
    let (rc, out, err) = run_cmd_raw("/usr/bin/open", &["-gj", &app_str], 10).await;
    audit::record(
        &state.paths,
        "launcher_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("open"))],
    );
    Ok(Json(json!({
        "ok": rc == 0,
        "message": if rc == 0 {
            if out.trim().is_empty() { "opened".to_string() } else { out.trim().to_string() }
        } else {
            err.trim().to_string()
        }
    })))
}

async fn launcher_login(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<LoginItemPatch>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("launcher.admin_required")?;
    let (launcher_plist, launcher_label) = resolve_launcher_agent(&state.paths);
    let uid = unsafe { libc::getuid() };
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{launcher_label}");

    let res = if body.enabled {
        let Some(app) = app_bundle_path() else {
            return Ok(Json(json!({ "ok": false, "code": "launcher.not_installed" })));
        };
        let home = crate::paths::user_home()
            .ok_or_else(|| ApiError::with_detail("internal", "home directory unavailable"))?;
        let logs = home.join("Library").join("Logs");
        let _ = std::fs::create_dir_all(&logs);
        let mut dict = plist::Dictionary::new();
        dict.insert("Label".to_string(), plist::Value::String(launcher_label.clone()));
        dict.insert(
            "ProgramArguments".to_string(),
            plist::Value::Array(vec![
                plist::Value::String("/usr/bin/open".to_string()),
                plist::Value::String("-gj".to_string()),
                plist::Value::String(app.to_string_lossy().to_string()),
            ]),
        );
        dict.insert("RunAtLoad".to_string(), plist::Value::Boolean(true));
        dict.insert("ProcessType".to_string(), plist::Value::String("Interactive".to_string()));
        dict.insert("LimitLoadToSessionType".to_string(), plist::Value::String("Aqua".to_string()));
        dict.insert(
            "StandardOutPath".to_string(),
            plist::Value::String(logs.join("serverhub-launcher.out.log").to_string_lossy().to_string()),
        );
        dict.insert(
            "StandardErrorPath".to_string(),
            plist::Value::String(logs.join("serverhub-launcher.err.log").to_string_lossy().to_string()),
        );
        let mut buf = Vec::new();
        plist::Value::Dictionary(dict)
            .to_writer_xml(&mut buf)
            .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
        atomic_write_text(&launcher_plist, &buf, 0o644)
            .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
        let _ = run_cmd_raw("/bin/launchctl", &["bootout", &target], 8).await;
        let _ = run_cmd_raw("/bin/launchctl", &["enable", &target], 5).await;
        let plist_str = launcher_plist.to_string_lossy().to_string();
        let (rc, _, err) = run_cmd_raw("/bin/launchctl", &["bootstrap", &domain, &plist_str], 10).await;
        let ok = rc == 0 || launchd_job_state(&launcher_label).await.is_some();
        json!({ "ok": ok, "message": if ok { "enabled".to_string() } else { err } })
    } else {
        let _ = run_cmd_raw("/bin/launchctl", &["bootout", &target], 8).await;
        let _ = run_cmd_raw("/bin/launchctl", &["disable", &target], 5).await;
        let _ = std::fs::remove_file(&launcher_plist);
        let ok = launchd_job_state(&launcher_label).await.is_none() && !launcher_plist.exists();
        json!({ "ok": ok, "message": if ok { "disabled" } else { "bootout failed" } })
    };

    audit::record(
        &state.paths,
        "launcher_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("login_item")), ("enabled", json!(body.enabled))],
    );
    Ok(Json(res))
}

async fn launcher_panel(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(action): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("launcher.admin_required")?;
    if !matches!(action.as_str(), "restart" | "stop") {
        return Err(ApiError::with_param("launcher.bad_action", "action", action));
    }
    let (_, panel_label) = resolve_panel_agent(&state.paths);
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{panel_label}");
    let script = if action == "restart" {
        format!("sleep 0.6; exec /bin/launchctl kickstart -k '{target}'")
    } else {
        format!("sleep 0.6; exec /bin/launchctl bootout '{target}'")
    };
    let _ = tokio::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    audit::record(
        &state.paths,
        "launcher_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(action))],
    );
    Ok(Json(json!({ "ok": true, "message": format!("panel {action} scheduled") })))
}

// ── Logs ──────────────────────────────────────────────────────────────────────

fn collect_log_sources(state: &AppState) -> Vec<Value> {
    let mut sources = Vec::new();
    let doc = state.config.load();
    if let Some(arr) = doc.get("log_sources").and_then(|v| v.as_array()) {
        for (i, item) in arr.iter().enumerate() {
            let Some(obj) = item.as_object() else { continue };
            let id = obj
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(|| format!("cfg-{i}"));
            let name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&id)
                .to_string();
            let raw_path = obj.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if raw_path.is_empty() {
                continue;
            }
            let path = if let Some(rest) = raw_path.strip_prefix("~/") {
                crate::paths::user_home()
                    .map(|h| h.join(rest).to_string_lossy().to_string())
                    .unwrap_or(raw_path)
            } else {
                raw_path
            };
            let p = PathBuf::from(&path);
            let exists = p.is_file();
            let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            sources.push(json!({
                "id": id,
                "name": name,
                "path": path,
                "exists": exists,
                "size": size,
                "size_bytes": size,
            }));
        }
    }
    if let Some(home) = crate::paths::user_home() {
        let log_dir = home.join("Library").join("Logs");
        if let Ok(entries) = std::fs::read_dir(&log_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("log") && p.is_file() {
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    let id = format!("userlog.{fname}");
                    if !sources.iter().any(|s| s.get("path").and_then(|v| v.as_str()) == Some(&p.to_string_lossy())) {
                        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        sources.push(json!({
                            "id": id,
                            "name": fname,
                            "path": p.to_string_lossy(),
                            "exists": true,
                            "size": size,
                            "size_bytes": size,
                        }));
                    }
                }
            }
        }
    }
    sources
}

async fn logs_sources(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(json!({ "sources": collect_log_sources(&state) })))
}

async fn logs_tail(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(source_id): Path<String>,
    Query(q): Query<TailQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let sources = collect_log_sources(&state);
    let Some(src) = sources
        .into_iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&source_id))
    else {
        return Err(ApiError::with_param("logs.not_found", "id", source_id));
    };
    let path_str = src.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let lines_n = q.lines.clamp(10, 2000);
    let raw_lines = tail_lines_file(std::path::Path::new(path_str), lines_n, 256 * 1024);
    let line_count = raw_lines.len();
    let text = redact_secrets(&raw_lines.join("\n"));
    let size = std::fs::metadata(path_str).map(|m| m.len()).unwrap_or(0);
    Ok(Json(json!({
        "id": source_id,
        "name": src.get("name").cloned().unwrap_or(json!("")),
        "path": path_str,
        "size": size,
        "lines": line_count,
        "log": text,
        "text": text,
    })))
}

// ── Sites discovery ───────────────────────────────────────────────────────────

async fn probe_tcp_open(port: u16) -> bool {
    tokio::time::timeout(
        Duration::from_millis(500),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false)
}

async fn discover_sites(state: &AppState, force: bool) -> Value {
    let mut sites = Vec::new();
    let mut seen_urls = HashSet::new();
    let nginx_roots = [
        PathBuf::from("/opt/homebrew/etc/nginx"),
        PathBuf::from("/usr/local/etc/nginx"),
        PathBuf::from("/etc/nginx"),
    ];
    for root in nginx_roots {
        for sub in ["servers", "sites-enabled", "conf.d"] {
            let dir = root.join(sub);
            if let Ok(ents) = std::fs::read_dir(&dir) {
                for ent in ents.flatten() {
                    let p = ent.path();
                    if !p.is_file() {
                        continue;
                    }
                    let Ok(text) = std::fs::read_to_string(&p) else { continue };
                    let mut ports = Vec::new();
                    let mut hosts = Vec::new();
                    let mut tls = false;
                    for ln in text.lines() {
                        let t = ln.trim();
                        if t.starts_with('#') {
                            continue;
                        }
                        if t.starts_with("listen ") {
                            if t.contains("ssl") {
                                tls = true;
                            }
                            for tok in t.split_whitespace().skip(1) {
                                let clean = tok.trim_end_matches(';');
                                let port_part = clean.rsplit(':').next().unwrap_or(clean);
                                if let Ok(port) = port_part.parse::<u16>() {
                                    ports.push(port);
                                }
                            }
                        } else if t.starts_with("server_name ") {
                            for tok in t.trim_end_matches(';').split_whitespace().skip(1) {
                                if tok != "_" && !tok.contains('*') && !tok.starts_with('~') {
                                    hosts.push(tok.to_string());
                                }
                            }
                        }
                    }
                    let port = ports.first().copied().unwrap_or(if tls { 443 } else { 80 });
                    let scheme = if tls || port == 443 || port == 8443 { "https" } else { "http" };
                    let host = hosts.first().cloned().unwrap_or_else(|| "localhost".to_string());
                    let url = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                        format!("{scheme}://{host}")
                    } else {
                        format!("{scheme}://{host}:{port}")
                    };
                    if !seen_urls.insert(url.clone()) {
                        continue;
                    }
                    let up = probe_tcp_open(port).await;
                    let sid = hex::encode(Sha256::digest(p.to_string_lossy().as_bytes()))[..12].to_string();
                    sites.push(json!({
                        "id": sid,
                        "name": host,
                        "source": "nginx",
                        "url": url,
                        "host": host,
                        "port": port,
                        "scheme": scheme,
                        "up": up,
                        "status": if up { "ok" } else { "down" },
                        "actions": ["open", "view_config", "test", "reload"],
                        "config_path": p.to_string_lossy(),
                    }));
                }
            }
        }
    }

    // Add panel service URLs with ports
    let st = state.workloads.full_status(force).await;
    if let Some(groups) = st.get("groups").and_then(|v| v.as_array()) {
        for g in groups {
            if let Some(svcs) = g.get("services").and_then(|v| v.as_array()) {
                for s in svcs {
                    if s.get("state").and_then(|v| v.as_str()) != Some("ok") {
                        continue;
                    }
                    let Some(url) = s.get("url").and_then(|v| v.as_str()) else { continue };
                    if url.is_empty() || !seen_urls.insert(url.to_string()) {
                        continue;
                    }
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let port = s.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
                    sites.push(json!({
                        "id": s.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                        "name": name,
                        "source": s.get("kind").and_then(|v| v.as_str()).unwrap_or("service"),
                        "url": url,
                        "port": port,
                        "scheme": if url.starts_with("https://") { "https" } else { "http" },
                        "up": true,
                        "status": "ok",
                        "actions": ["open"],
                    }));
                }
            }
        }
    }

    let mut source_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for site in &sites {
        if let Some(src) = site.get("source").and_then(|v| v.as_str()) {
            if !src.is_empty() {
                source_set.insert(src.to_string());
            }
        }
    }
    let sources_list: Vec<String> = source_set.into_iter().collect();
    json!({
        "sites": sites,
        "sources": sources_list,
        "notes": {},
    })
}

async fn sites_list(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<ForceQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(discover_sites(&state, q.force).await))
}

async fn sites_config(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(site_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let data = discover_sites(&state, false).await;
    let sites = data.get("sites").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(hit) = sites
        .into_iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&site_id))
    else {
        return Err(ApiError::with_param("sites.not_found", "id", site_id));
    };
    let path = hit.get("config_path").and_then(|v| v.as_str()).unwrap_or("");
    let content = if !path.is_empty() {
        std::fs::read_to_string(path).unwrap_or_default()
    } else {
        String::new()
    };
    Ok(Json(json!({
        "id": site_id,
        "path": path,
        "content": redact_secrets(&content),
    })))
}

// ── Power & Screen Sharing ────────────────────────────────────────────────────

async fn screensharing_info(state: &AppState) -> Value {
    let running = probe_tcp_open(5900).await;
    let host = state.config.host_ip();
    let vnc_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    json!({
        "running": running,
        "port": 5900,
        "host": host,
        "vnc_url": format!("vnc://{vnc_host}:5900"),
        "hint": if running {
            "Enabled: click “Remote Connect” to connect with the built-in Screen Sharing app"
        } else {
            "Disabled: click “Enable Screen Sharing”, or turn it on manually in System Settings › General › Sharing › Screen Sharing"
        }
    })
}

pub async fn ups_snapshot_for_parity() -> Value {
    ups_snapshot().await
}

pub async fn power_overview_for_parity(state: &AppState) -> Value {
    let dev = default_route_interface().unwrap_or_default();
    let ss = screensharing_info(state).await;
    json!({
        "iface": dev,
        "host_ip": state.config.host_ip(),
        "screen_sharing": ss,
    })
}

async fn power_overview(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let dev = default_route_interface().unwrap_or_default();
    let mac_fut = async {
        if dev.is_empty() {
            return String::new();
        }
        let (rc, out, _) = run_cmd_raw("/sbin/ifconfig", &[&dev], 5).await;
        if rc != 0 {
            return String::new();
        }
        for ln in out.lines() {
            let s = ln.trim();
            if let Some(rest) = s.strip_prefix("ether ") {
                if let Some(tok) = rest.split_whitespace().next() {
                    return tok.to_string();
                }
            }
        }
        String::new()
    };
    let womp_fut = async {
        let (rc, out, _) = run_cmd_raw("/usr/bin/pmset", &["-g"], 5).await;
        if rc != 0 {
            return None;
        }
        for ln in out.lines() {
            let mut it = ln.split_whitespace();
            if it.next() == Some("womp") {
                if let Some(v) = it.next() {
                    return Some(v == "1");
                }
            }
        }
        None
    };
    let (mac, womp, ss) = tokio::join!(mac_fut, womp_fut, screensharing_info(&state));
    let host_ip = state.config.host_ip();
    Ok(Json(json!({
        "actions": ["shutdown", "restart", "sleep"],
        "wol": {
            "enabled": womp,
            "iface": dev,
            "mac": mac,
            "hint": "Wake-on-LAN can only wake a sleeping machine, and the magic packet must come from another device on the LAN; it cannot power on a Mac that is fully shut down.",
        },
        "screen_sharing": ss,
        "host_ip": host_ip,
        "perf_tips": [
            "In the client's Screen Sharing app, choose View › Adaptive Quality for a more responsive session on weak networks.",
            "On the controlled Mac, lowering the resolution and disabling dynamic wallpaper/transparency noticeably improves VNC smoothness.",
            "Between two Macs, prefer the built-in Screen Sharing over third-party VNC clients — it uses Apple-optimized encoding.",
            "Keep the machine awake while remoting: raise displaysleep in power management or use a caffeinate-style tool."
        ]
    })))
}

async fn power_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<PowerBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let act = body.action.trim().to_ascii_lowercase();
    if !matches!(act.as_str(), "shutdown" | "restart" | "sleep") {
        return Err(ApiError::with_param("power.unknown_action", "action", act));
    }
    if !body.confirm {
        return Err(ApiError::from_code("power.confirm_required"));
    }
    let act_bg = act.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if act_bg == "sleep" {
            let _ = run_cmd_raw("/usr/bin/pmset", &["sleepnow"], 10).await;
        } else {
            let verb = if act_bg == "shutdown" { "shut down" } else { "restart" };
            let script = format!("tell app \"System Events\" to {verb}");
            let (rc, _, _) = run_cmd_raw("/usr/bin/osascript", &["-e", &script], 15).await;
            if rc != 0 {
                let flag = if act_bg == "shutdown" { "-h" } else { "-r" };
                let _ = run_cmd_raw("/usr/bin/sudo", &["-n", "/sbin/shutdown", flag, "now"], 10).await;
            }
        }
    });
    audit::record(
        &state.paths,
        "power_action",
        &auth.username,
        &auth.client_id,
        &[("action", json!(act))],
    );
    Ok(Json(json!({
        "ok": true,
        "action": act,
        "scheduled_in_sec": 2.0,
        "message": format!("{act} command sent; it will run in about 2 seconds"),
    })))
}

async fn power_wol(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WolBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let val = if body.enabled { "1" } else { "0" };
    let (mut rc, mut out, mut err) = run_cmd_raw("/usr/bin/pmset", &["-a", "womp", val], 8).await;
    if rc != 0 {
        (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/usr/bin/pmset", "-a", "womp", val], 8).await;
    }
    let ok = rc == 0;
    let msg = if ok {
        format!("Wake-on-LAN {}", if body.enabled { "enabled" } else { "disabled" })
    } else {
        let base = if !err.trim().is_empty() { err } else { out };
        format!("{} · run manually: sudo pmset -a womp {val}", base.trim())
    };
    audit::record(
        &state.paths,
        "power_wol_changed",
        &auth.username,
        &auth.client_id,
        &[
            ("action", json!(if body.enabled { "enable" } else { "disable" })),
            ("outcome", json!(if ok { "success" } else { "failure" })),
        ],
    );
    Ok(Json(json!({ "ok": ok, "enabled": body.enabled, "message": msg })))
}

async fn screensharing_status(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(screensharing_info(&state).await))
}

async fn set_screen_sharing(
    state: &AppState,
    auth: &AuthContext,
    enabled: bool,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    let plist = "/System/Library/LaunchDaemons/com.apple.screensharing.plist";
    let args = if enabled {
        vec!["-n", "/bin/launchctl", "load", "-w", plist]
    } else {
        vec!["-n", "/bin/launchctl", "unload", "-w", plist]
    };
    let (rc, _, err) = run_cmd_raw("/usr/bin/sudo", &args, 15).await;
    let ok = rc == 0;
    audit::record(
        &state.paths,
        "system_sharing_changed",
        &auth.username,
        &auth.client_id,
        &[
            ("action", json!(if enabled { "enable" } else { "disable" })),
            ("service", json!("screen_sharing")),
            ("outcome", json!(if ok { "success" } else { "failure" })),
        ],
    );
    if !ok {
        return Err(ApiError::with_detail("shares.operation_failed", err.trim()));
    }
    Ok(Json(json!({
        "ok": true,
        "service": "screen_sharing",
        "enabled": enabled,
    })))
}

async fn screensharing_enable(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    set_screen_sharing(&state, &auth, true).await
}

async fn screensharing_disable(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    set_screen_sharing(&state, &auth, false).await
}

// ── UPS ───────────────────────────────────────────────────────────────────────

pub async fn ups_snapshot() -> Value {
    let (batt_res, ups_res) = tokio::join!(
        run_cmd_raw("/usr/bin/pmset", &["-g", "batt"], 5),
        run_cmd_raw("/usr/bin/pmset", &["-g", "ups"], 5),
    );
    let mut source = "unknown";
    let mut present = false;
    let mut device_name: Option<String> = None;
    let mut percent: Option<u64> = None;
    let mut charging = false;
    let mut remaining_min: Option<u64> = None;
    for line in batt_res.1.lines() {
        let s = line.trim();
        let low = s.to_ascii_lowercase();
        if low.contains("now drawing from") {
            if low.contains("ac") {
                source = "ac";
            } else if low.contains("ups") {
                source = "ups";
            } else if low.contains("battery") {
                source = "battery";
            }
            continue;
        }
        if s.starts_with('-') && !low.contains("present: false") {
            present = true;
            let body = &s[1..];
            let name = body.split("(id=").next().unwrap_or("").split('\t').next().unwrap_or("").trim();
            if !name.is_empty() {
                device_name = Some(name.to_string());
            }
            if let Some(pct_idx) = body.find('%') {
                let prefix = &body[..pct_idx];
                let digits: String = prefix.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<String>().chars().rev().collect();
                if let Ok(v) = digits.parse::<u64>() {
                    percent = Some(v.min(100));
                }
            }
            charging = (low.contains("charging") && !low.contains("discharging") && !low.contains("not charging"))
                || low.contains("finishing charge");
            if !charging && !low.contains("charged") && !low.contains("ac attached") {
                if let Some(rem_idx) = low.find(" remaining") {
                    let before = &low[..rem_idx];
                    if let Some(tok) = before.split_whitespace().last() {
                        if let Some((h, m)) = tok.split_once(':') {
                            if let (Ok(hv), Ok(mv)) = (h.parse::<u64>(), m.parse::<u64>()) {
                                remaining_min = Some(hv * 60 + mv);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut halt_level: Option<i64> = None;
    let mut halt_after: Option<i64> = None;
    let mut halt_remain: Option<i64> = None;
    for line in ups_res.1.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("haltlevel") => halt_level = it.next().and_then(|s| s.parse::<i64>().ok()),
            Some("haltafter") => halt_after = it.next().and_then(|s| s.parse::<i64>().ok()),
            Some("haltremain") => halt_remain = it.next().and_then(|s| s.parse::<i64>().ok()),
            _ => {}
        }
    }
    let halt_levels = if halt_level.is_some() || halt_after.is_some() || halt_remain.is_some() {
        json!({
            "haltlevel": halt_level,
            "haltafter": halt_after,
            "haltremain": halt_remain,
        })
    } else {
        Value::Null
    };
    json!({
        "present": present,
        "source": source,
        "on_ac": source == "ac",
        "on_battery": source == "ups" || source == "battery",
        "name": device_name,
        "device_name": device_name,
        "battery_percent": percent,
        "charging": charging,
        "time_remaining_min": remaining_min,
        "haltlevel": halt_level,
        "halt_levels": halt_levels,
        "hint": "",
    })
}

fn ups_cfg_with_defaults(state: &AppState) -> Value {
    let settings = state.config.settings();
    let raw = settings.get("ups").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let sd_raw = raw.get("shutdown").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    json!({
        "alerts_enabled": raw.get("alerts_enabled").and_then(|v| v.as_bool()).unwrap_or(true),
        "low_battery_pct": raw.get("low_battery_pct").and_then(|v| v.as_u64()).unwrap_or(20),
        "shutdown": {
            "enabled": sd_raw.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            "trigger_pct": sd_raw.get("trigger_pct").cloned().unwrap_or(json!(25)),
            "trigger_remaining_min": sd_raw.get("trigger_remaining_min").cloned().unwrap_or(Value::Null),
            "require_both": sd_raw.get("require_both").and_then(|v| v.as_bool()).unwrap_or(false),
            "stacks": sd_raw.get("stacks").cloned().unwrap_or(json!("all")),
            "stop_scripts": sd_raw.get("stop_scripts").cloned().unwrap_or(json!([])),
        }
    })
}

async fn ups_drill_payload(state: &AppState) -> Value {
    let snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(state);
    let sd = cfg.get("shutdown").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let present = snap.get("present").and_then(|v| v.as_bool()).unwrap_or(false);
    let on_batt = snap.get("on_battery").and_then(|v| v.as_bool()).unwrap_or(false);
    let pct = snap.get("battery_percent").and_then(|v| v.as_u64());
    let rem = snap.get("time_remaining_min").and_then(|v| v.as_u64());
    let enabled = sd.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    let trig_pct = sd.get("trigger_pct").and_then(|v| v.as_u64());
    let trig_rem = sd.get("trigger_remaining_min").and_then(|v| v.as_u64());
    let req_both = sd.get("require_both").and_then(|v| v.as_bool()).unwrap_or(false);
    let cond_pct = match (pct, trig_pct) {
        (Some(p), Some(tp)) => Some(p <= tp),
        _ => None,
    };
    let cond_rem = match (rem, trig_rem) {
        (Some(r), Some(tr)) => Some(r <= tr),
        _ => None,
    };
    let would = if present && on_batt {
        if req_both {
            matches!((cond_pct, cond_rem), (Some(true), Some(true)) | (Some(true), None) | (None, Some(true)))
        } else {
            cond_pct == Some(true) || cond_rem == Some(true)
        }
    } else {
        false
    };
    let mut steps = Vec::new();
    let mut scripts_cat = Vec::new();
    for sc in state.config.scripts() {
        if sc.stop.is_some() || sc.apple_container.is_some() {
            steps.push(json!({ "kind": "script", "id": sc.id, "name": sc.name, "running": false }));
            scripts_cat.push(json!({ "id": sc.id, "name": sc.name }));
        }
    }
    let stacks_cat: Vec<Value> = state
        .config
        .load()
        .get("stacks")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let id = s.get("id").and_then(|v| v.as_str())?;
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or(id);
                    Some(json!({ "id": id, "name": name }))
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "enabled": enabled,
        "would_trigger_now": enabled && would,
        "reason": "",
        "sensor_present": present,
        "on_battery": on_batt,
        "battery_percent": pct,
        "time_remaining_min": rem,
        "steps": steps,
        "catalog": { "stacks": stacks_cat, "scripts": scripts_cat },
    })
}

async fn ups_status(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let mut snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(&state);
    let mut policy_state = read_json_capped(&state.paths.ups_policy_state_file(), 64 * 1024)
        .unwrap_or_else(|| json!({ "phase": "idle", "last_run": Value::Null }));
    if let Some(ps) = policy_state.as_object_mut() {
        if !ps.contains_key("last") {
            let last_val = ps.get("last_run").cloned().unwrap_or(Value::Null);
            ps.insert("last".to_string(), last_val);
        }
    }
    let mut scripts_cat = Vec::new();
    for sc in state.config.scripts() {
        if sc.stop.is_some() || sc.apple_container.is_some() {
            scripts_cat.push(json!({ "id": sc.id, "name": sc.name }));
        }
    }
    let stacks_cat: Vec<Value> = state
        .config
        .load()
        .get("stacks")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let id = s.get("id").and_then(|v| v.as_str())?;
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or(id);
                    Some(json!({ "id": id, "name": name }))
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(m) = snap.as_object_mut() {
        m.insert("settings".to_string(), cfg);
        m.insert("shutdown_state".to_string(), policy_state.clone());
        m.insert("last".to_string(), policy_state.get("last_run").cloned().unwrap_or(Value::Null));
        m.insert("catalog".to_string(), json!({ "stacks": stacks_cat, "scripts": scripts_cat }));
    }
    Json(snap)
}

async fn ups_settings_put(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<UpsSettingsPatch>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if body.alerts_enabled.is_none() && body.low_battery_pct.is_none() && body.shutdown.is_none() {
        return Err(ApiError::from_code("ups.empty_patch"));
    }
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let settings = root
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            let ups_obj = settings
                .entry("ups")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("ups");
            if let Some(ae) = body.alerts_enabled {
                ups_obj.insert("alerts_enabled".to_string(), json!(ae));
            }
            if let Some(lb) = body.low_battery_pct {
                ups_obj.insert("low_battery_pct".to_string(), json!(lb.clamp(5, 95)));
            }
            if let Some(sd) = body.shutdown {
                let sd_obj = ups_obj
                    .entry("shutdown")
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .expect("shutdown");
                if let Some(en) = sd.enabled {
                    sd_obj.insert("enabled".to_string(), json!(en));
                }
                if let Some(tp) = sd.trigger_pct {
                    sd_obj.insert("trigger_pct".to_string(), tp);
                }
                if let Some(tr) = sd.trigger_remaining_min {
                    sd_obj.insert("trigger_remaining_min".to_string(), tr);
                }
                if let Some(rb) = sd.require_both {
                    sd_obj.insert("require_both".to_string(), json!(rb));
                }
                if let Some(st) = sd.stacks {
                    sd_obj.insert("stacks".to_string(), st);
                }
                if let Some(ss) = sd.stop_scripts {
                    sd_obj.insert("stop_scripts".to_string(), json!(ss));
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let mut snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(&state);
    if let Some(m) = snap.as_object_mut() {
        m.insert("settings".to_string(), cfg);
        m.insert("shutdown_state".to_string(), json!({ "phase": "idle" }));
    }
    Ok(Json(json!({ "ok": true, "ups": snap })))
}

async fn ups_shutdown_plan(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(ups_drill_payload(&state).await))
}

async fn ups_shutdown_drill(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let payload = ups_drill_payload(&state).await;
    audit::record(
        &state.paths,
        "ups_policy_drill",
        &auth.username,
        &auth.client_id,
        &[("would_trigger_now", payload.get("would_trigger_now").cloned().unwrap_or(json!(false)))],
    );
    Ok(Json(payload))
}

async fn ups_halt(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<UpsHaltPatch>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let lvl = body.haltlevel;
    if lvl != -1 && !(5..=95).contains(&lvl) {
        return Err(ApiError::from_code("ups.halt_bad_level"));
    }
    let lvl_s = lvl.to_string();
    let (rc, _, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/usr/bin/pmset", "-u", "haltlevel", &lvl_s], 15).await;
    if rc != 0 {
        return Err(ApiError::with_detail("shares.authorization_unavailable", err.trim()));
    }
    audit::record(
        &state.paths,
        "ups_halt_changed",
        &auth.username,
        &auth.client_id,
        &[("haltlevel", json!(lvl))],
    );
    let mut snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(&state);
    if let Some(m) = snap.as_object_mut() {
        m.insert("settings".to_string(), cfg);
    }
    Ok(Json(json!({ "ok": true, "ups": snap })))
}

// ── Notify channels ───────────────────────────────────────────────────────────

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
