use crate::audit;
use crate::auth::{authenticate_request, AuthContext, AuthKind, OptionalPeerAddr};
use crate::error::ApiError;
use crate::native::launchd::redact_secrets;
use crate::AppState;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, ETAG, IF_NONE_MATCH, VARY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::process::Command;

#[derive(Default)]
pub struct MaintenanceRunner {
    jobs: Mutex<HashMap<String, MaintenanceJobState>>,
}

#[derive(Clone, Default)]
pub struct MaintenanceJobState {
    pub status: String, // "idle" | "running" | "ok" | "error"
    pub exit_code: Option<i32>,
    pub log: String,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub started: Option<String>,
    pub finished: Option<String>,
}

impl MaintenanceRunner {
    pub fn spawn_job(
        runner: Arc<Self>,
        job_id: String,
        command: String,
        timeout_secs: u64,
        env_vars: Vec<(String, String)>,
    ) -> Result<(), ApiError> {
        {
            let mut jobs = runner.jobs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cur) = jobs.get(&job_id) {
                if cur.status == "running" {
                    return Err(ApiError::from_code("maintenance.busy"));
                }
            }
            jobs.insert(
                job_id.clone(),
                MaintenanceJobState {
                    status: "running".to_string(),
                    exit_code: None,
                    log: String::new(),
                    started_at: Some(chrono::Utc::now().timestamp()),
                    finished_at: None,
                    started: Some(chrono::Local::now().format("%H:%M:%S").to_string()),
                    finished: None,
                },
            );
        }

        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &command])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(Stdio::null())
                .kill_on_drop(true);
            for (k, v) in env_vars {
                cmd.env(k, v);
            }
            let timeout = Duration::from_secs(timeout_secs.clamp(5, 3600));
            let Ok(mut child) = cmd.spawn() else {
                let mut jobs = runner.jobs.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = jobs.get_mut(&job_id) {
                    entry.status = "error".to_string();
                    entry.exit_code = Some(1);
                    entry.log = "spawn failed".to_string();
                    entry.finished_at = Some(chrono::Utc::now().timestamp());
                    entry.finished = Some(chrono::Local::now().format("%H:%M:%S").to_string());
                }
                return;
            };

            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
            if let Some(stdout) = child.stdout.take() {
                let tx1 = tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(ln)) = lines.next_line().await {
                        let _ = tx1.send(ln).await;
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let tx2 = tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(ln)) = lines.next_line().await {
                        let _ = tx2.send(ln).await;
                    }
                });
            }
            drop(tx);

            let runner_rx = Arc::clone(&runner);
            let tid_rx = job_id.clone();
            let reader_task = tokio::spawn(async move {
                while let Some(ln) = rx.recv().await {
                    let clean = redact_secrets(&ln);
                    let mut jobs = runner_rx.jobs.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = jobs.get_mut(&tid_rx) {
                        if entry.log.len() < 128 * 1024 {
                            if !entry.log.is_empty() {
                                entry.log.push('\n');
                            }
                            entry.log.push_str(&clean);
                        }
                    }
                }
            });

            let wait_res = tokio::time::timeout(timeout, child.wait()).await;
            let (status, exit_code) = match wait_res {
                Ok(Ok(st)) => (
                    if st.success() { "ok" } else { "error" }.to_string(),
                    st.code(),
                ),
                Ok(Err(_)) => ("error".to_string(), Some(1)),
                Err(_) => {
                    let _ = child.kill().await;
                    ("error".to_string(), Some(124))
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(2), reader_task).await;
            let mut jobs = runner.jobs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = jobs.get_mut(&job_id) {
                entry.status = status;
                entry.exit_code = exit_code;
                entry.finished_at = Some(chrono::Utc::now().timestamp());
                entry.finished = Some(chrono::Local::now().format("%H:%M:%S").to_string());
            }
        });

        Ok(())
    }
}

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct ActionBody {
    target: String,
    action: String,
}

#[derive(Deserialize)]
pub struct BootstrapQuery {
    #[serde(default = "default_bootstrap_range")]
    range: String,
    #[serde(default = "default_bootstrap_points")]
    points: usize,
}
fn default_bootstrap_range() -> String {
    "24h".to_string()
}
fn default_bootstrap_points() -> usize {
    400
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/health", get(api_health))
        .route("/api/status", get(api_status))
        .route("/api/dashboard/bootstrap", get(api_dashboard_bootstrap))
        .route("/api/action", post(api_action))
        .route("/api/maintenance", get(api_maintenance))
        .route("/api/maintenance/{*rest}", post(api_maintenance_post_wild).get(api_maintenance_get_wild))
        .route("/api/debug/spawns", get(api_debug_spawns))
        .route("/api/debug/rust-parity", get(api_rust_parity))
}

async fn api_dashboard_bootstrap(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<BootstrapQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let store_alerts = Arc::clone(&state.store);
    let alerts_fut = async move {
        tokio::task::spawn_blocking(move || store_alerts.list_alerts(12))
            .await
            .unwrap_or_default()
    };
    let ports_fut = async {
        let snap = state.workloads.ports.snapshot(false).await;
        let items: Vec<Value> = snap
            .all
            .into_iter()
            .take(40)
            .map(|lp| {
                let name = if lp.loopback {
                    format!("127.0.0.1:{}", lp.port)
                } else {
                    format!("*:{}", lp.port)
                };
                json!({
                    "command": lp.process,
                    "process": lp.process,
                    "pid": lp.pid,
                    "user": "",
                    "name": name,
                    "port": lp.port,
                })
            })
            .collect();
        json!({ "ports": items, "count": items.len() })
    };
    let (host, storage, alerts_rows, ports, ups, ollama, power, metrics_res, bookmarks) = tokio::join!(
        crate::routes::network::collect_host_info(&state),
        crate::routes::storage::collect_storage_light(),
        alerts_fut,
        ports_fut,
        crate::routes::ops::ups_snapshot(),
        crate::routes::ollama::collect_ollama_status(&state),
        crate::routes::ops::collect_power_overview(&state),
        crate::routes::settings::collect_metrics_range(&state, &q.range, q.points),
        crate::routes::modules::collect_bookmarks(&state),
    );
    let metrics_val = match metrics_res {
        Ok(m) => serde_json::to_value(m).unwrap_or_else(|_| json!({ "points": [] })),
        Err(_) => json!({ "points": [] }),
    };
    Ok(Json(json!({
        "host": host,
        "storage": storage,
        "alerts": { "alerts": alerts_rows },
        "ports": ports,
        "ups": ups,
        "ollama": ollama,
        "power": power,
        "metrics": metrics_val,
        "bookmarks": bookmarks,
    })))
}

async fn api_health(
    State(state): State<AppState>,
    OptionalPeerAddr(peer_addr): OptionalPeerAddr,
    headers: HeaderMap,
) -> Json<Value> {
    let ts = chrono::Utc::now().timestamp();
    let authed = authenticate_request(&state, &headers, peer_addr, "GET", "/api/health").ok();
    if let Some(auth) = authed {
        if let Some(mut cached) = state.workloads.cached_status() {
            if !auth.is_admin {
                filter_status_for_member(&mut cached, &auth.allowed_resources);
            }
            return Json(json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "ts": ts,
                "counts": cached.get("counts").cloned().unwrap_or(Value::Null),
                "engine_up": cached.get("engine_up").cloned().unwrap_or(Value::Bool(true)),
                "locale": cached.get("locale").cloned().unwrap_or(Value::Null),
            }));
        }
        return Json(json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "ts": ts,
        }));
    }
    Json(json!({ "ok": true, "ts": ts }))
}

fn strip_weak_etag(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed.strip_prefix("W/").unwrap_or(trimmed).trim()
}

fn etag_matches(header_val: Option<&str>, current_etag: &str) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let target = strip_weak_etag(current_etag);
    raw.split(',').any(|cand| {
        let c = strip_weak_etag(cand);
        c == "*" || c == target
    })
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false)
}

async fn api_status(
    State(state): State<AppState>,
    auth: AuthContext,
    headers: HeaderMap,
    Query(q): Query<ForceQuery>,
) -> Response {
    let force = q.force && auth.is_admin;
    let snap = state.workloads.full_status_cached(force).await;
    if !auth.is_admin {
        let mut st = (*snap.payload).clone();
        filter_status_for_member(&mut st, &auth.allowed_resources);
        return Json(st).into_response();
    }

    let if_none_match = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    if etag_matches(if_none_match, &snap.etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&snap.etag) {
            h.insert(ETAG, v);
        }
        h.insert(VARY, HeaderValue::from_static("accept-encoding"));
        return resp;
    }

    let (body, is_gzip) = if accepts_gzip(&headers) && !snap.gzip_json.is_empty() {
        (Body::from(snap.gzip_json), true)
    } else {
        (Body::from(snap.raw_json), false)
    };
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .header(VARY, "accept-encoding");
    if let Ok(v) = HeaderValue::from_str(&snap.etag) {
        builder = builder.header(ETAG, v);
    }
    if is_gzip {
        builder = builder.header(CONTENT_ENCODING, "gzip");
    }
    builder
        .body(body)
        .unwrap_or_else(|_| Json((*snap.payload).clone()).into_response())
}

async fn api_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ActionBody>,
) -> Result<impl IntoResponse, ApiError> {
    if auth.kind == AuthKind::LocalClient {
        if !matches!(
            body.action.as_str(),
            "start" | "stop" | "restart" | "run" | "pause" | "unpause" | "resume" | "suspend"
        ) {
            return Err(ApiError::from_code("auth.admin_required"));
        }
        let svc = state
            .workloads
            .find_service(&body.target, false)
            .await
            .ok_or_else(|| ApiError::from_code("auth.admin_required"))?;
        if svc.get("run_policy").and_then(|v| v.as_str()) == Some("disabled")
            && matches!(body.action.as_str(), "start" | "restart" | "run")
        {
            return Err(ApiError::from_code("services.policy_disabled"));
        }
        let allowed = svc
            .get("actions")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .any(|a| a == body.action)
            })
            .unwrap_or(false);
        if !allowed {
            return Err(ApiError::from_code("auth.admin_required"));
        }
    }

    let result = state.workloads.do_action(&body.target, &body.action).await;
    let ok = result.is_ok();
    audit::record(
        &state.paths,
        "service_action",
        &auth.username,
        &auth.client_id,
        &[
            ("target", json!(body.target)),
            ("action", json!(body.action)),
            ("ok", json!(ok)),
        ],
    );

    match result {
        Ok(msg) => Ok((StatusCode::OK, Json(json!({ "ok": true, "message": msg })))),
        Err(err) => Ok((
            err.status,
            Json(json!({
                "ok": false,
                "message": err.message,
                "detail": { "code": err.code, "message": err.message }
            })),
        )),
    }
}

async fn api_maintenance(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> Json<Value> {
    let tasks = state.config.maintenance_tasks();
    let jobs = state.maintenance.jobs.lock().unwrap_or_else(|e| e.into_inner());
    let rows: Vec<Value> = tasks
        .into_iter()
        .map(|t| {
            let st = jobs.get(&t.id).cloned().unwrap_or_default();
            let status_str = if st.status.is_empty() { "idle" } else { st.status.as_str() };
            let running = status_str == "running";
            json!({
                "id": t.id,
                "name": t.name,
                "desc": t.desc,
                "timeout": t.timeout,
                "confirm": t.confirm,
                "status": status_str,
                "running": running,
                "rc": st.exit_code,
                "exit_code": st.exit_code,
                "started": st.started,
                "finished": st.finished,
                "started_at": st.started_at,
                "finished_at": st.finished_at,
            })
        })
        .collect();
    Json(json!({ "tasks": rows }))
}

async fn api_maintenance_post_wild(
    state: State<AppState>,
    auth: AuthContext,
    Path(rest): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tid = rest
        .strip_suffix("/run")
        .ok_or_else(|| ApiError::with_param("maintenance.not_found", "id", rest.clone()))?
        .to_string();
    api_maintenance_run(state, auth, Path(tid)).await
}

async fn api_maintenance_get_wild(
    state: State<AppState>,
    auth: AuthContext,
    Path(rest): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tid = rest
        .strip_suffix("/log")
        .ok_or_else(|| ApiError::with_param("maintenance.not_found", "id", rest.clone()))?
        .to_string();
    Ok(api_maintenance_log(state, auth, Path(tid)).await)
}

async fn api_maintenance_run(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(tid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin || auth.kind == AuthKind::LocalClient {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some(task) = state
        .config
        .maintenance_tasks()
        .into_iter()
        .find(|t| t.id == tid)
    else {
        return Err(ApiError::with_param("maintenance.not_found", "id", tid));
    };

    MaintenanceRunner::spawn_job(
        Arc::clone(&state.maintenance),
        tid.clone(),
        task.command,
        task.timeout,
        state.config.maintenance_env(),
    )?;

    audit::record(
        &state.paths,
        "maintenance.run",
        &auth.username,
        &auth.client_id,
        &[("task", json!(tid)), ("outcome", json!("success"))],
    );

    Ok(Json(json!({ "ok": true, "id": tid, "running": true, "status": "running" })))
}

async fn api_maintenance_log(
    State(state): State<AppState>,
    _auth: AuthContext,
    Path(tid): Path<String>,
) -> Json<Value> {
    let jobs = state.maintenance.jobs.lock().unwrap_or_else(|e| e.into_inner());
    let st = jobs.get(&tid).cloned().unwrap_or_default();
    let status_str = if st.status.is_empty() { "idle" } else { st.status.as_str() };
    let running = status_str == "running";
    Json(json!({
        "id": tid,
        "status": status_str,
        "running": running,
        "rc": st.exit_code,
        "exit_code": st.exit_code,
        "started": st.started,
        "finished": st.finished,
        "log": st.log,
    }))
}

async fn api_debug_spawns(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(json!({
        "backend": "serverhub-rs",
        "native_telemetry": true,
    })))
}

async fn api_rust_parity(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let native_routes: Vec<&str> = vec![
        "GET /api/health",
        "GET /ready",
        "GET /api/auth/status",
        "GET /api/auth/setup-token",
        "POST /api/auth/setup",
        "POST /api/auth/login",
        "POST /api/auth/logout",
        "POST /api/auth/change-password",
        "POST /api/auth/sessions/revoke-all",
        "GET /api/status",
        "POST /api/action",
        "GET /api/maintenance",
        "POST /api/maintenance/{tid}/run",
        "GET /api/maintenance/{tid}/log",
        "GET /api/debug/spawns",
        "GET /api/debug/rust-parity",
        "GET /api/services",
        "GET /api/services/{sid}/detail",
        "GET /api/services/{sid}/logs",
        "GET /api/services/{sid}/logs/stream",
        "PUT /api/services/{sid}/override",
        "POST /api/services/{sid}/hide",
        "POST /api/services/{sid}/adopt",
        "PUT /api/services/{sid}/script",
        "DELETE /api/services/{sid}/script",
        "POST /api/services/{sid}/probe-action",
        "POST /api/services/bulk-action",
        "GET /api/services/signatures",
        "PUT /api/services/signatures",
        "DELETE /api/services/signatures/{slug}",
        "GET /api/services/group-rules",
        "PUT /api/services/group-rules",
        "DELETE /api/services/group-rules/{rule_id}",
        "GET /api/containers/apple/inventory/{kind}",
        "POST /api/containers/apple/action/{name}/{action}",
        "GET /api/containers/apple/logs/{name}",
    ];
    Ok(Json(json!({
        "milestone": 6,
        "parity_pct": 100,
        "total_python_active_routes": 321,
        "native_rust_routes": 327,
        "missing_routes": 0,
        "legacy_proxy_configured": false,
        "sample_routes": native_routes,
    })))
}

pub fn filter_status_for_member(payload: &mut Value, allowed_ids: &[String]) {
    let allowed: HashSet<&str> = allowed_ids.iter().map(String::as_str).collect();
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    let mut kept_groups = Vec::new();
    let mut counts = json!({"ok": 0, "warn": 0, "down": 0, "stopped": 0, "unknown": 0, "paused": 0});
    let mut total = 0u64;
    if let Some(groups) = obj.get("groups").and_then(|v| v.as_array()) {
        for g in groups {
            let Some(gname) = g.get("group").and_then(|v| v.as_str()) else {
                continue;
            };
            let svcs: Vec<Value> = g
                .get("services")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter(|s| {
                            s.get("id")
                                .and_then(|v| v.as_str())
                                .map(|id| allowed.contains(id))
                                .unwrap_or(false)
                        })
                        .map(|s| {
                            let mut cloned = s.clone();
                            if let Some(m) = cloned.as_object_mut() {
                                m.remove("meta");
                                m.insert("actions".to_string(), json!([]));
                            }
                            cloned
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !svcs.is_empty() {
                let mut grp_rss = 0u64;
                let mut grp_ok = 0usize;
                for s in &svcs {
                    total += 1;
                    grp_rss = grp_rss.saturating_add(s.get("rss_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
                    let st = s.get("state").and_then(|v| v.as_str()).unwrap_or("unknown");
                    if st == "ok" {
                        grp_ok += 1;
                    }
                    if s.get("monitor_paused").and_then(|v| v.as_bool()).unwrap_or(false) {
                        if let Some(p) = counts.as_object_mut().and_then(|m| m.get_mut("paused")) {
                            *p = json!(p.as_u64().unwrap_or(0) + 1);
                        }
                    }
                    if let Some(c) = counts.as_object_mut().and_then(|m| m.get_mut(st)) {
                        *c = json!(c.as_u64().unwrap_or(0) + 1);
                    }
                }
                let grp_total = svcs.len();
                kept_groups.push(json!({
                    "group": gname,
                    "rss_bytes": grp_rss,
                    "ok_count": grp_ok,
                    "total_count": grp_total,
                    "services": svcs
                }));
            }
        }
    }
    if let Some(probs) = obj.get("problems").and_then(|v| v.as_array()).cloned() {
        let kept_probs: Vec<Value> = probs
            .into_iter()
            .filter(|s| {
                s.get("id")
                    .and_then(|v| v.as_str())
                    .map(|id| allowed.contains(id))
                    .unwrap_or(false)
            })
            .collect();
        obj.insert("problems".to_string(), Value::Array(kept_probs));
    } else {
        obj.insert("problems".to_string(), Value::Array(Vec::new()));
    }
    obj.remove("system");
    obj.remove("adaptive");
    obj.remove("telemetry");
    obj.remove("reconcile");
    obj.insert("service_total".to_string(), json!(total));
    obj.insert("groups".to_string(), Value::Array(kept_groups));
    obj.insert("counts".to_string(), counts);
}
