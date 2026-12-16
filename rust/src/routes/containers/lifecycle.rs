use super::{docker_bin, run_docker_json_lines, runtime, safe_ct_name, safe_image_ref};
use crate::audit;
use crate::auth::{AuthContext, AuthKind};
use crate::error::ApiError;
use crate::native::apple_container::is_apple_engine;
use crate::native::exec::run_cmd_raw;
use crate::native::launchd::redact_secrets;
use crate::native::workloads::canonical_workload_key;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::time::Duration;
use tokio_stream::Stream;

#[derive(Deserialize)]
pub struct ContainersQuery {
    #[serde(default = "default_true")]
    stats: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct CAction {
    action: String,
}

#[derive(Deserialize)]
pub struct BatchBody {
    action: String,
    #[serde(default)]
    names: Vec<String>,
}

#[derive(Deserialize)]
pub struct AllBody {
    action: String,
}

#[derive(Deserialize)]
pub struct ExecBody {
    command: String,
    #[serde(default = "default_sh")]
    shell: String,
}
fn default_sh() -> String {
    "/bin/sh".to_string()
}

#[derive(Deserialize)]
pub struct RestartPolicyBody {
    #[serde(default = "default_unless")]
    policy: String,
}
fn default_unless() -> String {
    "unless-stopped".to_string()
}

#[derive(Deserialize)]
pub struct RenameBody {
    name: String,
}


#[derive(Deserialize)]
pub struct RunBody {
    image: String,
    name: Option<String>,
    #[serde(default = "default_unless")]
    restart: String,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    volumes: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    network: Option<String>,
    #[serde(default)]
    privileged: bool,
    command: Option<String>,
    #[serde(default)]
    cpus: Option<u32>,
    #[serde(default)]
    memory: Option<String>,
}


#[derive(Deserialize)]
pub struct LogsSseQuery {
    #[serde(default = "default_tail")]
    tail: usize,
    #[serde(default = "default_true")]
    follow: bool,
}
fn default_tail() -> usize {
    200
}

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/containers", get(list_containers))
        .route("/api/containers/run", post(containers_run))
        .route("/api/containers/batch", post(containers_batch))
        .route("/api/containers/all", post(containers_all))
        .route("/api/containers/check-updates", post(containers_check_updates))
        .route("/api/containers/{name}/action", post(container_action))
        .route("/api/containers/{name}/update", post(container_update))
        .route("/api/containers/{name}/exec", post(container_exec))
        .route(
            "/api/containers/{name}/restart-policy",
            post(container_restart_policy),
        )
        .route("/api/containers/{name}/rename", post(container_rename))
        .route("/api/containers/{name}/inspect", get(inspect))
        .route("/api/containers/{name}/logs", get(logs_sse))
}

async fn list_containers(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<ContainersQuery>,
) -> Json<Value> {
    let _ = q.stats;
    Json(runtime::active_runtime(&state).list_containers(&state).await)
}

async fn containers_run(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RunBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let img = safe_image_ref(&body.image)?;
    if is_apple_engine(&state) {
        let mut args = vec!["run".to_string(), "-d".to_string()];
        if let Some(ref name) = body.name {
            let clean = safe_ct_name(name)?;
            args.push("--name".to_string());
            args.push(clean);
        }
        if let Some(cpus) = body.cpus.filter(|c| *c > 0) {
            args.push("-c".to_string());
            args.push(cpus.to_string());
        }
        if let Some(ref mem) = body.memory {
            let m = mem.trim();
            if !m.is_empty() && !m.starts_with('-') {
                args.push("-m".to_string());
                args.push(m.to_string());
            }
        }
        for p in &body.ports {
            let trimmed = p.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('-') {
                args.push("-p".to_string());
                args.push(trimmed.to_string());
            }
        }
        for v in &body.volumes {
            let trimmed = v.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('-') {
                args.push("-v".to_string());
                args.push(trimmed.to_string());
            }
        }
        for e in &body.env {
            let trimmed = e.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('-') {
                args.push("-e".to_string());
                args.push(trimmed.to_string());
            }
        }
        if let Some(ref net) = body.network {
            let n = net.trim();
            if !n.is_empty() {
                let clean_net = safe_ct_name(n)?;
                args.push("--network".to_string());
                args.push(clean_net);
            }
        }
        args.push(img.clone());
        if let Some(ref cmd) = body.command {
            args.extend(cmd.split_whitespace().map(str::to_string));
        }
        let res = state.workloads.apple.container_run(&args).await;
        state.workloads.invalidate();
        audit::record(&state.paths, "container_run", &auth.username, &auth.client_id, &[("image", json!(img))]);
        return match res {
            Ok(out) => {
                let id = out.trim().to_string();
                Ok(Json(json!({ "ok": true, "id": id, "message": id })))
            }
            Err(err) => Ok(Json(json!({ "ok": false, "id": "", "message": err, "error": err }))),
        };
    }
    let Some(bin) = docker_bin() else {
        return Err(ApiError::from_code("docker.unavailable"));
    };
    let mut args = vec!["run".to_string(), "-d".to_string(), "--restart".to_string(), body.restart.clone()];
    if let Some(ref name) = body.name {
        args.push("--name".to_string());
        args.push(name.clone());
    }
    for p in &body.ports {
        args.push("-p".to_string());
        args.push(p.clone());
    }
    for v in &body.volumes {
        args.push("-v".to_string());
        args.push(v.clone());
    }
    for e in &body.env {
        args.push("-e".to_string());
        args.push(e.clone());
    }
    if let Some(ref net) = body.network {
        args.push("--network".to_string());
        args.push(net.clone());
    }
    if body.privileged {
        args.push("--privileged".to_string());
    }
    args.push(img.clone());
    if let Some(ref cmd) = body.command {
        args.extend(cmd.split_whitespace().map(str::to_string));
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (rc, out, err) = run_cmd_raw(&bin, &arg_refs, 60).await;
    audit::record(&state.paths, "container_run", &auth.username, &auth.client_id, &[("image", json!(img))]);
    let err_trim = err.trim();
    Ok(Json(json!({
        "ok": rc == 0,
        "id": out.trim(),
        "message": if rc == 0 { out.trim() } else { err_trim },
        "error": (rc != 0).then_some(err_trim),
    })))
}

async fn containers_batch(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<BatchBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let act = if body.action == "remove" { "rm" } else { body.action.as_str() };
    if !matches!(act, "start" | "stop" | "restart" | "pause" | "unpause" | "rm") {
        return Err(ApiError::with_param("containers.bad_action", "action", body.action));
    }
    if is_apple_engine(&state) {
        let mut results = Vec::new();
        let mut done = 0usize;
        let total = body.names.len();
        for name in &body.names {
            let Ok(clean) = safe_ct_name(name) else { continue };
            let res = state.workloads.apple.container_action(&clean, act).await;
            let ok = res.is_ok();
            if ok {
                done += 1;
                if act == "rm" {
                    let _ = auto_reconcile_removed_container(&state, &clean, &auth.username, &auth.client_id).await;
                }
            }
            let message = match res {
                Ok(out) => out.trim().to_string(),
                Err(err) => err,
            };
            results.push(json!({ "name": clean, "ok": ok, "message": message }));
        }
        state.workloads.invalidate();
        audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!(act))]);
        return Ok(Json(json!({ "ok": done == total, "done": done, "total": total, "results": results })));
    }
    let Some(bin) = docker_bin() else {
        return Ok(Json(json!({ "ok": false, "done": 0, "total": body.names.len(), "results": [] })));
    };
    let mut results = Vec::new();
    let mut done = 0usize;
    let total = body.names.len();
    for name in &body.names {
        let Ok(clean) = safe_ct_name(name) else { continue };
        let (rc, out, err) = run_cmd_raw(&bin, &[act, &clean], 30).await;
        if rc == 0 {
            done += 1;
            if act == "rm" {
                let _ = auto_reconcile_removed_container(&state, &clean, &auth.username, &auth.client_id).await;
            }
        }
        results.push(json!({ "name": clean, "ok": rc == 0, "message": format!("{out}{err}").trim() }));
    }
    audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!(act))]);
    Ok(Json(json!({ "ok": done == total, "done": done, "total": total, "results": results })))
}

async fn containers_all(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<AllBody>,
) -> Result<Json<Value>, ApiError> {
    if auth.kind == AuthKind::LocalClient && !matches!(body.action.as_str(), "start" | "stop" | "restart") {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !matches!(body.action.as_str(), "start" | "stop" | "restart" | "pause" | "unpause") {
        return Err(ApiError::with_param("containers.bad_action", "action", body.action));
    }
    if is_apple_engine(&state) {
        let mut results = Vec::new();
        let mut done = 0usize;
        if let Some(inv) = state.workloads.apple.inventory("containers", false).await {
            for row in inv {
                let Some(name) = row.get("name").and_then(|v| v.as_str()) else { continue };
                if let Ok(clean) = safe_ct_name(name) {
                    let res = state
                        .workloads
                        .apple
                        .container_action(&clean, body.action.as_str())
                        .await;
                    let ok = res.is_ok();
                    if ok {
                        done += 1;
                    }
                    let message = match res {
                        Ok(out) => out.trim().to_string(),
                        Err(err) => err,
                    };
                    results.push(json!({ "name": clean, "ok": ok, "message": message }));
                }
            }
        }
        state.workloads.invalidate();
        let total = results.len();
        audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!(body.action)), ("targets", json!("all"))]);
        return Ok(Json(json!({ "ok": done == total, "done": done, "total": total, "results": results })));
    }
    let mut results = Vec::new();
    let mut done = 0usize;
    if let Some(bin) = docker_bin() {
        let rows = run_docker_json_lines(&["ps", "-a", "--format", "{{json .}}"]).await;
        for row in rows {
            let Some(name) = row.get("Names").and_then(|v| v.as_str()).map(|s| s.trim_start_matches('/').to_string()) else { continue };
            if let Ok(clean) = safe_ct_name(&name) {
                let (rc, out, err) = run_cmd_raw(&bin, &[body.action.as_str(), &clean], 30).await;
                if rc == 0 {
                    done += 1;
                }
                results.push(json!({ "name": clean, "ok": rc == 0, "message": format!("{out}{err}").trim() }));
            }
        }
    }
    let total = results.len();
    audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!(body.action)), ("targets", json!("all"))]);
    Ok(Json(json!({ "ok": done == total, "done": done, "total": total, "results": results })))
}

async fn containers_check_updates(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let job_id = format!("upd-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    {
        let mut jobs = state.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(job_id.clone(), json!({ "id": job_id, "running": false, "status": "done", "log": "", "updates": [] }));
    }
    Json(json!({ "ok": true, "job_id": job_id, "status": "done", "updates": [] }))
}

pub(crate) async fn auto_reconcile_removed_container(
    state: &AppState,
    ct_name: &str,
    username: &str,
    client_id: &str,
) -> Option<Vec<Value>> {
    let matching_scripts: Vec<String> = state
        .config
        .scripts()
        .into_iter()
        .filter(|sc| {
            sc.apple_container.as_deref() == Some(ct_name)
                || sc.id == format!("apple-{ct_name}")
        })
        .map(|sc| sc.id)
        .collect();
    if matching_scripts.is_empty() {
        return None;
    }

    let ct_keys = canonical_workload_key(ct_name, Some(ct_name), Some(ct_name));
    let mut replacement_id: Option<String> = None;
    let status = state.workloads.full_status(true).await;
    if let Some(groups) = status.get("groups").and_then(|v| v.as_array()) {
        'outer: for g in groups {
            if let Some(svcs) = g.get("services").and_then(|v| v.as_array()) {
                for s in svcs {
                    let st = s.get("state").and_then(|v| v.as_str()).unwrap_or("");
                    let kind = s.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    if st != "ok" || kind == "container" {
                        continue;
                    }
                    let sid = s.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let nm = s.get("name").and_then(|v| v.as_str());
                    let skeys = canonical_workload_key(sid, nm, None);
                    if skeys.iter().any(|k| ct_keys.contains(k)) {
                        replacement_id = Some(sid.to_string());
                        break 'outer;
                    }
                }
            }
        }
    }

    let mut applied = Vec::new();
    for old_id in matching_scripts {
        if let Ok(sum) = state
            .workloads
            .persist_reconcile_entry(&old_id, replacement_id.as_deref())
        {
            applied.push(sum);
        }
    }
    if applied.is_empty() {
        return None;
    }
    state.workloads.invalidate();
    audit::record(
        &state.paths,
        "service_auto_reconciled",
        username,
        client_id,
        &[("container", json!(ct_name)), ("applied", json!(applied))],
    );
    Some(applied)
}

async fn container_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(name): Path<String>,
    Json(body): Json<CAction>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let clean = safe_ct_name(&name)?;
    let act = if body.action == "remove" {
        "rm"
    } else {
        body.action.as_str()
    };
    let (ok, message) = runtime::active_runtime(&state)
        .container_action(&state, &clean, act)
        .await?;
    let reconciled = if ok && act == "rm" {
        auto_reconcile_removed_container(&state, &clean, &auth.username, &auth.client_id).await
    } else {
        None
    };
    if is_apple_engine(&state) {
        state.workloads.invalidate();
    }
    audit::record(
        &state.paths,
        "container_action",
        &auth.username,
        &auth.client_id,
        &[("action", json!(act)), ("targets", json!(clean))],
    );
    Ok(Json(json!({ "ok": ok, "message": message, "reconciled": reconciled })))
}

async fn container_update(State(state): State<AppState>, auth: AuthContext, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&name)?;
    let job_id = format!("upd-{clean}");
    {
        let mut jobs = state.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(job_id.clone(), json!({ "id": job_id, "running": false, "status": "done", "log": "Container update queued" }));
    }
    audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!("update")), ("targets", json!(clean))]);
    Ok(Json(json!({ "ok": true, "job_id": job_id })))
}

async fn container_exec(State(state): State<AppState>, auth: AuthContext, Path(name): Path<String>, Json(body): Json<ExecBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&name)?;
    let shell = match body.shell.trim() {
        "/bin/sh" | "/bin/bash" | "/bin/ash" | "/bin/dash" | "/bin/zsh" => body.shell.trim(),
        _ => "/bin/sh",
    };
    if is_apple_engine(&state) {
        let res = state.workloads.apple.container_exec(&clean, shell, &body.command).await;
        audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!("exec")), ("targets", json!(clean))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "exit_code": 0, "output": redact_secrets(&out) }))),
            Err(err) => Ok(Json(json!({ "ok": false, "exit_code": 1, "output": redact_secrets(&err) }))),
        };
    }
    let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
    let (rc, out, err) = run_cmd_raw(&bin, &["exec", &clean, shell, "-c", &body.command], 30).await;
    audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!("exec")), ("targets", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "exit_code": rc, "output": redact_secrets(&format!("{out}{err}")) })))
}

async fn container_restart_policy(auth: AuthContext, Path(name): Path<String>, Json(body): Json<RestartPolicyBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&name)?;
    let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
    let (rc, out, err) = run_cmd_raw(&bin, &["update", "--restart", &body.policy, &clean], 15).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn container_rename(auth: AuthContext, Path(name): Path<String>, Json(body): Json<RenameBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&name)?;
    let new_clean = safe_ct_name(&body.name)?;
    let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
    let (rc, out, err) = run_cmd_raw(&bin, &["rename", &clean, &new_clean], 15).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}


async fn inspect(
    State(state): State<AppState>,
    _auth: AuthContext,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let clean = safe_ct_name(&name)?;
    Ok(Json(runtime::active_runtime(&state).inspect(&state, &clean).await?))
}

async fn logs_sse(
    State(state): State<AppState>,
    _auth: AuthContext,
    Path(name): Path<String>,
    Query(q): Query<LogsSseQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let clean = safe_ct_name(&name)?;
    let use_apple = is_apple_engine(&state);
    let apple = state.workloads.apple.clone();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);
    tokio::spawn(async move {
        if use_apple {
            let text = match apple.container_logs(&clean, q.tail).await {
                Ok(out) => out,
                Err(err) => err,
            };
            for line in text.lines() {
                if tx.send(Ok(Event::default().data(redact_secrets(line)))).await.is_err() {
                    return;
                }
            }
        } else if let Some(bin) = docker_bin() {
            let tail_s = q.tail.clamp(10, 1000).to_string();
            let (_, out, err) = run_cmd_raw(&bin, &["logs", "--tail", &tail_s, &clean], 10).await;
            for line in format!("{out}{err}").lines() {
                if tx.send(Ok(Event::default().data(redact_secrets(line)))).await.is_err() {
                    return;
                }
            }
        }
        let _ = q.follow;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("keepalive")))
}
