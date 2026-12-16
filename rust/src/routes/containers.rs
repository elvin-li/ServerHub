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
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Mutex;
use std::time::Duration;
use tokio_stream::Stream;

#[derive(Default)]
pub struct StackJobsState {
    pub jobs: Mutex<HashMap<String, Value>>,
}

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
pub struct StackAction {
    #[serde(default = "default_update")]
    action: String,
}
fn default_update() -> String {
    "update".to_string()
}

#[derive(Deserialize)]
pub struct PruneBody {
    #[serde(default = "default_sys")]
    kind: String,
}
fn default_sys() -> String {
    "system".to_string()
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
pub struct ImageBody {
    image: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct NameBody {
    name: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct CreateVolBody {
    name: String,
    #[serde(default = "default_local")]
    driver: String,
    #[serde(default)]
    size: Option<String>,
}
fn default_local() -> String {
    "local".to_string()
}

#[derive(Deserialize)]
pub struct CreateNetBody {
    name: String,
    #[serde(default = "default_bridge")]
    driver: String,
    #[serde(default)]
    subnet: Option<String>,
    #[serde(default)]
    internal: bool,
}
fn default_bridge() -> String {
    "bridge".to_string()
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

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/containers", get(list_containers))
        .route("/api/containers/run", post(containers_run))
        .route("/api/containers/batch", post(containers_batch))
        .route("/api/containers/all", post(containers_all))
        .route("/api/containers/check-updates", post(containers_check_updates))
        .route("/api/images", get(images))
        .route("/api/images/pull", post(images_pull))
        .route("/api/images/remove", post(images_remove))
        .route("/api/volumes", get(volumes))
        .route("/api/volumes/create", post(volumes_create))
        .route("/api/volumes/remove", post(volumes_remove))
        .route("/api/networks", get(networks))
        .route("/api/networks/create", post(networks_create))
        .route("/api/networks/remove", post(networks_remove))
        .route("/api/prune", post(prune))
        .route("/api/stacks", get(stacks))
        .route("/api/stacks/{stack_id}/run", post(stack_run))
        .route("/api/stacks/jobs/{job_id}", get(stack_job))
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
        .route("/api/docker/df", get(docker_df))
        .route("/api/docker/sizes", get(docker_sizes))
}

fn docker_bin() -> Option<&'static str> {
    ["/opt/homebrew/bin/docker", "/usr/local/bin/docker"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
}

async fn run_docker_json_lines(args: &[&str]) -> Vec<Value> {
    let Some(bin) = docker_bin() else {
        return Vec::new();
    };
    let (rc, out, _) = run_cmd_raw(bin, args, 10).await;
    if rc != 0 {
        return Vec::new();
    }
    out.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .collect()
}

fn safe_ct_name(raw: &str) -> Result<String, ApiError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ApiError::with_param("containers.bad_name", "name", raw));
    }
    Ok(s.to_string())
}

fn map_container_state(raw_state: &str) -> &'static str {
    let low = raw_state.trim().to_ascii_lowercase();
    if low == "running" {
        "ok"
    } else if matches!(low.as_str(), "paused" | "restarting" | "created") {
        "warn"
    } else if matches!(low.as_str(), "exited" | "stopped") {
        "stopped"
    } else {
        "down"
    }
}

fn fmt_mib_gib(bytes: f64) -> String {
    if !bytes.is_finite() || bytes < 0.0 {
        return String::new();
    }
    if bytes >= 1073741824.0 {
        format!("{:.2}GiB", bytes / 1073741824.0)
    } else {
        format!("{:.1}MiB", bytes / 1048576.0)
    }
}

fn fmt_df_bytes(bytes: f64) -> String {
    if !bytes.is_finite() || bytes <= 0.0 {
        return "0B".to_string();
    }
    for (unit, scale) in [
        ("GB", 1073741824.0),
        ("MB", 1048576.0),
        ("KB", 1024.0),
    ] {
        if bytes >= scale {
            return format!("{:.2}{unit}", bytes / scale);
        }
    }
    format!("{}B", bytes as u64)
}

pub async fn apple_df_payload(state: &AppState) -> Value {
    let Some(data) = state.workloads.apple.system_df().await else {
        return json!({ "engine_up": false, "raw": "", "lines": [] });
    };
    let mut lines = Vec::new();
    for (key, label) in [
        ("images", "Images"),
        ("containers", "Containers"),
        ("volumes", "Local Volumes"),
    ] {
        let Some(sec) = data.get(key).and_then(|v| v.as_object()) else {
            continue;
        };
        let total = sec.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
        let active = sec.get("active").and_then(|v| v.as_u64()).unwrap_or(0);
        let size_b = sec.get("sizeInBytes").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let reclaim_b = sec.get("reclaimable").and_then(|v| v.as_f64()).unwrap_or(0.0);
        lines.push(json!({
            "type": label,
            "total": total.to_string(),
            "active": active.to_string(),
            "size": fmt_df_bytes(size_b),
            "reclaimable": fmt_df_bytes(reclaim_b),
        }));
    }
    json!({ "engine_up": true, "raw": "", "lines": lines })
}

pub async fn apple_prune(state: &AppState, what: &str) -> (bool, String) {
    if state.workloads.apple.inventory("containers", false).await.is_none() {
        return (false, "Apple container engine unavailable".to_string());
    }
    let clean = what.trim().to_ascii_lowercase();
    let batches: &[&[&str]] = match clean.as_str() {
        "dangling" | "images" => &[&["image", "prune"]],
        "build" => &[&["builder", "delete"]],
        "volumes" => &[&["volume", "prune"]],
        "networks" => &[&["network", "prune"]],
        "containers" => &[&["prune"]],
        _ => &[
            &["prune"],
            &["image", "prune", "--all"],
            &["volume", "prune"],
            &["network", "prune"],
        ],
    };
    let mut msgs = Vec::new();
    let mut ok_all = true;
    for sub in batches {
        match state.workloads.apple.run(sub, 120).await {
            Ok(out) => {
                let s = out.trim();
                if !s.is_empty() {
                    msgs.push(s.to_string());
                }
            }
            Err(err) => {
                ok_all = false;
                let s = err.trim();
                if !s.is_empty() {
                    msgs.push(s.to_string());
                }
            }
        }
    }
    state.workloads.apple.invalidate();
    state.workloads.invalidate();
    let msg = if msgs.is_empty() {
        if ok_all { "done".to_string() } else { "failed".to_string() }
    } else {
        msgs.join("\n")
    };
    (ok_all, msg)
}

async fn list_apple_containers(state: &AppState) -> Value {
    let Some(inv) = state.workloads.apple.inventory("containers", false).await else {
        return json!({
            "engine_up": false,
            "containers": [],
            "stats": {},
            "projects": [],
            "update_checked_at": Value::Null,
        });
    };
    let scripts = state.config.scripts();
    let mut items = Vec::new();
    let mut running_n = 0usize;
    for row in &inv {
        let Some(cname) = row.get("name").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let ov = state.config.override_for(cname);
        if ov.hide == Some(true) {
            continue;
        }
        let sc = scripts
            .iter()
            .find(|s| s.apple_container.as_deref() == Some(cname));
        let display_name = ov
            .name
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| sc.and_then(|s| s.name.as_deref()).filter(|s| !s.is_empty()))
            .unwrap_or(cname)
            .to_string();
        let url = ov
            .url
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| sc.and_then(|s| s.url.as_deref()).filter(|s| !s.is_empty()))
            .map(|u| json!(state.config.resolve_url(u)))
            .unwrap_or(Value::Null);
        let raw_state = row
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("stopped")
            .to_ascii_lowercase();
        if raw_state == "running" {
            running_n += 1;
        }
        let mapped_state = if raw_state == "running" {
            "ok"
        } else if matches!(raw_state.as_str(), "stopped" | "created") {
            "stopped"
        } else {
            "down"
        };
        let status = if raw_state == "running" {
            "Up".to_string()
        } else {
            let mut chars = raw_state.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => "Stopped".to_string(),
            }
        };
        let network = row
            .get("networks")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let ip = row
            .get("addresses")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let mounts: Vec<Value> = row
            .get("mounts")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| {
                        let src = m.get("source").and_then(|v| v.as_str())?;
                        let dst = m.get("destination").and_then(|v| v.as_str())?;
                        Some(json!({ "src": src, "dst": dst }))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let ports = row
            .get("published_ports")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        items.push(json!({
            "id": cname,
            "name": display_name,
            "raw_name": cname,
            "subtitle": row.get("gateway").and_then(|v| v.as_str()).unwrap_or(""),
            "image": row.get("image").and_then(|v| v.as_str()).unwrap_or(""),
            "state": mapped_state,
            "raw_state": raw_state,
            "status": status,
            "network": network,
            "ip": ip,
            "ports": ports,
            "mounts": mounts,
            "cpus": row.get("cpus").cloned().unwrap_or(Value::Null),
            "memory": row.get("memory").cloned().unwrap_or(Value::Null),
            "started_at": row.get("started_at").cloned().unwrap_or(Value::Null),
            "created_at": row.get("created_at").cloned().unwrap_or(Value::Null),
            "project": "apple",
            "autostart": false,
            "restart_policy": "",
            "update": Value::Null,
            "url": url,
            "system": false,
            "sandbox": false,
        }));
    }
    let mut stats_map = Map::new();
    if running_n > 0 {
        for srow in state.workloads.apple.stats(false).await {
            let Some(sid) = srow.get("id").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let cpu_num = srow
                .get("cpuUtilization")
                .and_then(|v| v.as_f64())
                .filter(|u| u.is_finite())
                .map(|u| (u * 1000.0).round() / 10.0);
            let cpu = match cpu_num {
                Some(pct) => format!("{pct:.1}%"),
                None => "0.0%".to_string(),
            };
            let used = srow.get("memoryUsageBytes").and_then(|v| v.as_f64());
            let limit = srow.get("memoryLimitBytes").and_then(|v| v.as_f64());
            let used_s = used.map(fmt_mib_gib).unwrap_or_default();
            let lim_s = limit.map(fmt_mib_gib).unwrap_or_default();
            let mem = if !used_s.is_empty() && !lim_s.is_empty() {
                format!("{used_s} / {lim_s}")
            } else if !used_s.is_empty() {
                used_s
            } else {
                "—".to_string()
            };
            let mem_pct = match (used, limit) {
                (Some(u), Some(l)) if l > 0.0 && u.is_finite() && l.is_finite() => {
                    format!("{:.1}%", (u / l) * 100.0)
                }
                _ => String::new(),
            };
            let net = match (
                srow.get("networkRxBytes").and_then(|v| v.as_f64()),
                srow.get("networkTxBytes").and_then(|v| v.as_f64()),
            ) {
                (Some(rx), Some(tx)) => format!("{} / {}", fmt_df_bytes(rx), fmt_df_bytes(tx)),
                _ => String::new(),
            };
            let block = match (
                srow.get("blockReadBytes").and_then(|v| v.as_f64()),
                srow.get("blockWriteBytes").and_then(|v| v.as_f64()),
            ) {
                (Some(br), Some(bw)) => format!("{} / {}", fmt_df_bytes(br), fmt_df_bytes(bw)),
                _ => String::new(),
            };
            stats_map.insert(sid.to_string(), json!({
                "cpu": cpu,
                "cpu_num": cpu_num,
                "mem": mem,
                "mem_pct": mem_pct,
                "mem_used_bytes": srow.get("memoryUsageBytes").cloned().unwrap_or(Value::Null),
                "mem_limit_bytes": srow.get("memoryLimitBytes").cloned().unwrap_or(Value::Null),
                "net": net,
                "block": block,
                "pids": srow.get("numProcesses").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    let projects = if items.is_empty() {
        Vec::new()
    } else {
        vec![json!({ "name": "apple", "count": items.len(), "running": running_n })]
    };
    json!({
        "engine_up": true,
        "containers": items,
        "stats": Value::Object(stats_map),
        "projects": projects,
        "update_checked_at": Value::Null,
    })
}

async fn list_containers(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<ContainersQuery>,
) -> Json<Value> {
    let _ = q.stats;
    if is_apple_engine(&state) {
        return Json(list_apple_containers(&state).await);
    }
    let bin = docker_bin();
    let (info_ok, raw_items, raw_stats) = if let Some(b) = bin {
        let ((rc, _, _), ps, st) = tokio::join!(
            run_cmd_raw(b, &["info", "--format", "{{.ServerVersion}}"], 4),
            run_docker_json_lines(&["ps", "-a", "--format", "{{json .}}"]),
            run_docker_json_lines(&["stats", "--no-stream", "--format", "{{json .}}"]),
        );
        (rc == 0, ps, st)
    } else {
        (false, Vec::new(), Vec::new())
    };
    let mut stats_map = Map::new();
    for s in raw_stats {
        if let Some(id) = s.get("ID").or_else(|| s.get("Container")).and_then(|v| v.as_str()) {
            stats_map.insert(
                id.to_string(),
                json!({
                    "cpu": s.get("CPUPerc").and_then(|v| v.as_str()).unwrap_or("0%"),
                    "mem_pct": s.get("MemPerc").and_then(|v| v.as_str()).unwrap_or("0%"),
                    "mem": s.get("MemUsage").and_then(|v| v.as_str()).unwrap_or(""),
                    "net": s.get("NetIO").and_then(|v| v.as_str()).unwrap_or(""),
                }),
            );
        }
    }
    let containers: Vec<Value> = raw_items
        .into_iter()
        .map(|row| {
            let id = row.get("ID").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let raw_name = row.get("Names").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = raw_name.trim_start_matches('/').to_string();
            let raw_state = row.get("State").and_then(|v| v.as_str()).unwrap_or("exited");
            let state = map_container_state(raw_state);
            let mounts_raw = row.get("Mounts").and_then(|v| v.as_str()).unwrap_or("");
            let mounts: Vec<Value> = mounts_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|m| json!({ "src": m, "dst": m }))
                .collect();
            json!({
                "id": id,
                "name": name,
                "raw_name": raw_name,
                "subtitle": row.get("Labels").and_then(|v| v.as_str()).unwrap_or(""),
                "image": row.get("Image").and_then(|v| v.as_str()).unwrap_or(""),
                "state": state,
                "raw_state": raw_state,
                "status": row.get("Status").and_then(|v| v.as_str()).unwrap_or(""),
                "network": row.get("Networks").and_then(|v| v.as_str()).unwrap_or(""),
                "ip": "",
                "ports": row.get("Ports").and_then(|v| v.as_str()).unwrap_or(""),
                "mounts": mounts,
                "project": "",
                "autostart": false,
                "restart_policy": "",
                "update": Value::Null,
                "url": Value::Null,
                "system": false,
                "sandbox": false,
            })
        })
        .collect();
    Json(json!({
        "engine_up": info_ok,
        "containers": containers,
        "stats": Value::Object(stats_map),
        "update_checked_at": Value::Null,
    }))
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
    let (rc, out, err) = run_cmd_raw(bin, &arg_refs, 60).await;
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
        let (rc, out, err) = run_cmd_raw(bin, &[act, &clean], 30).await;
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
                let (rc, out, err) = run_cmd_raw(bin, &[body.action.as_str(), &clean], 30).await;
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

async fn images(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    if is_apple_engine(&state) {
        let inv = state.workloads.apple.inventory("image", false).await;
        let engine_up = inv.is_some();
        let rows: Vec<Value> = inv
            .unwrap_or_default()
            .into_iter()
            .map(|r| {
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let detail = r.get("detail").cloned().unwrap_or(Value::Null);
                let size_bytes = r.get("size_bytes").and_then(|v| v.as_u64());
                let size_str = size_bytes.map(|b| fmt_df_bytes(b as f64)).unwrap_or_else(|| "—".to_string());
                let created_at = r.get("created_at").cloned().unwrap_or(Value::Null);
                let (repo, tag) = match name.rfind(':') {
                    Some(pos) if !name[pos + 1..].contains('/') => (&name[..pos], &name[pos + 1..]),
                    _ => (name, ""),
                };
                json!({
                    "Repository": repo,
                    "Tag": tag,
                    "ID": detail,
                    "Digest": detail,
                    "Name": name,
                    "Size": size_str,
                    "SizeBytes": size_bytes,
                    "CreatedAt": created_at,
                })
            })
            .collect();
        return Json(json!({ "engine_up": engine_up, "images": rows }));
    }
    Json(json!({ "images": run_docker_json_lines(&["images", "--format", "{{json .}}"]).await }))
}

async fn images_pull(State(state): State<AppState>, auth: AuthContext, Json(body): Json<ImageBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let img = safe_image_ref(&body.image)?;
    if is_apple_engine(&state) {
        let res = state.workloads.apple.image_pull(&img).await;
        state.workloads.invalidate();
        audit::record(&state.paths, "container_image_changed", &auth.username, &auth.client_id, &[("action", json!("pull")), ("image", json!(img))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "message": out.trim() }))),
            Err(err) => Ok(Json(json!({ "ok": false, "message": err }))),
        };
    }
    let Some(bin) = docker_bin() else { return Err(ApiError::from_code("docker.unavailable")); };
    let (rc, out, err) = run_cmd_raw(bin, &["pull", &img], 120).await;
    audit::record(&state.paths, "container_image_changed", &auth.username, &auth.client_id, &[("action", json!("pull")), ("image", json!(img))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn images_remove(State(state): State<AppState>, auth: AuthContext, Json(body): Json<ImageBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let img = safe_image_ref(&body.image)?;
    if is_apple_engine(&state) {
        let res = state.workloads.apple.image_delete(&img, body.force).await;
        state.workloads.invalidate();
        audit::record(&state.paths, "container_image_changed", &auth.username, &auth.client_id, &[("action", json!("remove")), ("image", json!(img))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "message": out.trim() }))),
            Err(err) => Ok(Json(json!({ "ok": false, "message": err }))),
        };
    }
    let Some(bin) = docker_bin() else { return Err(ApiError::from_code("docker.unavailable")); };
    let args = if body.force { vec!["rmi", "-f", &img] } else { vec!["rmi", &img] };
    let (rc, out, err) = run_cmd_raw(bin, &args, 30).await;
    audit::record(&state.paths, "container_image_changed", &auth.username, &auth.client_id, &[("action", json!("remove")), ("image", json!(img))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn volumes(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    if is_apple_engine(&state) {
        let inv = state.workloads.apple.inventory("volume", false).await;
        let engine_up = inv.is_some();
        let rows: Vec<Value> = inv
            .unwrap_or_default()
            .into_iter()
            .map(|r| {
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let driver = r.get("detail").and_then(|v| v.as_str()).unwrap_or("local");
                json!({ "Name": name, "Driver": driver })
            })
            .collect();
        return Json(json!({ "engine_up": engine_up, "volumes": rows }));
    }
    Json(json!({ "volumes": run_docker_json_lines(&["volume", "ls", "--format", "{{json .}}"]).await }))
}

async fn volumes_create(State(state): State<AppState>, auth: AuthContext, Json(body): Json<CreateVolBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&body.name)?;
    if is_apple_engine(&state) {
        let size = body.size.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('-'));
        let res = state.workloads.apple.volume_create(&clean, size).await;
        state.workloads.invalidate();
        audit::record(&state.paths, "container_volume_changed", &auth.username, &auth.client_id, &[("action", json!("create")), ("name", json!(clean))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "message": out.trim() }))),
            Err(err) => Ok(Json(json!({ "ok": false, "message": err }))),
        };
    }
    let Some(bin) = docker_bin() else { return Err(ApiError::from_code("docker.unavailable")); };
    let (rc, out, err) = run_cmd_raw(bin, &["volume", "create", "--driver", &body.driver, &clean], 15).await;
    audit::record(&state.paths, "container_volume_changed", &auth.username, &auth.client_id, &[("action", json!("create")), ("name", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn volumes_remove(State(state): State<AppState>, auth: AuthContext, Json(body): Json<NameBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&body.name)?;
    if is_apple_engine(&state) {
        let res = state.workloads.apple.volume_delete(&clean).await;
        state.workloads.invalidate();
        audit::record(&state.paths, "container_volume_changed", &auth.username, &auth.client_id, &[("action", json!("remove")), ("name", json!(clean))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "message": out.trim() }))),
            Err(err) => Ok(Json(json!({ "ok": false, "message": err }))),
        };
    }
    let Some(bin) = docker_bin() else { return Err(ApiError::from_code("docker.unavailable")); };
    let args = if body.force { vec!["volume", "rm", "-f", &clean] } else { vec!["volume", "rm", &clean] };
    let (rc, out, err) = run_cmd_raw(bin, &args, 15).await;
    audit::record(&state.paths, "container_volume_changed", &auth.username, &auth.client_id, &[("action", json!("remove")), ("name", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn networks(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    if is_apple_engine(&state) {
        let inv = state.workloads.apple.inventory("network", false).await;
        let engine_up = inv.is_some();
        let rows: Vec<Value> = inv
            .unwrap_or_default()
            .into_iter()
            .map(|r| {
                let name = r.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let subnet = r.get("subnet").or_else(|| r.get("detail")).cloned().unwrap_or(Value::Null);
                let gateway = r.get("gateway").cloned().unwrap_or(Value::Null);
                let mode = r.get("mode").cloned().unwrap_or(Value::Null);
                let builtin = r.get("builtin").and_then(|v| v.as_bool()).unwrap_or(false);
                json!({
                    "Id": name,
                    "Name": name,
                    "Subnet": subnet,
                    "Gateway": gateway,
                    "Mode": mode,
                    "Builtin": builtin,
                    "Driver": "vmnet",
                })
            })
            .collect();
        return Json(json!({ "engine_up": engine_up, "networks": rows }));
    }
    let rows: Vec<Value> = run_docker_json_lines(&["network", "ls", "--format", "{{json .}}"])
        .await
        .into_iter()
        .map(|mut row| {
            if let Some(m) = row.as_object_mut() {
                if !m.contains_key("Id") {
                    if let Some(id) = m.get("ID").cloned() {
                        m.insert("Id".to_string(), id);
                    }
                }
            }
            row
        })
        .collect();
    Json(json!({ "networks": rows }))
}

async fn networks_create(State(state): State<AppState>, auth: AuthContext, Json(body): Json<CreateNetBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&body.name)?;
    if is_apple_engine(&state) {
        let subnet = body.subnet.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('-'));
        let res = state.workloads.apple.network_create(&clean, subnet, body.internal).await;
        state.workloads.invalidate();
        audit::record(&state.paths, "container_network_changed", &auth.username, &auth.client_id, &[("action", json!("create")), ("name", json!(clean))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "message": out.trim() }))),
            Err(err) => Ok(Json(json!({ "ok": false, "message": err }))),
        };
    }
    let Some(bin) = docker_bin() else { return Err(ApiError::from_code("docker.unavailable")); };
    let (rc, out, err) = run_cmd_raw(bin, &["network", "create", "--driver", &body.driver, &clean], 15).await;
    audit::record(&state.paths, "container_network_changed", &auth.username, &auth.client_id, &[("action", json!("create")), ("name", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn networks_remove(State(state): State<AppState>, auth: AuthContext, Json(body): Json<NameBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&body.name)?;
    if is_apple_engine(&state) {
        if clean == "default" {
            return Ok(Json(json!({ "ok": false, "message": "builtin network 'default' cannot be removed" })));
        }
        let res = state.workloads.apple.network_delete(&clean).await;
        state.workloads.invalidate();
        audit::record(&state.paths, "container_network_changed", &auth.username, &auth.client_id, &[("action", json!("remove")), ("name", json!(clean))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "message": out.trim() }))),
            Err(err) => Ok(Json(json!({ "ok": false, "message": err }))),
        };
    }
    let Some(bin) = docker_bin() else { return Err(ApiError::from_code("docker.unavailable")); };
    let (rc, out, err) = run_cmd_raw(bin, &["network", "rm", &clean], 15).await;
    audit::record(&state.paths, "container_network_changed", &auth.username, &auth.client_id, &[("action", json!("remove")), ("name", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn prune(State(state): State<AppState>, auth: AuthContext, Json(body): Json<PruneBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    if is_apple_engine(&state) {
        let (ok, msg) = apple_prune(&state, &body.kind).await;
        audit::record(&state.paths, "container_pruned", &auth.username, &auth.client_id, &[("kind", json!(body.kind))]);
        return Ok(Json(json!({ "ok": ok, "output": msg, "message": msg })));
    }
    let Some(bin) = docker_bin() else { return Err(ApiError::from_code("docker.unavailable")); };
    let sub = match body.kind.as_str() {
        "containers" => vec!["container", "prune", "-f"],
        "images" => vec!["image", "prune", "-f"],
        "volumes" => vec!["volume", "prune", "-f"],
        "networks" => vec!["network", "prune", "-f"],
        _ => vec!["system", "prune", "-f"],
    };
    let (rc, out, err) = run_cmd_raw(bin, &sub, 60).await;
    audit::record(&state.paths, "container_pruned", &auth.username, &auth.client_id, &[("kind", json!(body.kind))]);
    let msg = format!("{out}{err}").trim().to_string();
    Ok(Json(json!({ "ok": rc == 0, "output": msg, "message": msg })))
}

async fn stacks(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let raw = state.config.load().get("stacks").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let enriched: Vec<Value> = raw
        .into_iter()
        .map(|mut row| {
            if let Some(m) = row.as_object_mut() {
                let dir_s = m
                    .get("path")
                    .or_else(|| m.get("dir"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let compose_path = if dir_s.is_empty() {
                    String::new()
                } else {
                    ["compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml"]
                        .iter()
                        .map(|f| std::path::Path::new(&dir_s).join(f))
                        .find(|p| p.is_file())
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_default()
                };
                if !dir_s.is_empty() {
                    m.entry("path").or_insert_with(|| json!(dir_s));
                }
                if !compose_path.is_empty() {
                    m.entry("compose_path").or_insert_with(|| json!(compose_path));
                    m.entry("status").or_insert_with(|| json!("exists"));
                } else {
                    m.entry("status").or_insert_with(|| json!("idle"));
                }
            }
            row
        })
        .collect();
    let jobs = state.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
    let latest: Map<String, Value> = jobs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    Json(json!({ "stacks": enriched, "jobs": Value::Object(latest) }))
}

async fn stack_run(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(stack_id): Path<String>,
    Json(body): Json<StackAction>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let stacks_arr = state.config.load().get("stacks").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(st) = stacks_arr.into_iter().find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&stack_id)) else {
        return Err(ApiError::with_param("stacks.not_found", "id", stack_id));
    };
    let cwd = st
        .get("path")
        .or_else(|| st.get("dir"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let job_id = format!("stk-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let jid_bg = job_id.clone();
    let act = body.action.clone();
    let st_bg = state.clone();
    {
        let mut jobs = state.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(job_id.clone(), json!({ "id": job_id, "stack_id": stack_id, "running": true, "status": "running", "log": "" }));
    }
    tokio::spawn(async move {
        let bin = docker_bin().unwrap_or("/opt/homebrew/bin/docker");
        let args = match act.as_str() {
            "up" | "start" => vec!["compose", "up", "-d"],
            "down" | "stop" => vec!["compose", "down"],
            "restart" => vec!["compose", "restart"],
            _ => vec!["compose", "up", "-d", "--pull", "always"],
        };
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(&args).current_dir(&cwd);
        let (status, out) = match cmd.output().await {
            Ok(o) => (if o.status.success() { "done" } else { "error" }, format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))),
            Err(e) => ("error", e.to_string()),
        };
        let mut jobs = st_bg.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(jid_bg.clone(), json!({ "id": jid_bg, "running": false, "status": status, "log": redact_secrets(&out) }));
    });
    audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!(body.action)), ("targets", json!(format!("stack:{stack_id}")))]);
    Ok(Json(json!({ "ok": true, "job_id": job_id })))
}

async fn stack_job(State(state): State<AppState>, _auth: AuthContext, Path(job_id): Path<String>) -> Json<Value> {
    let jobs = state.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
    Json(jobs.get(&job_id).cloned().unwrap_or_else(|| json!({ "id": job_id, "running": false, "status": "unknown", "log": "" })))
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

async fn container_action(State(state): State<AppState>, auth: AuthContext, Path(name): Path<String>, Json(body): Json<CAction>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&name)?;
    let act = if body.action == "remove" { "rm" } else { body.action.as_str() };
    if is_apple_engine(&state) {
        if !matches!(act, "start" | "stop" | "restart" | "rm") {
            return Err(ApiError::with_param("containers.bad_action", "action", body.action));
        }
        let res = state.workloads.apple.container_action(&clean, act).await;
        let reconciled = if res.is_ok() && act == "rm" {
            auto_reconcile_removed_container(&state, &clean, &auth.username, &auth.client_id).await
        } else {
            None
        };
        state.workloads.invalidate();
        audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!(act)), ("targets", json!(clean))]);
        return match res {
            Ok(out) => Ok(Json(json!({ "ok": true, "message": out.trim(), "reconciled": reconciled }))),
            Err(err) => Ok(Json(json!({ "ok": false, "message": err }))),
        };
    }
    let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
    if !matches!(act, "start" | "stop" | "restart" | "pause" | "unpause" | "rm") {
        return Err(ApiError::with_param("containers.bad_action", "action", body.action));
    }
    let (rc, out, err) = run_cmd_raw(bin, &[act, &clean], 30).await;
    let reconciled = if rc == 0 && act == "rm" {
        auto_reconcile_removed_container(&state, &clean, &auth.username, &auth.client_id).await
    } else {
        None
    };
    audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!(act)), ("targets", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim(), "reconciled": reconciled })))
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

fn safe_image_ref(raw: &str) -> Result<String, ApiError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 256
        || s.starts_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/' | b':' | b'@'))
    {
        return Err(ApiError::with_param("containers.bad_name", "name", raw));
    }
    Ok(s.to_string())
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
    let (rc, out, err) = run_cmd_raw(bin, &["exec", &clean, shell, "-c", &body.command], 30).await;
    audit::record(&state.paths, "container_action", &auth.username, &auth.client_id, &[("action", json!("exec")), ("targets", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "exit_code": rc, "output": redact_secrets(&format!("{out}{err}")) })))
}

async fn container_restart_policy(auth: AuthContext, Path(name): Path<String>, Json(body): Json<RestartPolicyBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&name)?;
    let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
    let (rc, out, err) = run_cmd_raw(bin, &["update", "--restart", &body.policy, &clean], 15).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn container_rename(auth: AuthContext, Path(name): Path<String>, Json(body): Json<RenameBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let clean = safe_ct_name(&name)?;
    let new_clean = safe_ct_name(&body.name)?;
    let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
    let (rc, out, err) = run_cmd_raw(bin, &["rename", &clean, &new_clean], 15).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn inspect(State(state): State<AppState>, _auth: AuthContext, Path(name): Path<String>) -> Result<Json<Value>, ApiError> {
    let clean = safe_ct_name(&name)?;
    if is_apple_engine(&state) {
        let Some(val) = state.workloads.apple.inspect(&clean).await else {
            return Err(ApiError::with_param("containers.not_found", "name", clean));
        };
        let item = val
            .as_array()
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or(val);
        return Ok(Json(item));
    }
    let Some(bin) = docker_bin() else {
        return Err(ApiError::from_code("docker.unavailable"));
    };
    let (rc, out, _) = run_cmd_raw(bin, &["inspect", &clean], 10).await;
    if rc != 0 {
        return Err(ApiError::with_param("containers.not_found", "name", clean));
    }
    let val: Value = serde_json::from_str(&out).unwrap_or(json!([]));
    let mut item = val
        .as_array()
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let nets: Vec<String> = item
        .pointer("/NetworkSettings/Networks")
        .and_then(|v| v.as_object())
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    if let Some(m) = item.as_object_mut() {
        m.insert("Networks".to_string(), json!(nets));
    }
    Ok(Json(item))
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
            let (_, out, err) = run_cmd_raw(bin, &["logs", "--tail", &tail_s, &clean], 10).await;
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

async fn docker_df(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    if is_apple_engine(&state) {
        return Json(apple_df_payload(&state).await);
    }
    let engine_up = docker_bin().is_some();
    let rows = run_docker_json_lines(&["system", "df", "--format", "{{json .}}"]).await;
    let lines: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "type": r.get("Type").and_then(|v| v.as_str()).unwrap_or(""),
                "total": r.get("TotalCount").and_then(|v| v.as_str()).unwrap_or("0"),
                "active": r.get("Active").and_then(|v| v.as_str()).unwrap_or("0"),
                "size": r.get("Size").and_then(|v| v.as_str()).unwrap_or("0B"),
                "reclaimable": r.get("Reclaimable").and_then(|v| v.as_str()).unwrap_or("0B"),
            })
        })
        .collect();
    Json(json!({ "engine_up": engine_up, "lines": lines }))
}

async fn docker_sizes(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    if is_apple_engine(&state) {
        let (inv, st) = tokio::join!(
            state.workloads.apple.inventory("containers", false),
            state.workloads.apple.stats(false),
        );
        let mem_by_id: HashMap<&str, String> = st
            .iter()
            .filter_map(|s| {
                let id = s.get("id").and_then(|v| v.as_str())?;
                let bytes = s.get("memoryUsageBytes").and_then(|v| v.as_f64())?;
                Some((id, fmt_df_bytes(bytes)))
            })
            .collect();
        let containers: Vec<Value> = inv
            .unwrap_or_default()
            .into_iter()
            .filter_map(|row| {
                let name = row.get("name").and_then(|v| v.as_str())?.to_string();
                let lim = fmt_df_bytes(row.get("memory").and_then(|v| v.as_f64()).unwrap_or(0.0));
                let size = match mem_by_id.get(name.as_str()) {
                    Some(used) => format!("{used} / {lim}"),
                    None => lim,
                };
                Some(json!({
                    "name": name,
                    "size": size,
                    "image": row.get("image").and_then(|v| v.as_str()).unwrap_or(""),
                    "status": row.get("state").and_then(|v| v.as_str()).unwrap_or(""),
                }))
            })
            .collect();
        return Json(json!({ "containers": containers }));
    }
    let rows = run_docker_json_lines(&["ps", "-as", "--format", "{{json .}}"]).await;
    let containers: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "name": r.get("Names").and_then(|v| v.as_str()).unwrap_or("").trim_start_matches('/'),
                "image": r.get("Image").and_then(|v| v.as_str()).unwrap_or(""),
                "status": r.get("Status").and_then(|v| v.as_str()).unwrap_or(""),
                "size": r.get("Size").and_then(|v| v.as_str()).unwrap_or("0B"),
            })
        })
        .collect();
    Json(json!({ "containers": containers }))
}
