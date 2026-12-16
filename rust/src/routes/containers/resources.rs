use super::{docker_bin, fmt_df_bytes, run_docker_json_lines, runtime, safe_ct_name, safe_image_ref};
use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::apple_container::is_apple_engine;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct PruneBody {
    #[serde(default = "default_sys")]
    kind: String,
}
fn default_sys() -> String {
    "system".to_string()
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


pub(super) fn router() -> Router<AppState> {
    Router::new()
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
        .route("/api/docker/df", get(docker_df))
        .route("/api/docker/sizes", get(docker_sizes))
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
    let (rc, out, err) = run_cmd_raw(&bin, &["pull", &img], 120).await;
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
    let (rc, out, err) = run_cmd_raw(&bin, &args, 30).await;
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
    let (rc, out, err) = run_cmd_raw(&bin, &["volume", "create", "--driver", &body.driver, &clean], 15).await;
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
    let (rc, out, err) = run_cmd_raw(&bin, &args, 15).await;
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
    let (rc, out, err) = run_cmd_raw(&bin, &["network", "create", "--driver", &body.driver, &clean], 15).await;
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
    let (rc, out, err) = run_cmd_raw(&bin, &["network", "rm", &clean], 15).await;
    audit::record(&state.paths, "container_network_changed", &auth.username, &auth.client_id, &[("action", json!("remove")), ("name", json!(clean))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}


async fn prune(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<PruneBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (ok, msg) = runtime::active_runtime(&state)
        .prune(&state, &body.kind)
        .await?;
    audit::record(
        &state.paths,
        "container_pruned",
        &auth.username,
        &auth.client_id,
        &[("kind", json!(body.kind))],
    );
    Ok(Json(json!({ "ok": ok, "output": msg, "message": msg })))
}

async fn docker_df(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    Json(runtime::active_runtime(&state).disk_usage(&state).await)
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
