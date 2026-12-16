use super::probe::{collect_volumes, round1};
use super::ForceQuery;
use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashSet;

#[derive(Deserialize)]
pub struct PoolPlanBody {
    #[serde(default)]
    mounts: Vec<String>,
    #[serde(default = "default_pool_policy")]
    policy: String,
}
fn default_pool_policy() -> String {
    "most-free".to_string()
}

#[derive(Deserialize)]
pub struct PoolSaveBody {
    #[serde(default)]
    mounts: Vec<String>,
    #[serde(default = "default_pool_policy")]
    policy: String,
    #[serde(default = "default_pool_name")]
    name: String,
    #[serde(default)]
    min_free_gb: f64,
}
fn default_pool_name() -> String {
    "pool".to_string()
}

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/storage/pool", get(storage_pool))
        .route("/api/storage/pool/plan", post(storage_pool_plan))
        .route("/api/storage/pool/save", post(storage_pool_save))
        .route("/api/storage/pool/clear", post(storage_pool_clear))
}

async fn pool_state(state: &AppState) -> Value {
    let vols = collect_volumes().await;
    let saved = state
        .config
        .settings()
        .get("storage_pool")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let saved_mounts: HashSet<String> = saved
        .get("mounts")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut unassigned = Vec::new();
    let mut members = Vec::new();
    let mut found_mounts: HashSet<String> = HashSet::new();
    for v in &vols {
        let mount = v.get("mount").and_then(|x| x.as_str()).unwrap_or("");
        if mount.starts_with("/Volumes/") {
            if saved_mounts.contains(mount) {
                found_mounts.insert(mount.to_string());
                members.push(v.clone());
            } else {
                unassigned.push(v.clone());
            }
        }
    }
    let missing_members: Vec<String> = saved_mounts
        .iter()
        .filter(|m| !found_mounts.contains(*m))
        .cloned()
        .collect();
    let policy = saved
        .get("policy")
        .and_then(|v| v.as_str())
        .unwrap_or("most-free");
    let summary = summarise_pool(&members);
    let faults = build_fault_model(&members);
    let next_target = pick_write_target(&members, policy);
    json!({
        "configured": !saved_mounts.is_empty(),
        "name": saved.get("name").and_then(|v| v.as_str()).unwrap_or("pool"),
        "policy": policy,
        "min_free_gb": saved.get("min_free_gb").and_then(|v| v.as_f64()).unwrap_or(0.0),
        "members": members,
        "unassigned": unassigned,
        "candidates": unassigned,
        "missing_members": missing_members,
        "fault_model": faults,
        "summary": summary,
        "next_write_target": next_target,
        "union": { "single_mount_supported": false },
        "note": "Logical view only — macOS panel configuration without FUSE union mount",
    })
}

fn pick_write_target(members: &[Value], policy: &str) -> Value {
    let picked = match policy {
        "least-used-pct" => members.iter().min_by(|a, b| {
            let pa = a.get("pct").and_then(|v| v.as_f64()).unwrap_or(100.0);
            let pb = b.get("pct").and_then(|v| v.as_f64()).unwrap_or(100.0);
            pa.partial_cmp(&pb).unwrap_or(std::cmp::Ordering::Equal)
        }),
        "round-robin" => members.first(),
        _ => members.iter().max_by(|a, b| {
            let aa = a.get("avail_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let ab = b.get("avail_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            aa.partial_cmp(&ab).unwrap_or(std::cmp::Ordering::Equal)
        }),
    };
    picked
        .and_then(|m| m.get("mount").cloned())
        .unwrap_or(Value::Null)
}

fn build_fault_model(members: &[Value]) -> Vec<Value> {
    let total_used: f64 = members
        .iter()
        .filter_map(|m| m.get("used_gb").and_then(|v| v.as_f64()))
        .sum();
    members
        .iter()
        .map(|m| {
            let m_used = m.get("used_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            json!({
                "mount": m.get("mount").cloned().unwrap_or(Value::Null),
                "disk_id": m.get("disk_id").cloned().unwrap_or(Value::Null),
                "at_risk_gb": round1(m_used),
                "survives_gb": round1((total_used - m_used).max(0.0)),
                "total_gb": m.get("total_gb").cloned().unwrap_or(json!(0)),
                "avail_gb": m.get("avail_gb").cloned().unwrap_or(json!(0)),
                "impact": "Mounted volume files on this member become inaccessible if detached",
            })
        })
        .collect()
}

fn summarise_pool(members: &[Value]) -> Value {
    let mut total_gb = 0.0f64;
    let mut used_gb = 0.0f64;
    let mut avail_gb = 0.0f64;
    let mut max_avail = 0.0f64;
    for m in members {
        total_gb += m.get("total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        used_gb += m.get("used_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let av = m.get("avail_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        avail_gb += av;
        if av > max_avail {
            max_avail = av;
        }
    }
    let pct = if total_gb > 0.0 {
        ((used_gb / total_gb) * 100.0).round() as u64
    } else {
        0
    };
    json!({
        "count": members.len(),
        "member_count": members.len(),
        "total_gb": round1(total_gb),
        "used_gb": round1(used_gb),
        "avail_gb": round1(avail_gb),
        "pct": pct,
        "largest_single_file_gb": round1(max_avail),
    })
}

async fn storage_pool(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(_q): Query<ForceQuery>,
) -> Json<Value> {
    Json(pool_state(&state).await)
}

async fn storage_pool_plan(
    _auth: AuthContext,
    Json(body): Json<PoolPlanBody>,
) -> Json<Value> {
    let vols = collect_volumes().await;
    let wanted: HashSet<&str> = body.mounts.iter().map(String::as_str).collect();
    let members: Vec<Value> = vols
        .into_iter()
        .filter(|v| {
            v.get("mount")
                .and_then(|m| m.as_str())
                .map(|m| wanted.contains(m))
                .unwrap_or(false)
        })
        .collect();
    let next_target = pick_write_target(&members, &body.policy);
    Json(json!({
        "policy": body.policy,
        "members": members,
        "summary": summarise_pool(&members),
        "fault_model": build_fault_model(&members),
        "next_write_target": next_target,
    }))
}

async fn storage_pool_save(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<PoolSaveBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mounts = body.mounts.clone();
    let policy = body.policy.clone();
    let name = body.name.clone();
    let min_free = body.min_free_gb.max(0.0);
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
            settings.insert(
                "storage_pool".to_string(),
                json!({
                    "name": name,
                    "policy": policy,
                    "mounts": mounts,
                    "min_free_gb": min_free,
                }),
            );
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    audit::record(
        &state.paths,
        "pool_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("save")), ("policy", json!(body.policy))],
    );
    let mut res = pool_state(&state).await;
    if let Some(m) = res.as_object_mut() {
        m.insert("ok".to_string(), json!(true));
    }
    Ok(Json(res))
}

async fn storage_pool_clear(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    state
        .config
        .mutate(|doc| {
            if let Some(settings) = doc.get_mut("settings").and_then(|v| v.as_object_mut()) {
                settings.remove("storage_pool");
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    audit::record(
        &state.paths,
        "pool_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("clear"))],
    );
    let mut res = pool_state(&state).await;
    if let Some(m) = res.as_object_mut() {
        m.insert("ok".to_string(), json!(true));
    }
    Ok(Json(res))
}
