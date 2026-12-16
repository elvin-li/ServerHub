mod pool;
mod probe;

pub use probe::{collect_physical_disks, collect_volumes, smartctl_bin, valid_disk_id};

use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use probe::{
    build_array_and_totals, build_power_disks, collect_apfs_parent_map,
    collect_managed_volumes, invalidate_disk_cache,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct LightQuery {
    #[serde(default)]
    light: bool,
}

#[derive(Deserialize)]
pub(super) struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

#[derive(Deserialize)]
pub struct DiskPowerBody {
    action: String,
    #[serde(default)]
    expect: Option<Value>,
}

#[derive(Deserialize)]
pub struct DiskManageBody {
    action: String,
    name: Option<String>,
    fs: Option<String>,
    #[serde(default)]
    confirm: bool,
    confirm_name: Option<String>,
    #[serde(default)]
    expect: Option<Value>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/storage", get(storage))
        .route("/api/storage/disks", get(storage_disks))
        .route("/api/storage/manage", get(storage_manage))
        .route("/api/storage/disks/{disk_id}/power", post(storage_disk_power))
        .route("/api/storage/manage/{device_id}", post(storage_manage_action))
        .merge(pool::router())
}

pub async fn collect_storage_light() -> Value {
    let (vols, disks) = tokio::join!(collect_volumes(), collect_physical_disks());
    let (arr, totals) = build_array_and_totals(&vols, &disks);
    json!({
        "volumes": vols,
        "disks": disks,
        "array": arr,
        "totals": totals,
    })
}

async fn storage(
    _auth: AuthContext,
    Query(q): Query<LightQuery>,
) -> Json<Value> {
    if q.light {
        return Json(collect_storage_light().await);
    }
    let (vols, disks, managed, apfs_parents) = tokio::join!(
        collect_volumes(),
        collect_physical_disks(),
        collect_managed_volumes(),
        collect_apfs_parent_map(),
    );
    let (arr, totals) = build_array_and_totals(&vols, &disks);
    let power_disks = build_power_disks(&vols, &disks, &apfs_parents);
    Json(json!({
        "volumes": vols,
        "disks": disks,
        "array": arr,
        "totals": totals,
        "power_disks": power_disks,
        "managed": managed,
    }))
}

async fn storage_disks(_auth: AuthContext) -> Json<Value> {
    Json(json!({ "disks": collect_physical_disks().await }))
}

async fn storage_manage(_auth: AuthContext) -> Json<Value> {
    Json(collect_managed_volumes().await)
}

async fn storage_disk_power(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(disk_id): Path<String>,
    Json(body): Json<DiskPowerBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_disk_id(&disk_id) {
        return Err(ApiError::with_param("storage.bad_disk", "disk", disk_id));
    }
    let _ = &body.expect;
    let act = body.action.as_str();
    let (rc, out, err) = match act {
        "eject" => run_cmd_raw("/usr/sbin/diskutil", &["eject", &disk_id], 30).await,
        "wake" | "sleep" => run_cmd_raw("/usr/sbin/diskutil", &["info", &disk_id], 8).await,
        other => return Err(ApiError::with_param("storage.bad_action", "action", other)),
    };
    invalidate_disk_cache();
    audit::record(
        &state.paths,
        "disk_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(body.action)), ("disk", json!(disk_id))],
    );
    Ok(Json(json!({
        "ok": rc == 0,
        "disk": disk_id,
        "action": body.action,
        "message": if rc == 0 { out.trim() } else { err.trim() },
    })))
}

async fn storage_manage_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(device_id): Path<String>,
    Json(body): Json<DiskManageBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_disk_id(&device_id) {
        return Err(ApiError::with_param("storage.bad_disk", "disk", device_id));
    }
    let _ = &body.expect;
    let act = body.action.as_str();
    if matches!(act, "eraseVolume" | "eraseDisk") && !body.confirm {
        return Err(ApiError::from_code("storage.confirm_required"));
    }
    let (rc, out, err) = match act {
        "mount" | "unmount" | "mountDisk" | "unmountDisk" | "eject" => {
            run_cmd_raw("/usr/sbin/diskutil", &[act, &device_id], 30).await
        }
        "rename" => {
            let new_name = body
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::from_code("storage.name_required"))?;
            run_cmd_raw("/usr/sbin/diskutil", &["rename", &device_id, new_name], 30).await
        }
        "eraseVolume" | "eraseDisk" => {
            let target_name = body
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::from_code("storage.name_required"))?;
            let fs = body.fs.as_deref().unwrap_or("APFS");
            if !matches!(fs, "APFS" | "ExFAT" | "JHFS+" | "MS-DOS") {
                return Err(ApiError::with_param("storage.bad_fs", "fs", fs));
            }
            if let Some(ref cn) = body.confirm_name {
                if cn.trim().is_empty() {
                    return Err(ApiError::from_code("storage.confirm_required"));
                }
            }
            run_cmd_raw("/usr/sbin/diskutil", &[act, fs, target_name, &device_id], 60).await
        }
        other => return Err(ApiError::with_param("storage.bad_action", "action", other)),
    };
    invalidate_disk_cache();
    audit::record(
        &state.paths,
        "disk_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(body.action)), ("disk", json!(device_id))],
    );
    Ok(Json(json!({
        "ok": rc == 0,
        "device": device_id,
        "action": body.action,
        "message": if rc == 0 { out.trim() } else { err.trim() },
    })))
}
