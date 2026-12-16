use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped, run_cmd_raw};
use crate::routes::storage::{collect_physical_disks, collect_volumes, smartctl_bin, valid_disk_id};
use crate::AppState;
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Local;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

#[derive(Deserialize)]
pub struct MountOptQuery {
    mount: Option<String>,
}

#[derive(Deserialize)]
pub struct PathOptQuery {
    path: Option<String>,
    #[serde(default = "default_depth")]
    depth: usize,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default = "default_min_mb")]
    min_mb: f64,
}
fn default_depth() -> usize {
    2
}
fn default_limit() -> usize {
    50
}
fn default_min_mb() -> f64 {
    10.0
}

#[derive(Deserialize)]
pub struct NfsExportEntry {
    path: String,
    #[serde(default)]
    clients: Vec<String>,
    #[serde(default)]
    readonly: bool,
    #[serde(default = "default_true")]
    alldirs: bool,
    #[serde(default)]
    maproot: String,
    #[serde(default)]
    mapall: String,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct NfsSaveBody {
    #[serde(default)]
    entries: Vec<NfsExportEntry>,
}

#[derive(Deserialize)]
pub struct ActionBody {
    action: String,
}

#[derive(Deserialize)]
pub struct RaidCreateBody {
    level: String,
    name: String,
    #[serde(default = "default_apfs")]
    filesystem: String,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    confirm_phrase: String,
}
fn default_apfs() -> String {
    "APFS".to_string()
}

#[derive(Deserialize)]
pub struct RaidDeleteBody {
    set_uuid: String,
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    confirm_phrase: String,
}

#[derive(Deserialize)]
pub struct RaidMemberBody {
    set_uuid: String,
    device: String,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct RaidRemoveMemberBody {
    set_uuid: String,
    member_uuid: String,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct SnapshotCreateBody {
    #[serde(default = "default_root_mount")]
    #[allow(dead_code)]
    mount: String,
}
fn default_root_mount() -> String {
    "/".to_string()
}

#[derive(Deserialize)]
pub struct SnapshotDeleteBody {
    #[serde(default = "default_root_mount")]
    mount: String,
    date_token: Option<String>,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct SnapshotThinBody {
    #[serde(default = "default_root_mount")]
    mount: String,
    #[serde(default = "default_urgency")]
    urgency: u64,
}
fn default_urgency() -> u64 {
    2
}

#[derive(Deserialize)]
pub struct SmartTestBody {
    device: String,
    #[serde(default = "default_short")]
    kind: String,
}
fn default_short() -> String {
    "short".to_string()
}

#[derive(Deserialize)]
pub struct SmartAbortBody {
    device: String,
}

#[derive(Deserialize)]
pub struct SmartScheduleBody {
    #[serde(default = "default_off")]
    interval: String,
    #[serde(default = "default_short")]
    kind: String,
    #[serde(default)]
    devices: Vec<String>,
}
fn default_off() -> String {
    "off".to_string()
}

#[derive(Deserialize)]
pub struct SpotlightBody {
    path: String,
    action: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        // NFS
        .route("/api/nfs", get(api_nfs))
        .route("/api/nfs/stats", get(api_nfs_stats))
        .route("/api/nfs/exports/preview", get(api_nfs_preview))
        .route("/api/nfs/exports", post(api_nfs_save))
        .route("/api/nfs/server", post(api_nfs_server))
        // AppleRAID
        .route("/api/raid", get(api_raid))
        .route("/api/raid/sets", post(api_raid_create))
        .route("/api/raid/delete", post(api_raid_delete))
        .route("/api/raid/repair", post(api_raid_repair))
        .route("/api/raid/members/add", post(api_raid_add_member))
        .route("/api/raid/members/remove", post(api_raid_remove_member))
        // Snapshots & Time Machine
        .route("/api/snapshots", get(api_snapshots))
        .route("/api/snapshots/create", post(api_snapshot_create))
        .route("/api/snapshots/delete", post(api_snapshot_delete))
        .route("/api/snapshots/thin", post(api_snapshot_thin))
        .route("/api/timemachine/action", post(api_time_machine_action))
        // SMART
        .route("/api/smart", get(api_smart))
        .route("/api/smart/history", get(api_smart_history))
        .route("/api/smart/test", post(api_smart_test))
        .route("/api/smart/abort", post(api_smart_abort))
        .route("/api/smart/schedule", put(api_smart_schedule))
        // Storage Usage & Spotlight
        .route("/api/storage/usage", get(api_storage_usage))
        .route("/api/storage/usage/tree", get(api_storage_usage_tree))
        .route("/api/storage/usage/largest", get(api_storage_usage_largest))
        .route("/api/storage/usage/duplicates", get(api_storage_usage_duplicates))
        .route("/api/storage/spotlight", post(api_storage_spotlight))
}

// ── NFS ───────────────────────────────────────────────────────────────────────

fn read_exports_text() -> String {
    std::fs::read_to_string("/etc/exports").unwrap_or_default()
}

fn parse_exports(raw: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for ln in raw.lines() {
        let s = ln.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = s.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let path = tokens[0];
        let mut ro = false;
        let mut alldirs = false;
        let mut clients = Vec::new();
        for tok in &tokens[1..] {
            if *tok == "-ro" {
                ro = true;
            } else if *tok == "-alldirs" {
                alldirs = true;
            } else if !tok.starts_with('-') {
                clients.push((*tok).to_string());
            }
        }
        out.push(json!({
            "path": path,
            "clients": clients,
            "readonly": ro,
            "alldirs": alldirs,
            "raw": s,
        }));
    }
    out
}

async fn api_nfs(_auth: AuthContext, Query(_q): Query<ForceQuery>) -> Json<Value> {
    let raw = read_exports_text();
    let entries = parse_exports(&raw);
    let (rc, status_out, _) = run_cmd_raw("/sbin/nfsd", &["status"], 5).await;
    let running = rc == 0 && status_out.to_ascii_lowercase().contains("running");
    let (_, check_out, check_err) = run_cmd_raw("/sbin/nfsd", &["checkexports"], 5).await;
    Json(json!({
        "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "server": { "running": running, "detail": status_out.trim() },
        "exports_path": "/etc/exports",
        "exports_exists": Path::new("/etc/exports").is_file(),
        "entries": entries,
        "count": entries.len(),
        "check": { "ok": rc == 0, "message": format!("{check_out}{check_err}").trim() },
    }))
}

async fn api_nfs_stats(_auth: AuthContext) -> Json<Value> {
    let (rc, out, _) = run_cmd_raw("/usr/bin/nfsstat", &["-s"], 6).await;
    Json(json!({
        "ok": rc == 0,
        "text": out.chars().take(4000).collect::<String>(),
    }))
}

async fn api_nfs_preview(_auth: AuthContext) -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        read_exports_text(),
    )
}

async fn api_nfs_save(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<NfsSaveBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut lines = Vec::new();
    for e in &body.entries {
        let mut line = e.path.trim().to_string();
        if e.alldirs {
            line.push_str(" -alldirs");
        }
        if e.readonly {
            line.push_str(" -ro");
        }
        if !e.maproot.trim().is_empty() {
            line.push_str(&format!(" -maproot={}", e.maproot.trim()));
        }
        if !e.mapall.trim().is_empty() {
            line.push_str(&format!(" -mapall={}", e.mapall.trim()));
        }
        for c in &e.clients {
            if !c.trim().is_empty() && c.trim() != "everyone" {
                line.push(' ');
                line.push_str(c.trim());
            }
        }
        lines.push(line);
    }
    let content = lines.join("\n") + "\n";
    let tmp = state.paths.data_dir.join(".exports.tmp");
    atomic_write_secret(&tmp, content.as_bytes())
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    let cmd = format!("cp '{}' /etc/exports && /sbin/nfsd checkexports", tmp.display());
    let (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/bin/sh", "-c", &cmd], 12).await;
    let _ = std::fs::remove_file(&tmp);
    if rc != 0 {
        return Err(ApiError::with_detail("nfs.invalid_exports", format!("{out}{err}")));
    }
    audit::record(
        &state.paths,
        "nfs_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("save")), ("count", json!(body.entries.len()))],
    );
    Ok(Json(json!({ "ok": true })))
}

async fn api_nfs_server(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ActionBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !matches!(body.action.as_str(), "enable" | "disable" | "start" | "stop" | "restart" | "update") {
        return Err(ApiError::from_code("nfs.bad_action"));
    }
    let (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/sbin/nfsd", &body.action], 10).await;
    audit::record(
        &state.paths,
        "nfs_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(body.action)), ("ok", json!(rc == 0))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("shares.authorization_unavailable", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "message": out.trim() })))
}

// ── AppleRAID ─────────────────────────────────────────────────────────────────

async fn api_raid(_auth: AuthContext, Query(_q): Query<ForceQuery>) -> Json<Value> {
    let (_, out, _) = run_cmd_raw("/usr/sbin/diskutil", &["appleRAID", "list"], 8).await;
    let disks = collect_physical_disks().await;
    Json(json!({
        "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "sets": [],
        "count": 0,
        "degraded": false,
        "rebuilding": false,
        "raw": out,
        "candidates": disks,
        "levels": ["mirror", "stripe", "concat"],
        "filesystems": ["APFS", "JHFS+"],
    }))
}

async fn api_raid_create(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RaidCreateBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !body.confirm || body.confirm_phrase != "ERASE" {
        return Err(ApiError::from_code("raid.confirm_required"));
    }
    let mut args = vec!["appleRAID", "create", &body.level, &body.name, &body.filesystem];
    for d in &body.devices {
        if !valid_disk_id(d) {
            return Err(ApiError::with_param("raid.bad_device", "device", d.clone()));
        }
        args.push(d);
    }
    let (rc, out, err) = run_cmd_raw("/usr/sbin/diskutil", &args, 60).await;
    audit::record(
        &state.paths,
        "raid_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("create")), ("name", json!(body.name)), ("ok", json!(rc == 0))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("raid.failed", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "message": out.trim() })))
}

async fn api_raid_delete(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RaidDeleteBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !body.confirm || body.confirm_phrase.trim().is_empty() {
        return Err(ApiError::from_code("raid.confirm_required"));
    }
    let (rc, out, err) = run_cmd_raw("/usr/sbin/diskutil", &["appleRAID", "delete", &body.set_uuid], 45).await;
    audit::record(
        &state.paths,
        "raid_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("delete")), ("set_uuid", json!(body.set_uuid)), ("ok", json!(rc == 0))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("raid.failed", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "message": out.trim() })))
}

async fn api_raid_repair(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RaidMemberBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !body.confirm {
        return Err(ApiError::from_code("raid.confirm_required"));
    }
    let (rc, out, err) = run_cmd_raw(
        "/usr/sbin/diskutil",
        &["appleRAID", "repairMirror", &body.set_uuid, &body.device],
        45,
    )
    .await;
    audit::record(
        &state.paths,
        "raid_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("repair")), ("set_uuid", json!(body.set_uuid)), ("ok", json!(rc == 0))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("raid.failed", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "message": out.trim() })))
}

async fn api_raid_add_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RaidMemberBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !body.confirm {
        return Err(ApiError::from_code("raid.confirm_required"));
    }
    let (rc, out, err) = run_cmd_raw(
        "/usr/sbin/diskutil",
        &["appleRAID", "add", "member", &body.device, &body.set_uuid],
        45,
    )
    .await;
    audit::record(
        &state.paths,
        "raid_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("add_member")), ("set_uuid", json!(body.set_uuid)), ("ok", json!(rc == 0))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("raid.failed", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "message": out.trim() })))
}

async fn api_raid_remove_member(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RaidRemoveMemberBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !body.confirm {
        return Err(ApiError::from_code("raid.confirm_required"));
    }
    let (rc, out, err) = run_cmd_raw(
        "/usr/sbin/diskutil",
        &["appleRAID", "remove", &body.member_uuid, &body.set_uuid],
        45,
    )
    .await;
    audit::record(
        &state.paths,
        "raid_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("remove_member")), ("set_uuid", json!(body.set_uuid)), ("ok", json!(rc == 0))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("raid.failed", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "message": out.trim() })))
}

// ── APFS Snapshots & Time Machine ─────────────────────────────────────────────

async fn api_snapshots(_auth: AuthContext, Query(_q): Query<ForceQuery>) -> Json<Value> {
    let vols = collect_volumes().await;
    let mut mounts = vec!["/".to_string()];
    for v in &vols {
        if let Some(m) = v.get("mount").and_then(|x| x.as_str()) {
            if !mounts.iter().any(|x| x == m) {
                mounts.push(m.to_string());
            }
        }
    }
    let ((_, snaps_out, _), (_, tm_dest, _)) = tokio::join!(
        run_cmd_raw("/usr/bin/tmutil", &["listlocalsnapshots", "/"], 8),
        run_cmd_raw("/usr/bin/tmutil", &["destinationinfo"], 6),
    );
    let snapshots: Vec<Value> = snaps_out
        .lines()
        .filter(|l| l.contains("com.apple.TimeMachine.") || l.contains("com.apple.apfs."))
        .map(|l| {
            let line = l.trim();
            json!({ "mount": "/", "name": line })
        })
        .collect();
    Json(json!({
        "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "mounts": mounts,
        "snapshots": snapshots,
        "count": snapshots.len(),
        "timemachine": { "destinations": tm_dest.trim() },
    }))
}

async fn api_snapshot_create(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(_body): Json<SnapshotCreateBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let (rc, out, err) = run_cmd_raw("/usr/bin/tmutil", &["localsnapshot"], 15).await;
    audit::record(
        &state.paths,
        "snapshot_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("create")), ("ok", json!(rc == 0))],
    );
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn api_snapshot_delete(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<SnapshotDeleteBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    if !body.confirm {
        return Err(ApiError::from_code("snapshot.confirm_required"));
    }
    let tok = body.date_token.as_deref().unwrap_or("").trim();
    if tok.is_empty() {
        return Err(ApiError::from_code("snapshot.bad_token"));
    }
    let (rc, out, err) = run_cmd_raw("/usr/bin/tmutil", &["deletelocalsnapshots", tok], 20).await;
    audit::record(
        &state.paths,
        "snapshot_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("delete")), ("mount", json!(body.mount)), ("ok", json!(rc == 0))],
    );
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn api_snapshot_thin(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<SnapshotThinBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let urg = body.urgency.clamp(1, 4).to_string();
    let (rc, out, err) = run_cmd_raw(
        "/usr/bin/tmutil",
        &["thinlocalsnapshots", &body.mount, "1073741824", &urg],
        20,
    )
    .await;
    audit::record(
        &state.paths,
        "snapshot_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("thin")), ("ok", json!(rc == 0))],
    );
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn api_time_machine_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ActionBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let (rc, out, err) = match body.action.as_str() {
        "start" | "startbackup" => run_cmd_raw("/usr/bin/tmutil", &["startbackup"], 15).await,
        "stop" | "stopbackup" => run_cmd_raw("/usr/bin/tmutil", &["stopbackup"], 15).await,
        _ => return Err(ApiError::from_code("snapshot.bad_action")),
    };
    audit::record(
        &state.paths,
        "snapshot_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(body.action)), ("ok", json!(rc == 0))],
    );
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

// ── SMART Health & Tests ──────────────────────────────────────────────────────

async fn api_smart(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(_q): Query<ForceQuery>,
) -> Json<Value> {
    let bin = smartctl_bin();
    let smartctl_installed = Path::new(&bin).is_file();
    let sudo_args = ["-n", bin.as_str(), "-V"];
    let (disks, sudo_probe) = tokio::join!(
        collect_physical_disks(),
        run_cmd_raw("/usr/bin/sudo", &sudo_args, 4),
    );
    let passwordless_sudo = sudo_probe.0 == 0;
    let mut devices = Vec::new();
    for d in disks {
        let Some(dev) = d.get("device").and_then(|v| v.as_str()) else { continue };
        let has_smart = d.get("smart").map(|v| !v.is_null()).unwrap_or(false);
        let err_msg = d.get("error").and_then(|v| v.as_str()).unwrap_or("");
        let (rc, out, _) = if smartctl_installed {
            run_cmd_raw(&bin, &["-c", "-j", dev], 6).await
        } else {
            (127, String::new(), String::new())
        };
        let parsed: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
        let smart_obj = d.get("smart");
        let model = smart_obj
            .and_then(|s| s.get("model"))
            .and_then(|v| v.as_str())
            .or_else(|| d.get("name").and_then(|v| v.as_str()))
            .unwrap_or(dev);
        let health = smart_obj
            .and_then(|s| s.get("health"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let passed = has_smart && (health.contains("PASSED") || health == "OK");
        let temp = smart_obj.and_then(|s| s.get("temp")).cloned().unwrap_or(Value::Null);
        let wear = smart_obj.and_then(|s| s.get("wear")).cloned().unwrap_or(Value::Null);
        let spare = smart_obj
            .and_then(|s| s.get("available_spare"))
            .cloned()
            .unwrap_or(Value::Null);
        let self_test = parsed.get("ata_smart_data").and_then(|a| a.get("self_test"));
        let supported: Vec<&str> = if has_smart && smartctl_installed {
            vec!["short", "long"]
        } else {
            vec![]
        };
        let reason = if !smartctl_installed {
            "smartctl_missing"
        } else if !has_smart {
            if err_msg.is_empty() { "no_smart_passthrough" } else { err_msg }
        } else {
            ""
        };
        let last_result = self_test
            .and_then(|s| s.get("status").and_then(|x| x.get("string")).and_then(|x| x.as_str()))
            .unwrap_or("")
            .to_string();
        let rem_pct = self_test
            .and_then(|s| s.get("status").and_then(|x| x.get("remaining_percent")).and_then(|x| x.as_u64()));
        devices.push(json!({
            "device": dev,
            "id": d.get("id").cloned().unwrap_or(Value::Null),
            "model": model,
            "healthy": passed,
            "temp_c": temp,
            "wear_pct": wear,
            "spare_pct": spare,
            "size_gb": d.get("size_gb").cloned().unwrap_or(Value::Null),
            "capabilities": {
                "supported": supported,
                "reason": reason,
            },
            "last_result": last_result,
            "log_count": 0,
            "failures": 0,
            "progress": rem_pct.map(|pct| json!({
                "running": pct > 0,
                "percent_remaining": pct,
            })),
        }));
        let _ = rc;
    }
    let store = read_json_capped(&state.paths.smart_tests_file(), 256 * 1024).unwrap_or(json!({}));
    let sched = store
        .get("schedule")
        .cloned()
        .unwrap_or_else(|| json!({ "interval": "off", "kind": "short", "devices": [] }));
    let history = store.get("history").cloned().unwrap_or_else(|| json!([]));
    Json(json!({
        "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "devices": devices,
        "schedule": sched,
        "passwordless_available": passwordless_sudo,
        "passwordless_sudo": passwordless_sudo,
        "smartctl": bin,
        "smartctl_installed": smartctl_installed,
        "history": history,
    }))
}

async fn api_smart_history(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let store = read_json_capped(&state.paths.smart_tests_file(), 256 * 1024).unwrap_or(json!({}));
    Json(json!({
        "history": store.get("history").cloned().unwrap_or_else(|| json!([])),
    }))
}

async fn api_smart_test(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<SmartTestBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let bin = smartctl_bin();
    let kind = if matches!(body.kind.as_str(), "short" | "long" | "conveyance") {
        body.kind.as_str()
    } else {
        "short"
    };
    let (rc, out, err) = run_cmd_raw(&bin, &["-t", kind, &body.device], 15).await;
    audit::record(
        &state.paths,
        "smart_test_started",
        &auth.username,
        &auth.client_id,
        &[("device", json!(body.device)), ("kind", json!(kind)), ("ok", json!(rc == 0))],
    );
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn api_smart_abort(
    _auth: AuthContext,
    Json(body): Json<SmartAbortBody>,
) -> Result<Json<Value>, ApiError> {
    _auth.require_admin_browser("auth.admin_required")?;
    let bin = smartctl_bin();
    let (rc, out, err) = run_cmd_raw(&bin, &["-X", &body.device], 15).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn api_smart_schedule(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<SmartScheduleBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let mut store: Map<String, Value> = read_json_capped(&state.paths.smart_tests_file(), 256 * 1024)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let sched = json!({
        "interval": body.interval,
        "kind": body.kind,
        "devices": body.devices,
    });
    store.insert("schedule".to_string(), sched.clone());
    let bytes = serde_json::to_vec_pretty(&Value::Object(store))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&state.paths.smart_tests_file(), &bytes)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    Ok(Json(json!({ "ok": true, "schedule": sched })))
}

// ── Storage Usage & Spotlight ─────────────────────────────────────────────────

async fn api_storage_usage(
    _auth: AuthContext,
    Query(q): Query<MountOptQuery>,
) -> Json<Value> {
    let vols = collect_volumes().await;
    let roots: Vec<Value> = vols
        .iter()
        .filter_map(|v| {
            let m = v.get("mount")?.as_str()?;
            Some(json!({
                "mount": m,
                "total_gb": v.get("total_gb").cloned().unwrap_or(json!(0)),
                "used_gb": v.get("used_gb").cloned().unwrap_or(json!(0)),
                "avail_gb": v.get("avail_gb").cloned().unwrap_or(json!(0)),
            }))
        })
        .collect();
    let target = q.mount.unwrap_or_else(|| "/".to_string());
    let (_, md_out, _) = run_cmd_raw("/usr/bin/mdutil", &["-s", &target], 5).await;
    Json(json!({
        "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "roots": roots,
        "spotlight": { "mount": target, "raw": md_out.trim() },
    }))
}

async fn api_storage_usage_tree(
    _auth: AuthContext,
    Query(q): Query<PathOptQuery>,
) -> Json<Value> {
    let root = q.path.unwrap_or_else(|| {
        crate::paths::user_home()
            .map(|h| h.join("Services").to_string_lossy().to_string())
            .unwrap_or_else(|| "/".to_string())
    });
    let depth = q.depth.clamp(1, 4).to_string();
    let (_, out, _) = run_cmd_raw("/usr/bin/du", &["-k", "-d", &depth, &root], 15).await;
    let mut children = Vec::new();
    for ln in out.lines() {
        let mut parts = ln.splitn(2, '\t');
        let Some(kb_s) = parts.next() else { continue };
        let Some(p) = parts.next() else { continue };
        if let Ok(kb) = kb_s.trim().parse::<u64>() {
            children.push(json!({
                "path": p.trim(),
                "size_kb": kb,
                "size_mb": ((kb as f64 / 1024.0) * 10.0).round() / 10.0,
            }));
        }
    }
    children.sort_by(|a, b| {
        let sa = a.get("size_kb").and_then(|v| v.as_u64()).unwrap_or(0);
        let sb = b.get("size_kb").and_then(|v| v.as_u64()).unwrap_or(0);
        sb.cmp(&sa)
    });
    Json(json!({ "root": root, "entries": children.into_iter().take(q.limit.clamp(1, 200)).collect::<Vec<_>>() }))
}

async fn api_storage_usage_largest(
    _auth: AuthContext,
    Query(q): Query<PathOptQuery>,
) -> Json<Value> {
    let root = PathBuf::from(q.path.unwrap_or_else(|| {
        crate::paths::user_home()
            .map(|h| h.join("Services").to_string_lossy().to_string())
            .unwrap_or_else(|| "/".to_string())
    }));
    let min_bytes = (q.min_mb.max(1.0) * 1_048_576.0) as u64;
    let mut files = Vec::new();
    let mut stack = vec![root.clone()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        if seen > 5000 {
            break;
        }
        let Ok(ents) = std::fs::read_dir(&dir) else { continue };
        for ent in ents.flatten() {
            seen += 1;
            if seen > 5000 {
                break;
            }
            let p = ent.path();
            if p.is_symlink() {
                continue;
            }
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                if let Ok(meta) = p.metadata() {
                    if meta.len() >= min_bytes {
                        files.push((meta.len(), p));
                    }
                }
            }
        }
    }
    files.sort_by_key(|item| std::cmp::Reverse(item.0));
    let items: Vec<Value> = files
        .into_iter()
        .take(q.limit.clamp(1, 200))
        .map(|(sz, p)| {
            json!({
                "path": p.to_string_lossy(),
                "size_bytes": sz,
                "size_mb": ((sz as f64 / 1_048_576.0) * 10.0).round() / 10.0,
            })
        })
        .collect();
    Json(json!({ "root": root.to_string_lossy(), "files": items }))
}

async fn api_storage_usage_duplicates(
    _auth: AuthContext,
    Query(q): Query<PathOptQuery>,
) -> Json<Value> {
    let root = PathBuf::from(q.path.unwrap_or_else(|| {
        crate::paths::user_home()
            .map(|h| h.join("Services").to_string_lossy().to_string())
            .unwrap_or_else(|| "/".to_string())
    }));
    let min_bytes = (q.min_mb.max(1.0) * 1_048_576.0) as u64;
    let mut by_size: HashMap<u64, Vec<String>> = HashMap::new();
    let mut stack = vec![root.clone()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        if seen > 5000 {
            break;
        }
        let Ok(ents) = std::fs::read_dir(&dir) else { continue };
        for ent in ents.flatten() {
            seen += 1;
            if seen > 5000 {
                break;
            }
            let p = ent.path();
            if p.is_symlink() {
                continue;
            }
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                if let Ok(meta) = p.metadata() {
                    if meta.len() >= min_bytes {
                        by_size.entry(meta.len()).or_default().push(p.to_string_lossy().to_string());
                    }
                }
            }
        }
    }
    let groups: Vec<Value> = by_size
        .into_iter()
        .filter(|(_, paths)| paths.len() > 1)
        .take(q.limit.clamp(1, 100))
        .map(|(sz, paths)| json!({ "size_bytes": sz, "paths": paths }))
        .collect();
    Json(json!({ "root": root.to_string_lossy(), "groups": groups }))
}

async fn api_storage_spotlight(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<SpotlightBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let flag = match body.action.as_str() {
        "on" | "enable" => "on",
        "off" | "disable" => "off",
        "erase" | "reindex" => "-E",
        _ => return Err(ApiError::from_code("usage.bad_action")),
    };
    let args = if flag == "-E" {
        vec!["-n", "/usr/bin/mdutil", "-E", &body.path]
    } else {
        vec!["-n", "/usr/bin/mdutil", "-i", flag, &body.path]
    };
    let (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &args, 15).await;
    audit::record(
        &state.paths,
        "spotlight_changed",
        &auth.username,
        &auth.client_id,
        &[("path", json!(body.path)), ("action", json!(body.action))],
    );
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}
