use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::paths::ServerHubPaths;
use crate::AppState;
use axum::body::Body;
use axum::extract::{Multipart, Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
pub struct ListQuery {
    path: Option<String>,
    root_id: Option<String>,
}

#[derive(Deserialize)]
pub struct PathBody {
    path: String,
    root_id: Option<String>,
}

#[derive(Deserialize)]
pub struct MkdirBody {
    path: String,
    name: String,
    root_id: Option<String>,
}

#[derive(Deserialize)]
pub struct RenameBody {
    path: String,
    new_name: String,
    root_id: Option<String>,
}

#[derive(Deserialize)]
pub struct OndemandBody {
    #[serde(default = "default_true")]
    enabled: bool,
}
fn default_true() -> bool {
    true
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/files", get(files_overview))
        .route("/api/files/list", get(files_list))
        .route("/api/files/mkdir", post(files_mkdir))
        .route("/api/files/delete", post(files_delete))
        .route("/api/files/rename", post(files_rename))
        .route("/api/files/download", get(files_download))
        .route("/api/files/upload", post(files_upload))
        .route("/api/files/filebrowser", get(fb_status))
        .route("/api/files/filebrowser/ensure", post(fb_ensure))
        .route("/api/files/filebrowser/stop", post(fb_stop))
        .route("/api/files/filebrowser/ondemand", post(fb_ondemand))
}

const PROTECTED_NAMES: &[&str] = &[
    ".session-secret",
    "service-credentials.json",
    "backup-credentials.json",
    "twofa.json",
    "api-keys.json",
    "notify-credentials.json",
    "wireguard-peers.json",
    "filebrowser.db",
    ".local-client-token",
    ".setup-token",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
];

fn default_roots(paths: &ServerHubPaths) -> Vec<(String, String, PathBuf)> {
    let mut roots = Vec::new();
    if let Some(home) = crate::paths::user_home() {
        let services = home.join("Services");
        if services.is_dir() {
            roots.push(("services".to_string(), "Services".to_string(), services));
        }
        roots.push(("home".to_string(), "Home".to_string(), home));
    }
    let _ = paths;
    if Path::new("/Volumes").is_dir() {
        roots.push(("volumes".to_string(), "Volumes".to_string(), PathBuf::from("/Volumes")));
    }
    roots
}

fn is_protected_path(paths: &ServerHubPaths, resolved: &Path) -> bool {
    let folded = resolved.to_string_lossy().to_ascii_lowercase();
    let mut protected_dirs = vec![
        paths.runtime_root.clone(),
        paths.state_root.clone(),
    ];
    if let Some(home) = crate::paths::user_home() {
        protected_dirs.extend([
            home.join(".ssh"),
            home.join(".aws"),
            home.join(".gnupg"),
            home.join(".kube"),
            home.join("Library").join("Keychains"),
            home.join("Services").join("private_integration"),
            home.join("Services").join("backups"),
            home.join("Services").join("teslamate").join("backups"),
        ]);
    }
    for dir in protected_dirs {
        let canon = std::fs::canonicalize(&dir).unwrap_or(dir);
        let d_fold = canon.to_string_lossy().to_ascii_lowercase();
        let d_trim = d_fold.trim_end_matches('/');
        if folded == d_trim || folded.starts_with(&format!("{d_trim}/")) {
            return true;
        }
    }
    if let Some(fname) = resolved.file_name().and_then(|s| s.to_str()) {
        let f_low = fname.to_ascii_lowercase();
        if PROTECTED_NAMES.iter().any(|p| *p == f_low) {
            return true;
        }
        if f_low.starts_with("services.yaml") || f_low.starts_with(".env") || f_low.starts_with(".private_") || f_low.ends_with(".env") {
            return true;
        }
    }
    false
}

fn resolve_safe(
    paths: &ServerHubPaths,
    raw_path: Option<&str>,
    root_id: Option<&str>,
) -> Result<(PathBuf, PathBuf), ApiError> {
    let roots = default_roots(paths);
    if roots.is_empty() {
        return Err(ApiError::from_code("files.no_roots"));
    }
    let root_entry = if let Some(rid) = root_id {
        roots.iter().find(|r| r.0 == rid).unwrap_or(&roots[0])
    } else {
        &roots[0]
    };
    let root_canon = std::fs::canonicalize(&root_entry.2).unwrap_or_else(|_| root_entry.2.clone());

    let candidate = match raw_path {
        Some(p) if !p.trim().is_empty() => {
            let p_trim = p.trim();
            if p_trim.contains('\0') {
                return Err(ApiError::from_code("files.forbidden"));
            }
            let pb = PathBuf::from(p_trim);
            if pb.is_absolute() {
                pb
            } else {
                root_canon.join(pb)
            }
        }
        _ => root_canon.clone(),
    };

    // Resolve either existing path or parent + leaf for create operations
    let resolved = if candidate.exists() {
        std::fs::canonicalize(&candidate).map_err(|_| ApiError::from_code("files.forbidden"))?
    } else {
        let parent = candidate.parent().ok_or_else(|| ApiError::from_code("files.forbidden"))?;
        let leaf = candidate.file_name().ok_or_else(|| ApiError::from_code("files.forbidden"))?;
        let p_canon = std::fs::canonicalize(parent).map_err(|_| ApiError::from_code("files.not_found"))?;
        p_canon.join(leaf)
    };

    // Must sit strictly inside one of the allowed roots (symlink/.. safe)
    let inside_any = roots.iter().any(|(_, _, r)| {
        let rc = std::fs::canonicalize(r).unwrap_or_else(|_| r.clone());
        resolved == rc || resolved.starts_with(&rc)
    });
    if !inside_any {
        return Err(ApiError::from_code("files.outside_root"));
    }
    if is_protected_path(paths, &resolved) {
        return Err(ApiError::from_code("files.protected_path"));
    }
    Ok((resolved, root_canon))
}

async fn fb_status_value(state: &AppState) -> Value {
    let (_, pgrep_out, _) = run_cmd_raw("/usr/bin/pgrep", &["-x", "filebrowser"], 3).await;
    let running = !pgrep_out.trim().is_empty();
    let host = state.config.host_ip();
    json!({
        "installed": crate::native::bins::filebrowser_bin().is_some(),
        "running": running,
        "port": 8125,
        "url": format!("http://{host}:8125"),
        "ondemand": state.config.settings().get("filebrowser_ondemand").and_then(|v| v.as_bool()).unwrap_or(true),
    })
}

async fn files_overview(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let roots: Vec<Value> = default_roots(&state.paths)
        .into_iter()
        .map(|(id, name, path)| json!({ "id": id, "name": name, "path": path.to_string_lossy() }))
        .collect();
    Ok(Json(json!({
        "roots": roots,
        "filebrowser": fb_status_value(&state).await,
        "builtin": true,
        "hint": "The built-in file manager only uses resources while this page is open; the full FileBrowser can be started and stopped on demand.",
    })))
}

async fn files_list(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (resolved, root) = resolve_safe(&state.paths, q.path.as_deref(), q.root_id.as_deref())?;
    if !resolved.exists() {
        return Err(ApiError::with_param("files.not_found", "path", resolved.to_string_lossy()));
    }
    if !resolved.is_dir() {
        return Err(ApiError::from_code("files.not_a_dir"));
    }
    let Ok(rd) = std::fs::read_dir(&resolved) else {
        return Err(ApiError::from_code("files.permission_denied"));
    };
    let mut items = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if is_protected_path(&state.paths, &p) {
            continue;
        }
        let Ok(meta) = ent.metadata() else { continue };
        let sym_meta = std::fs::symlink_metadata(&p).ok();
        let is_link = sym_meta
            .as_ref()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        #[cfg(unix)]
        let mode_str = {
            use std::os::unix::fs::PermissionsExt;
            format!("{:04o}", meta.permissions().mode() & 0o7777)
        };
        #[cfg(not(unix))]
        let mode_str = "0644".to_string();
        let name = ent.file_name().to_string_lossy().to_string();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        items.push(json!({
            "name": name,
            "path": p.to_string_lossy(),
            "is_dir": meta.is_dir(),
            "is_file": meta.is_file(),
            "is_link": is_link,
            "mode": mode_str,
            "size": meta.len(),
            "mtime": mtime,
        }));
    }
    items.sort_by(|a, b| {
        let da = a.get("is_dir").and_then(|v| v.as_bool()) == Some(true);
        let db = b.get("is_dir").and_then(|v| v.as_bool()) == Some(true);
        let na = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let nb = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
        db.cmp(&da).then_with(|| na.cmp(nb))
    });
    let root_id = default_roots(&state.paths)
        .into_iter()
        .find(|(_, _, r)| std::fs::canonicalize(r).unwrap_or_else(|_| r.clone()) == root)
        .map(|(id, _, _)| id)
        .or_else(|| q.root_id.clone())
        .unwrap_or_else(|| "root".to_string());
    let mut crumbs = Vec::new();
    if let Ok(rel) = resolved.strip_prefix(&root) {
        let mut acc = root.clone();
        for comp in rel.components() {
            let name = comp.as_os_str().to_string_lossy().to_string();
            acc = acc.join(comp);
            crumbs.push(json!({ "name": name, "path": acc.to_string_lossy() }));
        }
    }
    Ok(Json(json!({
        "path": resolved.to_string_lossy(),
        "root": root.to_string_lossy(),
        "root_id": root_id,
        "count": items.len(),
        "crumbs": crumbs,
        "items": items,
    })))
}

async fn files_mkdir(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<MkdirBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let clean_name = body.name.trim();
    if clean_name.is_empty() || clean_name.contains('/') || clean_name == "." || clean_name == ".." {
        return Err(ApiError::from_code("files.bad_name"));
    }
    let (parent, _) = resolve_safe(&state.paths, Some(&body.path), body.root_id.as_deref())?;
    let target = parent.join(clean_name);
    if is_protected_path(&state.paths, &target) {
        return Err(ApiError::from_code("files.protected_path"));
    }
    std::fs::create_dir(&target).map_err(|e| ApiError::with_detail("files.operation_failed", e.to_string()))?;
    audit::record(
        &state.paths,
        "files_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("mkdir")), ("path", json!(target.to_string_lossy()))],
    );
    Ok(Json(json!({ "ok": true, "path": target.to_string_lossy() })))
}

async fn files_delete(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<PathBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (target, root) = resolve_safe(&state.paths, Some(&body.path), body.root_id.as_deref())?;
    if target == root {
        return Err(ApiError::from_code("files.protected_path"));
    }
    let res = if target.is_dir() {
        std::fs::remove_dir_all(&target)
    } else {
        std::fs::remove_file(&target)
    };
    res.map_err(|e| ApiError::with_detail("files.operation_failed", e.to_string()))?;
    audit::record(
        &state.paths,
        "files_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("delete")), ("path", json!(body.path))],
    );
    Ok(Json(json!({ "ok": true })))
}

async fn files_rename(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RenameBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let clean_name = body.new_name.trim();
    if clean_name.is_empty() || clean_name.contains('/') || clean_name == "." || clean_name == ".." {
        return Err(ApiError::from_code("files.bad_name"));
    }
    let (target, root) = resolve_safe(&state.paths, Some(&body.path), body.root_id.as_deref())?;
    if target == root {
        return Err(ApiError::from_code("files.protected_path"));
    }
    let Some(parent) = target.parent() else {
        return Err(ApiError::from_code("files.forbidden"));
    };
    let dest = parent.join(clean_name);
    if is_protected_path(&state.paths, &dest) {
        return Err(ApiError::from_code("files.protected_path"));
    }
    std::fs::rename(&target, &dest).map_err(|e| ApiError::with_detail("files.operation_failed", e.to_string()))?;
    audit::record(
        &state.paths,
        "files_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("rename")), ("path", json!(body.path)), ("new_name", json!(clean_name))],
    );
    Ok(Json(json!({ "ok": true, "path": dest.to_string_lossy() })))
}

async fn files_download(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<ListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (target, _) = resolve_safe(&state.paths, q.path.as_deref(), q.root_id.as_deref())?;
    if !target.is_file() {
        return Err(ApiError::from_code("files.not_found"));
    }
    let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("download.bin").to_string();
    let bytes = tokio::fs::read(&target)
        .await
        .map_err(|e| ApiError::with_detail("files.operation_failed", e.to_string()))?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{fname}\"")),
        ],
        Body::from(bytes),
    ))
}

async fn files_upload(
    State(state): State<AppState>,
    auth: AuthContext,
    mut multipart: Multipart,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mut dir_path: Option<String> = None;
    let mut root_id: Option<String> = None;
    let mut file_name: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name() {
            Some("path") => dir_path = field.text().await.ok(),
            Some("root_id") => root_id = field.text().await.ok(),
            Some("file") => {
                file_name = field.file_name().map(str::to_string);
                let data = field
                    .bytes()
                    .await
                    .map_err(|_| ApiError::from_code("files.bad_upload_form"))?;
                if data.len() > 256 * 1024 * 1024 {
                    return Err(ApiError::from_code("files.upload_too_large"));
                }
                file_bytes = Some(data.to_vec());
            }
            _ => {}
        }
    }
    let raw_dir = dir_path.ok_or_else(|| ApiError::from_code("files.bad_upload_form"))?;
    let fname = file_name
        .as_deref()
        .map(|s| Path::new(s).file_name().and_then(|n| n.to_str()).unwrap_or("upload.bin"))
        .unwrap_or("upload.bin");
    let data = file_bytes.ok_or_else(|| ApiError::from_code("files.bad_upload_form"))?;
    let (dir, _) = resolve_safe(&state.paths, Some(&raw_dir), root_id.as_deref())?;
    let dest = dir.join(fname);
    if is_protected_path(&state.paths, &dest) {
        return Err(ApiError::from_code("files.protected_path"));
    }
    tokio::fs::write(&dest, &data)
        .await
        .map_err(|e| ApiError::with_detail("files.operation_failed", e.to_string()))?;
    audit::record(
        &state.paths,
        "files_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("upload")), ("path", json!(dest.to_string_lossy()))],
    );
    Ok(Json(json!({ "ok": true, "path": dest.to_string_lossy(), "size": data.len() })))
}

async fn fb_status(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(fb_status_value(&state).await))
}

async fn fb_ensure(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let brew = crate::native::bins::brew_bin().unwrap_or_else(|| "brew".to_string());
    let (rc, out, err) = run_cmd_raw(&brew, &["services", "start", "filebrowser"], 10).await;
    let st = fb_status_value(&state).await;
    let mut flat = st.as_object().cloned().unwrap_or_default();
    flat.insert("ok".to_string(), json!(rc == 0));
    flat.insert("started".to_string(), json!(rc == 0));
    flat.insert("message".to_string(), json!(format!("{out}{err}").trim()));
    flat.insert("filebrowser".to_string(), st);
    Ok(Json(Value::Object(flat)))
}

async fn fb_stop(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let brew = crate::native::bins::brew_bin().unwrap_or_else(|| "brew".to_string());
    let (rc, out, err) = run_cmd_raw(&brew, &["services", "stop", "filebrowser"], 10).await;
    let st = fb_status_value(&state).await;
    let mut flat = st.as_object().cloned().unwrap_or_default();
    flat.insert("ok".to_string(), json!(rc == 0));
    flat.insert("message".to_string(), json!(format!("{out}{err}").trim()));
    flat.insert("filebrowser".to_string(), st);
    Ok(Json(Value::Object(flat)))
}

async fn fb_ondemand(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<OndemandBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let en = body.enabled;
    let _ = state.config.mutate(move |doc| {
        let settings = doc
            .as_object_mut()
            .expect("root")
            .entry("settings")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("settings");
        settings.insert("filebrowser_ondemand".to_string(), json!(en));
        Ok(())
    });
    Ok(Json(json!({ "ok": true, "enabled": body.enabled })))
}
