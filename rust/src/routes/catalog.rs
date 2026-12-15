use crate::audit;
use crate::auth::AuthContext;
use crate::config::valid_service_id;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped, run_cmd_raw};
use crate::native::launchd::redact_secrets;
use crate::probe::validate_probe_url;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct IdQuery {
    id: String,
    #[serde(default = "default_lines")]
    lines: usize,
}
fn default_lines() -> usize {
    200
}

#[derive(Deserialize)]
pub struct IdOnlyQuery {
    id: String,
}

#[derive(Deserialize)]
pub struct RemoteSourceBody {
    #[serde(default)]
    url: String,
}

#[derive(Deserialize)]
pub struct RemoteRestoreBody {
    id: String,
}

#[derive(Deserialize)]
pub struct InstallBody {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    #[allow(dead_code)]
    variables: Map<String, Value>,
}

#[derive(Deserialize)]
pub struct UninstallBody {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    remove_data: bool,
}

#[derive(Deserialize)]
pub struct CredentialSaveBody {
    service_id: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    apply_to_service: bool,
}

#[derive(Deserialize)]
pub struct ManagedActionBody {
    id: String,
    action: String,
    #[serde(default)]
    #[allow(dead_code)]
    remove_data: bool,
}

#[derive(Deserialize)]
pub struct AutostartBody {
    id: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    policy: Option<String>,
}

#[derive(Deserialize)]
pub struct DockerPolicyBody {
    name: String,
    #[serde(default = "default_policy")]
    policy: String,
}
fn default_policy() -> String {
    "unless-stopped".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/catalog", get(list_catalog))
        .route("/api/catalog/templates", get(list_templates_only))
        .route(
            "/api/catalog/remote",
            get(catalog_remote_status).put(catalog_remote_configure),
        )
        .route("/api/catalog/remote/check", post(catalog_remote_check))
        .route("/api/catalog/remote/restore", post(catalog_remote_restore))
        .route("/api/catalog/{template_id}/install", post(install_template))
        .route("/api/catalog/{template_id}/uninstall", post(uninstall_template))
        .route("/api/apps/managed", get(apps_managed))
        .route("/api/apps/managed/detail", get(apps_managed_detail))
        .route(
            "/api/apps/credentials",
            get(app_credential)
                .post(save_app_credential)
                .delete(delete_app_credential),
        )
        .route("/api/apps/managed/logs", get(apps_managed_logs))
        .route("/api/apps/managed/action", post(apps_managed_action))
        .route(
            "/api/apps/autostart",
            get(apps_autostart_list).post(apps_autostart_set),
        )
        .route(
            "/api/apps/autostart/docker-policy",
            post(apps_autostart_docker_policy),
        )
        .route("/api/apps/autostart/run-now", post(apps_autostart_run_now))
}

fn builtin_templates() -> Vec<Value> {
    vec![
        json!({ "id": "portainer", "name": "Portainer", "category": "admin", "desc": "Container management UI", "description": "Container management UI" }),
        json!({ "id": "uptime-kuma", "name": "Uptime Kuma", "category": "monitoring", "desc": "Self-hosted status monitoring", "description": "Self-hosted status monitoring" }),
        json!({ "id": "vaultwarden", "name": "Vaultwarden", "category": "security", "desc": "Bitwarden-compatible password server", "description": "Bitwarden-compatible password server" }),
        json!({ "id": "homepage", "name": "Homepage", "category": "dashboard", "desc": "Application dashboard", "description": "Application dashboard" }),
    ]
}

async fn list_catalog(_auth: AuthContext) -> Json<Value> {
    let tpls = builtin_templates();
    let cats = vec![
        json!({ "id": "admin", "label": "Admin" }),
        json!({ "id": "monitoring", "label": "Monitoring" }),
        json!({ "id": "security", "label": "Security" }),
        json!({ "id": "dashboard", "label": "Dashboard" }),
        json!({ "id": "media", "label": "Media" }),
        json!({ "id": "storage", "label": "Storage" }),
    ];
    let total = tpls.len();
    Json(json!({
        "templates": tpls,
        "categories": cats,
        "total": total,
        "installed": 0,
        "native_count": 0,
        "docker_count": total,
        "counts": { "total": total, "installed": 0, "native": 0, "docker": total },
    }))
}

async fn list_templates_only(_auth: AuthContext) -> Json<Value> {
    Json(json!({ "templates": builtin_templates() }))
}

async fn catalog_remote_status(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let url = state
        .config
        .settings()
        .get("catalog_remote")
        .and_then(|v| v.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(Json(json!({
        "url": url,
        "configured": !url.is_empty(),
        "overrides": [],
        "items": [],
        "last_check": Value::Null,
        "last_result": Value::Null,
    })))
}

async fn catalog_remote_configure(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RemoteSourceBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("catalog_remote.admin_required")?;
    let u = body.url.trim().to_string();
    if !u.is_empty() && validate_probe_url(&u).is_err() {
        return Err(ApiError::from_code("catalog_remote.bad_url"));
    }
    let u_clone = u.clone();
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
            settings.insert("catalog_remote".to_string(), json!({ "url": u_clone }));
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    audit::record(&state.paths, "catalog_remote_changed", &auth.username, &auth.client_id, &[("url", json!(u))]);
    Ok(Json(json!({ "ok": true, "url": u })))
}

async fn catalog_remote_check(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("catalog_remote.admin_required")?;
    let url = state
        .config
        .settings()
        .get("catalog_remote")
        .and_then(|v| v.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if url.is_empty() {
        return Ok(Json(json!({ "ok": false, "message": "Remote catalog not configured" })));
    }
    let ok = state
        .http_client
        .get(&url)
        .timeout(std::time::Duration::from_secs(6))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false);
    Ok(Json(json!({
        "ok": ok,
        "updated": 0,
        "added": 0,
        "unchanged": 0,
        "rejected": 0,
    })))
}

async fn catalog_remote_restore(auth: AuthContext, Json(body): Json<RemoteRestoreBody>) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("catalog_remote.admin_required")?;
    Ok(Json(json!({ "ok": true, "id": body.id })))
}

async fn install_template(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
    Json(body): Json<InstallBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !body.confirm {
        return Err(ApiError::from_code("catalog.confirm_required"));
    }
    audit::record(&state.paths, "catalog_install", &auth.username, &auth.client_id, &[("template", json!(template_id))]);
    Ok(Json(json!({
        "ok": false,
        "template_id": template_id,
        "message": "Compose runtime required for template installation"
    })))
}

async fn uninstall_template(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(template_id): Path<String>,
    Json(body): Json<UninstallBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !body.confirm {
        return Err(ApiError::from_code("catalog.confirm_required"));
    }
    let _ = body.remove_data;
    audit::record(&state.paths, "catalog_uninstall", &auth.username, &auth.client_id, &[("template", json!(template_id))]);
    Ok(Json(json!({ "ok": true, "template_id": template_id })))
}

async fn apps_managed(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<ForceQuery>,
) -> Json<Value> {
    let st = state.workloads.full_status(q.force).await;
    let mut items = Vec::new();
    let mut native = 0usize;
    let mut docker = 0usize;
    let mut launchd = 0usize;
    let mut vm = 0usize;
    let mut running = 0usize;
    if let Some(groups) = st.get("groups").and_then(|v| v.as_array()) {
        for g in groups {
            if let Some(svcs) = g.get("services").and_then(|v| v.as_array()) {
                for s in svcs {
                    let kind = s.get("kind").and_then(|v| v.as_str()).unwrap_or("launchd");
                    let state_s = s.get("state").and_then(|v| v.as_str()).unwrap_or("stopped");
                    match kind {
                        "native" | "brew" | "script" => native += 1,
                        "docker" | "container" | "apple_container" => docker += 1,
                        "vm" => vm += 1,
                        _ => launchd += 1,
                    }
                    if state_s == "ok" {
                        running += 1;
                    }
                    let sid = s.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or(sid);
                    let detail = s.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                    let port = s.get("port").and_then(|v| v.as_u64());
                    let actions: Vec<&str> = if state_s == "ok" {
                        vec!["stop", "restart"]
                    } else {
                        vec!["start"]
                    };
                    items.push(json!({
                        "id": sid,
                        "name": name,
                        "kind": kind,
                        "source_id": sid,
                        "state": state_s,
                        "status_text": detail,
                        "autostart": false,
                        "autostart_id": sid,
                        "ports_summary": port.map(|p| format!(":{p}")).unwrap_or_default(),
                        "path": Value::Null,
                        "package": Value::Null,
                        "backend": kind,
                        "actions": actions,
                    }));
                }
            }
        }
    }
    let total = items.len();
    Json(json!({
        "items": items,
        "counts": {
            "total": total,
            "native": native,
            "docker": docker,
            "launchd": launchd,
            "vm": vm,
            "running": running,
        },
        "host_ip": state.config.host_ip(),
        "apps": items,
        "count": total,
    }))
}

async fn apps_managed_detail(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<IdOnlyQuery>,
) -> Result<Json<Value>, ApiError> {
    let Some(svc) = state.workloads.find_service(&q.id, false).await else {
        return Err(ApiError::with_param("services.not_found", "id", q.id));
    };
    Ok(Json(svc))
}

fn load_creds(state: &AppState) -> Map<String, Value> {
    read_json_capped(&state.paths.service_credentials_file(), 256 * 1024)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save_creds(state: &AppState, map: &Map<String, Value>) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec_pretty(&Value::Object(map.clone()))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    atomic_write_secret(&state.paths.service_credentials_file(), &bytes)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))
}

fn sanitize_credential(rec: Option<&Value>, id: &str) -> Value {
    let Some(obj) = rec.and_then(|v| v.as_object()) else {
        return json!({
            "service_id": id,
            "has_password": false,
            "can_apply": false,
            "username": "",
            "url": "",
            "notes": "",
            "display_name": "",
        });
    };
    let has_pw = obj
        .get("password")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    json!({
        "service_id": id,
        "display_name": obj.get("display_name").and_then(|v| v.as_str()).unwrap_or(""),
        "username": obj.get("username").and_then(|v| v.as_str()).unwrap_or(""),
        "url": obj.get("url").and_then(|v| v.as_str()).unwrap_or(""),
        "notes": obj.get("notes").and_then(|v| v.as_str()).unwrap_or(""),
        "updated_at": obj.get("updated_at").cloned().unwrap_or(Value::Null),
        "has_password": has_pw,
        "can_apply": false,
    })
}

async fn app_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<IdOnlyQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("catalog.browser_session_required")?;
    let creds = load_creds(&state);
    let safe = sanitize_credential(creds.get(&q.id), &q.id);
    Ok(Json(safe))
}

async fn save_app_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<CredentialSaveBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("catalog.browser_session_required")?;
    if !valid_service_id(&body.service_id) {
        return Err(ApiError::with_param("services.not_found", "id", body.service_id));
    }
    let mut creds = load_creds(&state);
    let entry = json!({
        "service_id": body.service_id,
        "display_name": body.display_name.unwrap_or_default(),
        "username": body.username.unwrap_or_default(),
        "password": body.password.unwrap_or_default(),
        "url": body.url.unwrap_or_default(),
        "notes": body.notes.unwrap_or_default(),
        "updated_at": chrono::Utc::now().timestamp(),
    });
    creds.insert(body.service_id.clone(), entry.clone());
    save_creds(&state, &creds)?;
    audit::record(&state.paths, "credential_saved", &auth.username, &auth.client_id, &[("service", json!(body.service_id))]);
    Ok(Json(json!({
        "ok": true,
        "credential": sanitize_credential(Some(&entry), &body.service_id),
    })))
}

async fn delete_app_credential(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<IdOnlyQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("catalog.browser_session_required")?;
    let mut creds = load_creds(&state);
    creds.remove(&q.id);
    save_creds(&state, &creds)?;
    audit::record(&state.paths, "credential_deleted", &auth.username, &auth.client_id, &[("service", json!(q.id))]);
    Ok(Json(json!({ "ok": true })))
}

async fn apps_managed_logs(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<IdQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let text = state.workloads.service_logs(&q.id, q.lines.clamp(10, 2000)).await?;
    let cleaned = redact_secrets(&text);
    Ok(Json(json!({ "id": q.id, "log": cleaned, "logs": cleaned })))
}

async fn apps_managed_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ManagedActionBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let out = state.workloads.do_action(&body.id, &body.action).await?;
    audit::record(&state.paths, "service_action", &auth.username, &auth.client_id, &[("target", json!(body.id)), ("action", json!(body.action))]);
    Ok(Json(json!({ "ok": true, "message": out })))
}

async fn apps_autostart_list(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<ForceQuery>,
) -> Json<Value> {
    let jobs = state.workloads.launchd.list_jobs(q.force).await;
    let mut enabled_cnt = 0usize;
    let items: Vec<Value> = jobs
        .values()
        .map(|j| {
            if j.run_at_load {
                enabled_cnt += 1;
            }
            json!({
                "id": j.label,
                "name": j.label,
                "kind": "launchd",
                "autostart": j.run_at_load,
                "enabled": j.run_at_load,
                "running": j.running,
                "plist": j.plist_path,
            })
        })
        .collect();
    let total = items.len();
    Json(json!({
        "items": items,
        "count": total,
        "counts": { "total": total, "enabled": enabled_cnt, "disabled": total.saturating_sub(enabled_cnt) },
        "groups": ["launchd"],
    }))
}

async fn apps_autostart_set(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<AutostartBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_service_id(&body.id) {
        return Err(ApiError::with_param("services.not_found", "id", body.id));
    }
    let id = body.id.clone();
    let en = body.enabled;
    let pol = body.policy.clone();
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
            let auto = settings
                .entry("autostart")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("autostart");
            auto.insert(id, json!({ "enabled": en, "policy": pol }));
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    audit::record(&state.paths, "autostart_changed", &auth.username, &auth.client_id, &[("id", json!(body.id))]);
    Ok(Json(json!({ "ok": true })))
}

async fn apps_autostart_docker_policy(
    auth: AuthContext,
    Json(body): Json<DockerPolicyBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let bin = "/opt/homebrew/bin/docker";
    if !std::path::Path::new(bin).is_file() {
        return Err(ApiError::from_code("docker.unavailable"));
    }
    let (rc, out, err) = run_cmd_raw(bin, &["update", "--restart", &body.policy, &body.name], 15).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

async fn apps_autostart_run_now(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    state.workloads.invalidate();
    let _ = state.workloads.full_status(true).await;
    Ok(Json(json!({ "ok": true })))
}
