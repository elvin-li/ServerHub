use crate::audit;
use crate::auth::{AuthContext, AuthKind};
use crate::config::valid_service_id;
use crate::error::ApiError;
use crate::native::launchd::redact_secrets;
use crate::probe::execute_probe_action;
use crate::routes::status::filter_status_for_member;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::convert::Infallible;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Duration;
use tokio_stream::Stream;

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_lines")]
    lines: usize,
}

fn default_lines() -> usize {
    150
}

#[derive(Deserialize)]
pub struct HideBody {
    #[serde(default = "default_true")]
    hide: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct ScriptBody {
    id: Option<String>,
    name: Option<String>,
    group: Option<String>,
    url: Option<String>,
    ports: Option<Vec<u16>>,
    start: Option<String>,
    stop: Option<String>,
    remember: Option<bool>,
    signature: Option<Value>,
    control_via: Option<String>,
    formula: Option<String>,
}

#[derive(Deserialize)]
pub struct BulkActionBody {
    #[serde(default)]
    ids: Vec<String>,
    action: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/services", get(services_list))
        .route("/api/services/bulk-action", post(services_bulk_action))
        .route(
            "/api/services/signatures",
            get(services_list_signatures).put(services_upsert_signature),
        )
        .route(
            "/api/services/signatures/{slug}",
            delete(services_delete_signature),
        )
        .route(
            "/api/services/group-rules",
            get(services_list_group_rules).put(services_save_group_rules),
        )
        .route(
            "/api/services/group-rules/{rule_id}",
            delete(services_delete_group_rule),
        )
        .route("/api/services/{sid}/detail", get(services_detail))
        .route("/api/services/{sid}/logs", get(services_logs))
        .route("/api/services/{sid}/logs/stream", get(services_logs_stream))
        .route("/api/services/{sid}/override", put(services_override))
        .route("/api/services/{sid}/hide", post(services_hide))
        .route("/api/services/{sid}/adopt", post(services_adopt))
        .route(
            "/api/services/{sid}/script",
            put(services_update_script).delete(services_delete_script),
        )
        .route(
            "/api/services/{sid}/uninstall/preview",
            get(services_uninstall_preview),
        )
        .route("/api/services/{sid}/uninstall", post(services_uninstall))
        .route("/api/services/{sid}/probe-action", post(services_probe_action))
}

async fn services_list(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<ForceQuery>,
) -> Json<Value> {
    let mut st = state.workloads.full_status(q.force && auth.is_admin).await;
    if !auth.is_admin {
        filter_status_for_member(&mut st, &auth.allowed_resources);
    }
    Json(st)
}

async fn services_detail(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin && !auth.allowed_resources.iter().any(|r| r == &sid) {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some(mut svc) = state.workloads.find_service(&sid, true).await else {
        return Err(ApiError::with_param("services.not_found", "id", sid));
    };
    let ov = state.workloads.config.overrides_map().get(&sid).cloned().unwrap_or(json!({}));
    let is_auto = svc.get("auto").and_then(|v| v.as_bool()).unwrap_or(false);
    let kind = svc.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let plist_meta = if kind == "launchd" {
        find_agent_plist(&state, &sid).ok().map(|(_, p)| {
            let (prog, wd) = inspect_agent_plist(&p);
            (p.to_string_lossy().to_string(), prog, wd)
        })
    } else {
        None
    };
    if let Some(m) = svc.as_object_mut() {
        if let Some((plist_path, prog, wd)) = plist_meta {
            m.entry("plist").or_insert_with(|| json!(plist_path));
            if !prog.is_empty() {
                m.entry("program").or_insert_with(|| json!(prog));
            }
            if !wd.is_empty() {
                m.entry("workdir").or_insert_with(|| json!(wd));
            }
        }
        m.insert("override".to_string(), ov);
        m.insert("can_adopt".to_string(), json!(auth.is_admin && is_auto));
        m.insert("can_edit_script".to_string(), json!(auth.is_admin && kind == "script"));
        m.insert("can_logs".to_string(), json!(auth.is_admin));
        m.insert("can_hide".to_string(), json!(auth.is_admin));
        m.insert("can_edit".to_string(), json!(auth.is_admin));
    }
    Ok(Json(svc))
}

async fn services_logs(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
    Query(q): Query<LogsQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let text = state
        .workloads
        .service_logs(&sid, q.lines.clamp(10, 2000))
        .await?;
    let paths = state.workloads.resolve_log_paths(&sid).await;
    let source = paths
        .iter()
        .find(|p| p.is_file())
        .or_else(|| paths.first())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(Json(json!({ "id": sid, "log": &text, "logs": text, "source": source })))
}

async fn services_logs_stream(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let paths = state.workloads.resolve_log_paths(&sid).await;
    let initial = state.workloads.service_logs(&sid, 120).await.unwrap_or_default();

    let stream = async_stream_tail(paths, initial);
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("keepalive")))
}

fn async_stream_tail(
    paths: Vec<std::path::PathBuf>,
    initial: String,
) -> impl Stream<Item = Result<Event, Infallible>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    tokio::spawn(async move {
        if !initial.is_empty() {
            for line in initial.lines() {
                if tx.send(Ok(Event::default().data(line))).await.is_err() {
                    return;
                }
            }
        }
        let mut offsets: Vec<u64> = paths
            .iter()
            .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .collect();
        let mut tick = tokio::time::interval(Duration::from_millis(800));
        loop {
            tick.tick().await;
            if tx.is_closed() {
                break;
            }
            for (idx, p) in paths.iter().enumerate() {
                let Ok(meta) = std::fs::metadata(p) else {
                    continue;
                };
                let cur_len = meta.len();
                let prev = offsets[idx];
                if cur_len < prev {
                    offsets[idx] = 0;
                }
                if cur_len > offsets[idx] {
                    if let Ok(mut fh) = File::open(p) {
                        if fh.seek(SeekFrom::Start(offsets[idx])).is_ok() {
                            let to_read = (cur_len - offsets[idx]).min(64 * 1024) as usize;
                            let mut buf = vec![0u8; to_read];
                            if let Ok(n) = fh.read(&mut buf) {
                                offsets[idx] += n as u64;
                                let chunk = redact_secrets(&String::from_utf8_lossy(&buf[..n]));
                                for line in chunk.lines() {
                                    if tx.send(Ok(Event::default().data(line))).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

async fn services_probe_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some(probe_cfg) = state.workloads.find_probe_config(&sid) else {
        return Err(ApiError::with_detail(
            "services.probe_action_failed",
            format!("no probe configured for {sid}"),
        ));
    };
    let resp = execute_probe_action(&state.http_client, &probe_cfg, body).await?;
    state.workloads.invalidate();
    audit::record(
        &state.paths,
        "service_probe_action",
        &auth.username,
        &auth.client_id,
        &[("target", json!(sid)), ("ok", json!(true))],
    );
    Ok(Json(json!({ "ok": true, "result": resp })))
}

async fn services_override(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin || auth.kind == AuthKind::LocalClient {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_service_id(&sid) {
        return Err(ApiError::with_param("services.not_found", "id", sid));
    }
    let Some(patch) = body.as_object().cloned() else {
        return Err(ApiError::from_code("bad_request"));
    };
    let sid_owned = sid.clone();
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let ovs = root
                .entry("overrides")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("overrides");
            let entry = ovs
                .entry(sid_owned.clone())
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("entry");
            for key in ["name", "group", "url", "port", "hide"] {
                if let Some(val) = patch.get(key) {
                    if val.is_null() {
                        entry.remove(key);
                    } else {
                        entry.insert(key.to_string(), val.clone());
                    }
                }
            }
            if entry.is_empty() {
                ovs.remove(&sid_owned);
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    state.workloads.invalidate();
    let ov_now = state
        .config
        .overrides_map()
        .get(&sid)
        .cloned()
        .unwrap_or_else(|| json!({}));
    Ok(Json(json!({ "ok": true, "override": ov_now })))
}

async fn services_hide(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
    Json(body): Json<HideBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let sid_owned = sid.clone();
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let ovs = root
                .entry("overrides")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("overrides");
            let entry = ovs
                .entry(sid_owned)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("entry");
            entry.insert("hide".to_string(), Value::Bool(body.hide));
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    state.workloads.invalidate();
    Ok(Json(json!({ "ok": true, "hide": body.hide })))
}

async fn services_adopt(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
    Json(body): Json<ScriptBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin || auth.kind == AuthKind::LocalClient {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_service_id(&sid) {
        return Err(ApiError::with_param("services.not_found", "id", sid));
    }
    let eff_id = body
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && valid_service_id(s))
        .unwrap_or(&sid)
        .to_string();
    let eff_clone = eff_id.clone();
    let entry_clone = std::sync::Arc::new(std::sync::Mutex::new(Value::Null));
    let entry_ref = std::sync::Arc::clone(&entry_clone);
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let scripts = root
                .entry("scripts")
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .expect("scripts");
            let mut m = Map::new();
            m.insert("id".to_string(), Value::String(eff_clone.clone()));
            m.insert(
                "name".to_string(),
                Value::String(body.name.unwrap_or_else(|| eff_clone.clone())),
            );
            m.insert(
                "group".to_string(),
                Value::String(body.group.unwrap_or_else(|| "应用".to_string())),
            );
            if let Some(u) = body.url {
                m.insert("url".to_string(), Value::String(u));
            }
            if let Some(p) = body.ports {
                m.insert("ports".to_string(), json!(p));
            }
            if let Some(s) = body.start {
                m.insert("start".to_string(), Value::String(s));
            }
            if let Some(st) = body.stop {
                m.insert("stop".to_string(), Value::String(st));
            }
            if let Some(cv) = body.control_via {
                m.insert("control_via".to_string(), Value::String(cv));
            }
            if let Some(fm) = body.formula {
                m.insert("formula".to_string(), Value::String(fm));
            }
            let obj = Value::Object(m);
            *entry_ref.lock().unwrap() = obj.clone();
            scripts.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(&eff_clone));
            scripts.push(obj);
            if body.remember == Some(true) {
                if let Some(sig) = body.signature {
                    if let Some(slug) = sig.get("slug").and_then(|v| v.as_str()).map(str::to_string) {
                        let sigs = root
                            .entry("service_signatures")
                            .or_insert_with(|| Value::Array(Vec::new()))
                            .as_array_mut()
                            .expect("service_signatures");
                        sigs.retain(|r| r.get("slug").and_then(|v| v.as_str()) != Some(&slug));
                        sigs.push(sig);
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    state.workloads.invalidate();
    let entry_val = entry_clone.lock().unwrap().clone();
    Ok(Json(json!({ "ok": true, "id": eff_id, "entry": entry_val })))
}

async fn services_update_script(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
    Json(body): Json<ScriptBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let sid_owned = sid.clone();
    let updated = state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let Some(scripts) = root.get_mut("scripts").and_then(|v| v.as_array_mut()) else {
                return Ok(false);
            };
            for row in scripts.iter_mut() {
                if row.get("id").and_then(|v| v.as_str()) == Some(&sid_owned) {
                    if let Some(m) = row.as_object_mut() {
                        if let Some(n) = body.name {
                            m.insert("name".to_string(), Value::String(n));
                        }
                        if let Some(g) = body.group {
                            m.insert("group".to_string(), Value::String(g));
                        }
                        if let Some(u) = body.url {
                            m.insert("url".to_string(), Value::String(u));
                        }
                        if let Some(p) = body.ports {
                            m.insert("ports".to_string(), json!(p));
                        }
                        if let Some(s) = body.start {
                            m.insert("start".to_string(), Value::String(s));
                        }
                        if let Some(st) = body.stop {
                            m.insert("stop".to_string(), Value::String(st));
                        }
                    }
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    if !updated {
        return Err(ApiError::with_param("services.script_not_found", "id", sid));
    }
    state.workloads.invalidate();
    Ok(Json(json!({ "ok": true })))
}

async fn services_delete_script(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let sid_owned = sid.clone();
    state
        .config
        .mutate(move |doc| {
            if let Some(scripts) = doc.get_mut("scripts").and_then(|v| v.as_array_mut()) {
                scripts.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(&sid_owned));
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    state.workloads.invalidate();
    Ok(Json(json!({ "ok": true })))
}

async fn services_bulk_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<BulkActionBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mut results = Vec::new();
    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    for id in &body.ids {
        match state.workloads.do_action(id, &body.action).await {
            Ok(msg) => {
                ok_count += 1;
                results.push(json!({ "id": id, "ok": true, "message": msg }));
            }
            Err(e) => {
                fail_count += 1;
                results.push(json!({ "id": id, "ok": false, "message": e.message }));
            }
        }
    }
    audit::record(
        &state.paths,
        "service_bulk_action",
        &auth.username,
        &auth.client_id,
        &[("action", json!(body.action)), ("targets", json!(body.ids.join(",")))],
    );
    Ok(Json(json!({
        "ok": fail_count == 0,
        "results": results,
        "ok_count": ok_count,
        "fail_count": fail_count,
    })))
}

async fn services_list_signatures(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let doc = state.config.load();
    let custom = doc
        .get("service_signatures")
        .or_else(|| doc.get("signatures"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    Ok(Json(json!({
        "service_signatures": custom,
        "signatures": custom,
        "builtin_count": 38,
    })))
}

async fn services_upsert_signature(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some(slug) = body.get("slug").and_then(|v| v.as_str()).map(str::to_string) else {
        return Err(ApiError::with_detail("services.signature_not_found", "slug required"));
    };
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let sigs = root
                .entry("service_signatures")
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .expect("service_signatures");
            sigs.retain(|r| r.get("slug").and_then(|v| v.as_str()) != Some(&slug));
            sigs.push(body);
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

async fn services_delete_signature(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    state
        .config
        .mutate(move |doc| {
            for key in ["service_signatures", "signatures"] {
                if let Some(sigs) = doc.get_mut(key).and_then(|v| v.as_array_mut()) {
                    sigs.retain(|r| r.get("slug").and_then(|v| v.as_str()) != Some(&slug));
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

async fn services_list_group_rules(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let doc = state.config.load();
    let rules = doc
        .get("group_rules")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    let mut m = r.as_object().cloned().unwrap_or_default();
                    m.entry("source").or_insert_with(|| json!("custom"));
                    Value::Object(m)
                })
                .collect::<Vec<Value>>()
        })
        .unwrap_or_default();
    Ok(Json(json!({ "rules": rules })))
}

async fn services_save_group_rules(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            if let Some(arr) = body.get("rules").and_then(|v| v.as_array()) {
                root.insert("group_rules".to_string(), Value::Array(arr.clone()));
            } else if body.is_object() {
                let mut rule = body.as_object().cloned().unwrap_or_default();
                let rid = rule
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("rule-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
                rule.insert("id".to_string(), json!(rid));
                rule.entry("source").or_insert_with(|| json!("custom"));
                let rules = root
                    .entry("group_rules")
                    .or_insert_with(|| Value::Array(Vec::new()))
                    .as_array_mut()
                    .expect("group_rules");
                rules.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(&rid));
                rules.push(Value::Object(rule));
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    state.workloads.invalidate();
    let saved = state
        .config
        .load()
        .get("group_rules")
        .cloned()
        .unwrap_or_else(|| json!([]));
    Ok(Json(json!({ "ok": true, "rules": saved })))
}

async fn services_delete_group_rule(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(rule_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    state
        .config
        .mutate(move |doc| {
            if let Some(rules) = doc.get_mut("group_rules").and_then(|v| v.as_array_mut()) {
                rules.retain(|r| r.get("id").and_then(|v| v.as_str()) != Some(&rule_id));
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    state.workloads.invalidate();
    Ok(Json(json!({ "ok": true })))
}

const PROTECTED_AGENT_LABELS: &[&str] = &[
    "local.serverhub.panel",
    "local.serverhub.menubar",
    "local.serverhub.launcher",
    "local.serverhub",
    "local.serverhub-launcher",
    "local.serverhub-menubar",
    "com.elvin.serverhub",
    "com.elvin.serverhub-launcher",
    "com.elvin.serverhub-menubar",
    "local.cloudflared-tunnel",
];

#[derive(Deserialize, Default)]
struct UninstallBody {
    #[serde(default)]
    remove_data: bool,
}

fn find_agent_plist(state: &AppState, sid: &str) -> Result<(String, std::path::PathBuf), ApiError> {
    if !valid_service_id(sid) || sid.contains('/') {
        return Err(ApiError::with_param("services.not_found", "id", sid));
    }
    if PROTECTED_AGENT_LABELS.contains(&sid) {
        return Err(ApiError::from_code("services.uninstall_protected"));
    }
    let plist_path = state.paths.agents_dir.join(format!("{sid}.plist"));
    if !plist_path.is_file() {
        return Err(ApiError::with_param("services.not_found", "id", sid));
    }
    Ok((sid.to_string(), plist_path))
}

fn inspect_agent_plist(plist_path: &std::path::Path) -> (String, String) {
    let Ok(val) = plist::Value::from_file(plist_path) else {
        return (String::new(), String::new());
    };
    let Some(dict) = val.as_dictionary() else {
        return (String::new(), String::new());
    };
    let program = dict
        .get("ProgramArguments")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("Program").and_then(|v| v.as_string()))
        .unwrap_or("")
        .to_string();
    let workdir = dict
        .get("WorkingDirectory")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    (program, workdir)
}

fn removable_services_tree(program: &str, workdir: &str) -> Option<std::path::PathBuf> {
    let home = crate::paths::user_home()?;
    let root = std::fs::canonicalize(home.join("Services")).ok()?;
    let mut candidates = Vec::new();
    if !workdir.trim().is_empty() {
        candidates.push(std::path::PathBuf::from(workdir));
    }
    if !program.trim().is_empty() {
        if let Some(p) = std::path::Path::new(program).parent() {
            candidates.push(p.to_path_buf());
        }
    }
    for cand in candidates {
        if let Ok(resolved) = std::fs::canonicalize(&cand) {
            if resolved != root && resolved.starts_with(&root) && resolved.is_dir() {
                return Some(resolved);
            }
        }
    }
    None
}

async fn services_uninstall_preview(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (label, plist_path) = find_agent_plist(&state, &sid)?;
    let (program, workdir) = inspect_agent_plist(&plist_path);
    let tree = removable_services_tree(&program, &workdir);
    Ok(Json(json!({
        "ok": true,
        "id": label,
        "plist": plist_path.to_string_lossy(),
        "program": program,
        "working_directory": workdir,
        "can_remove_data": tree.is_some(),
        "remove_data_path": tree.as_ref().map(|p| p.to_string_lossy().to_string()),
    })))
}

async fn services_uninstall(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(sid): Path<String>,
    body: Option<Json<UninstallBody>>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (label, plist_path) = find_agent_plist(&state, &sid)?;
    let (program, workdir) = inspect_agent_plist(&plist_path);
    let remove_data = body.map(|b| b.0.remove_data).unwrap_or(false);
    let tree = if remove_data {
        removable_services_tree(&program, &workdir)
    } else {
        None
    };

    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{label}");
    let _ = crate::native::exec::run_cmd_raw("/bin/launchctl", &["bootout", &target], 10).await;
    let _ = crate::native::exec::run_cmd_raw("/bin/launchctl", &["disable", &target], 5).await;

    let backup_dir = state.paths.uninstalled_agents_dir();
    let _ = std::fs::create_dir_all(&backup_dir);
    let ts = chrono::Utc::now().timestamp();
    let backup_path = backup_dir.join(format!("{label}.{ts}.plist"));
    let _ = std::fs::copy(&plist_path, &backup_path);
    let _ = std::fs::remove_file(&plist_path);

    let mut removed_tree: Option<String> = None;
    if let Some(t) = tree {
        if std::fs::remove_dir_all(&t).is_ok() {
            removed_tree = Some(t.to_string_lossy().to_string());
        }
    }

    let label_clone = label.clone();
    let _ = state.config.mutate(move |doc| {
        if let Some(ov) = doc.get_mut("overrides").and_then(|v| v.as_object_mut()) {
            ov.remove(&label_clone);
        }
        Ok(())
    });
    state.workloads.invalidate();

    audit::record(
        &state.paths,
        "service_uninstalled",
        &auth.username,
        &auth.client_id,
        &[
            ("target", json!(label)),
            ("remove_data", json!(remove_data)),
            ("removed_tree", json!(removed_tree)),
            ("outcome", json!("success")),
        ],
    );

    Ok(Json(json!({
        "ok": true,
        "id": label,
        "backup": backup_path.to_string_lossy(),
        "removed_tree": removed_tree,
    })))
}
