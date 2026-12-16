pub mod mlx;
pub mod runtime;

pub use mlx::{models_root_dir, scan_local_models, update_mlx_plist_model};

use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::native::macos::process_task_stats;
use crate::probe::validate_probe_url;
use crate::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use mlx::{
    hf_cli_bin, mlx_pair_control, read_mlx_plist_model, MLX_API_LABEL, MLX_BACKEND_LABEL,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;
use tokio::process::Command;

fn detect_runtime(label: &str, agents_dir: &Path) -> &'static str {
    runtime::detect_runtime(label, agents_dir).as_str()
}

#[derive(Default)]
pub struct OllamaPullState {
    inner: Mutex<PullJob>,
}

#[derive(Default, Clone)]
struct PullJob {
    running: bool,
    model: String,
    ok: Option<bool>,
    rc: Option<i32>,
    log: String,
}

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

#[derive(Deserialize)]
pub struct ModelBody {
    model: String,
    #[serde(default)]
    mirror: Option<String>,
}

#[derive(Deserialize)]
pub struct ServiceActionBody {
    action: String,
}

#[derive(Deserialize)]
pub struct SwitchModelBody {
    model: String,
    #[serde(default = "default_true")]
    start: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct DeleteBody {
    model: String,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct TestBody {
    model: String,
    prompt: String,
    #[serde(default = "default_predict")]
    num_predict: u64,
}
fn default_predict() -> u64 {
    64
}

#[derive(Deserialize)]
pub struct ChatMessage {
    role: String,
    content: String,
}

#[derive(Deserialize)]
pub struct ChatBody {
    model: String,
    #[serde(default)]
    messages: Vec<ChatMessage>,
    #[serde(default = "default_chat_predict")]
    num_predict: u64,
}
fn default_chat_predict() -> u64 {
    256
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/ollama/status", get(get_status))
        .route("/api/ollama/service", post(control_service))
        .route("/api/ollama/pull", post(start_pull))
        .route("/api/ollama/pull/log", get(pull_log))
        .route("/api/ollama/models/switch", post(switch_model))
        .route("/api/ollama/models/delete", post(delete_model))
        .route("/api/ollama/models/unload", post(unload_model))
        .route("/api/ollama/test", post(quick_test))
        .route("/api/ollama/chat", post(chat))
}

pub fn ollama_base_url(state: &AppState) -> String {
    let raw = state
        .config
        .settings()
        .get("ollama")
        .and_then(|v| v.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("http://127.0.0.1:11434")
        .trim()
        .trim_end_matches('/')
        .to_string();
    if validate_probe_url(&raw).is_ok() {
        raw
    } else {
        "http://127.0.0.1:11434".to_string()
    }
}

fn valid_model_name(name: &str) -> bool {
    let s = name.trim();
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'-' | b'_' | b'/'))
}

pub(super) fn valid_dir_name(name: &str) -> bool {
    let s = name.trim();
    !s.is_empty()
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains("..")
        && valid_model_name(s)
}

pub(super) fn ollama_bin() -> String {
    crate::native::bins::ollama_bin().unwrap_or_else(|| "ollama".to_string())
}

pub(super) fn ollama_installed() -> bool {
    crate::native::bins::ollama_bin().is_some()
        || Path::new("/Applications/Ollama.app").exists()
}

async fn get_status(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(_q): Query<ForceQuery>,
) -> Json<Value> {
    Json(collect_ollama_status(&state).await)
}

pub async fn collect_ollama_status(state: &AppState) -> Value {
    let base = ollama_base_url(state);
    let label = state
        .config
        .settings()
        .get("ollama")
        .and_then(|v| v.get("label"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let runtime = detect_runtime(&label, &state.paths.agents_dir);
    let effective_label = if !label.is_empty() {
        label.clone()
    } else if runtime == "mlx-lm" {
        MLX_BACKEND_LABEL.to_string()
    } else {
        "com.kiro.ollama".to_string()
    };

    let jobs = state.workloads.launchd.list_jobs(false).await;
    let svc_job = jobs.get(&effective_label);
    let svc_pid = svc_job.and_then(|j| j.pid).filter(|p| *p > 0);
    let svc_running = svc_job.map(|j| j.running).unwrap_or(false);
    let svc_rss = svc_pid.and_then(|p| process_task_stats(p).map(|s| s.rss_bytes));
    let api_job = if runtime == "mlx-lm" {
        jobs.get(MLX_API_LABEL)
    } else {
        None
    };
    let api_running = api_job.map(|j| j.running).unwrap_or(false);

    let mlx_plist = state.paths.agents_dir.join(format!("{MLX_BACKEND_LABEL}.plist"));
    let (plist_model, _) = read_mlx_plist_model(&mlx_plist);
    let active_model = plist_model.unwrap_or_default();

    let v_req = state
        .http_client
        .get(format!("{base}/api/version"))
        .timeout(Duration::from_secs(2))
        .send();
    let t_req = state
        .http_client
        .get(format!("{base}/api/tags"))
        .timeout(Duration::from_secs(3))
        .send();
    let p_req = state
        .http_client
        .get(format!("{base}/api/ps"))
        .timeout(Duration::from_secs(2))
        .send();

    let (v_res, t_res, p_res) = tokio::join!(v_req, t_req, p_req);
    let mut reachable = false;
    let mut version = String::new();
    let mut err_msg: Value = Value::Null;
    match v_res {
        Ok(r) if r.status().is_success() => {
            reachable = true;
            if let Ok(val) = r.json::<Value>().await {
                version = val.get("version").and_then(|v| v.as_str()).unwrap_or("").to_string();
            }
        }
        Ok(r) => {
            err_msg = json!(format!("HTTP {}", r.status().as_u16()));
        }
        Err(e) => {
            err_msg = json!(e.to_string());
        }
    }
    let raw_models = match t_res {
        Ok(r) if r.status().is_success() => r
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("models").and_then(|x| x.as_array()).cloned())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let raw_ps = match p_res {
        Ok(r) if r.status().is_success() => r
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("models").and_then(|x| x.as_array()).cloned())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let resident: Vec<Value> = if reachable {
        raw_ps
            .iter()
            .map(|m| {
                let exp = m.get("expires_at").and_then(|v| v.as_str()).unwrap_or("");
                json!({
                    "name": m.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "size": m.get("size").cloned().unwrap_or(json!(0)),
                    "size_vram": m.get("size_vram").cloned().unwrap_or(json!(0)),
                    "context_length": m.get("context_length").cloned().unwrap_or(Value::Null),
                    "expires_at": m.get("expires_at").cloned().unwrap_or(Value::Null),
                    "forever": exp.starts_with("2999") || exp.is_empty(),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let resident_names: HashSet<String> = resident
        .iter()
        .filter_map(|m| m.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();

    let models_dir = models_root_dir();
    let models_dir_scan = models_dir.clone();
    let active_for_scan = active_model.clone();
    let (mut models, disk_total_bytes) = tokio::task::spawn_blocking(move || {
        scan_local_models(&models_dir_scan, &active_for_scan)
    })
    .await
    .unwrap_or_default();
    let mut seen_names: HashSet<String> = HashSet::new();
    for m in &mut models {
        if let Some(obj) = m.as_object_mut() {
            let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            seen_names.insert(name.clone());
            if resident_names.contains(&name) {
                obj.insert("loaded".to_string(), Value::Bool(true));
            }
        }
    }
    if reachable {
        for m in raw_models {
            let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if name.is_empty() || seen_names.contains(&name) {
                continue;
            }
            let details = m.get("details");
            models.push(json!({
                "name": name,
                "size": m.get("size").cloned().unwrap_or(json!(0)),
                "family": details.and_then(|d| d.get("family")).cloned().unwrap_or(Value::Null),
                "parameter_size": details.and_then(|d| d.get("parameter_size")).cloned().unwrap_or(Value::Null),
                "quantization": details.and_then(|d| d.get("quantization_level")).cloned().unwrap_or(Value::Null),
                "capabilities": m.get("capabilities").cloned().unwrap_or_else(|| json!([])),
                "modified": m.get("modified_at").cloned().unwrap_or(Value::Null),
                "format": if runtime == "mlx-lm" { "mlx" } else { "ollama" },
                "source": "ollama",
                "active": active_model == name || resident_names.contains(&name),
                "loaded": resident_names.contains(&name),
                "switchable": false,
            }));
        }
    }

    let installed = ollama_installed() || runtime == "mlx-lm" || reachable || !models.is_empty();
    let pull_running = state
        .ollama_pull
        .inner
        .lock()
        .map(|g| g.running)
        .unwrap_or(false);
    let resolved_active = if !active_model.is_empty() {
        active_model
    } else {
        resident_names.iter().next().cloned().unwrap_or_default()
    };

    json!({
        "ts": chrono::Utc::now().timestamp(),
        "installed": installed,
        "runtime": runtime,
        "active_model": resolved_active,
        "models_dir": models_dir.display().to_string(),
        "disk_total_bytes": disk_total_bytes,
        "hf_available": hf_cli_bin().is_some(),
        "reachable": reachable,
        "running": reachable || svc_running,
        "url": base,
        "url_rejected": false,
        "version": version,
        "error": err_msg,
        "label": effective_label,
        "service": {
            "label": effective_label,
            "pid": svc_pid,
            "running": reachable || svc_running,
            "rss_bytes": svc_rss,
            "api_label": if runtime == "mlx-lm" { json!(MLX_API_LABEL) } else { Value::Null },
            "api_running": api_running,
            "candidates": [],
            "inferred": false,
        },
        "models": models,
        "resident": resident,
        "loaded": raw_ps,
        "pull": { "running": pull_running },
    })
}

async fn control_service(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ServiceActionBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let action = body.action.trim();
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(ApiError::with_param("services.bad_action", "action", action));
    }
    let label = state
        .config
        .settings()
        .get("ollama")
        .and_then(|v| v.get("label"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let rt = runtime::select_runtime(&label, &state.paths.agents_dir);
    let rt_name = rt.kind().as_str();
    let msg = rt.control_service(&state, &label, action).await?;
    state.workloads.invalidate();
    audit::record(
        &state.paths,
        "ollama_service",
        &auth.username,
        &auth.client_id,
        &[("runtime", json!(rt_name)), ("action", json!(action))],
    );
    Ok(Json(json!({ "ok": true, "runtime": rt_name, "action": action, "message": msg })))
}

async fn switch_model(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<SwitchModelBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let model = body.model.trim().to_string();
    if !valid_dir_name(&model) {
        return Err(ApiError::from_code("ollama.bad_model"));
    }
    let root = models_root_dir();
    let Ok(canon_root) = root.canonicalize() else {
        return Err(ApiError::with_detail("ollama.unavailable", "models dir missing"));
    };
    let Ok(canon_dir) = root.join(&model).canonicalize() else {
        return Err(ApiError::from_code("ollama.bad_model"));
    };
    if !canon_dir.starts_with(&canon_root) || !canon_dir.join("config.json").is_file() {
        return Err(ApiError::from_code("ollama.bad_model"));
    }

    let backend_plist = state.paths.agents_dir.join(format!("{MLX_BACKEND_LABEL}.plist"));
    let api_plist = state.paths.agents_dir.join(format!("{MLX_API_LABEL}.plist"));
    update_mlx_plist_model(&backend_plist, &model, &canon_dir, body.start)
        .map_err(|e| ApiError::with_detail("ollama.unavailable", e))?;
    if api_plist.is_file() {
        update_mlx_plist_model(&api_plist, &model, &canon_dir, body.start)
            .map_err(|e| ApiError::with_detail("ollama.unavailable", e))?;
    }

    // Best-effort atomic update to external consumer config when switching active model.
    let local_cfg = crate::native::bins::local_llm_config_path(&state.config);
    if local_cfg.is_file() {
        if let Ok(raw) = fs::read_to_string(&local_cfg) {
            if let Ok(mut doc) = serde_json::from_str::<Value>(&raw) {
                if let Some(m) = doc.as_object_mut() {
                    m.insert("model".to_string(), Value::String(model.clone()));
                    if let Ok(body_str) = serde_json::to_string_pretty(&doc) {
                        let tmp = local_cfg.with_file_name(format!(
                            ".{}.{}.tmp",
                            local_cfg.file_name().and_then(|n| n.to_str()).unwrap_or("local-llm.json"),
                            std::process::id()
                        ));
                        if fs::write(&tmp, body_str).is_ok() {
                            if fs::rename(&tmp, &local_cfg).is_err() {
                                let _ = fs::remove_file(&tmp);
                            }
                        } else {
                            let _ = fs::remove_file(&tmp);
                        }
                    }
                }
            }
        }
    }

    let jobs = state.workloads.launchd.list_jobs(false).await;
    let was_running = jobs.get(MLX_BACKEND_LABEL).is_some_and(|j| j.running)
        || jobs.get(MLX_API_LABEL).is_some_and(|j| j.running);
    let should_start = body.start || was_running;
    if should_start {
        mlx_pair_control(&state, "restart")
            .await
            .map_err(|e| ApiError::with_detail("ollama.unavailable", e))?;
    }
    state.workloads.invalidate();
    audit::record(
        &state.paths,
        "ollama_switch",
        &auth.username,
        &auth.client_id,
        &[("model", json!(model)), ("started", json!(should_start))],
    );
    Ok(Json(json!({ "ok": true, "model": model, "started": should_start })))
}

async fn start_pull(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ModelBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_model_name(&body.model) {
        return Err(ApiError::from_code("ollama.bad_model"));
    }
    let label = state
        .config
        .settings()
        .get("ollama")
        .and_then(|v| v.get("label"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let runtime = detect_runtime(&label, &state.paths.agents_dir);
    let model = body.model.trim().to_string();
    let mirror = body
        .mirror
        .as_deref()
        .map(str::trim)
        .filter(|m| matches!(*m, "https://hf-mirror.com" | "https://huggingface.co"))
        .map(str::to_string);

    if runtime == "mlx-lm" {
        let parts: Vec<&str> = model.split('/').collect();
        if parts.len() != 2 || parts[0].is_empty() || !valid_dir_name(parts[1]) {
            return Err(ApiError::from_code("ollama.bad_model"));
        }
        let Some(hf_bin) = hf_cli_bin() else {
            return Err(ApiError::with_detail("ollama.unavailable", "hf CLI not found"));
        };
        let folder = parts[1].to_ascii_lowercase();
        let target_dir = models_root_dir().join(&folder);
        {
            let mut g = state.ollama_pull.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.running {
                return Err(ApiError::from_code("ollama.pull_busy"));
            }
            *g = PullJob {
                running: true,
                model: model.clone(),
                ok: None,
                rc: None,
                log: format!(
                    "Downloading {} -> {}...\n",
                    model,
                    target_dir.display()
                ),
            };
        }
        let st_bg = state.clone();
        let repo_bg = model.clone();
        tokio::spawn(async move {
            let mut cmd = Command::new(hf_bin);
            cmd.args(["download", &repo_bg, "--local-dir"])
                .arg(&target_dir)
                .env("HF_HUB_OFFLINE", "0")
                .env("TRANSFORMERS_OFFLINE", "0")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(Stdio::null())
                .kill_on_drop(true);
            if let Some(ep) = mirror {
                cmd.env("HF_ENDPOINT", ep);
            }
            let out_res = tokio::time::timeout(Duration::from_secs(3600), cmd.output()).await;
            let (rc, txt) = match out_res {
                Ok(Ok(o)) => (
                    o.status.code().unwrap_or(1),
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    ),
                ),
                Ok(Err(e)) => (1, format!("spawn failed: {e}")),
                Err(_) => (124, "download timed out after 3600s".to_string()),
            };
            let mut g = st_bg.ollama_pull.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.running = false;
            g.ok = Some(rc == 0);
            g.rc = Some(rc);
            g.log.push_str(&txt);
        });
    } else {
        {
            let mut g = state.ollama_pull.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.running {
                return Err(ApiError::from_code("ollama.pull_busy"));
            }
            *g = PullJob {
                running: true,
                model: model.clone(),
                ok: None,
                rc: None,
                log: format!("Pulling {model}...\n"),
            };
        }
        let st_bg = state.clone();
        let m_bg = model.clone();
        tokio::spawn(async move {
            let bin = ollama_bin();
            let (rc, out, err) = run_cmd_raw(&bin, &["pull", &m_bg], 1800).await;
            let mut g = st_bg.ollama_pull.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.running = false;
            g.ok = Some(rc == 0);
            g.rc = Some(rc);
            g.log.push_str(&format!("{out}{err}"));
        });
    }
    audit::record(&state.paths, "ollama_pull", &auth.username, &auth.client_id, &[("model", json!(model))]);
    Ok(Json(json!({ "ok": true, "model": model })))
}

async fn pull_log(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let g = state.ollama_pull.inner.lock().unwrap_or_else(|e| e.into_inner());
    Json(json!({
        "running": g.running,
        "model": g.model,
        "ok": g.ok,
        "rc": g.rc,
        "log": g.log,
    }))
}

async fn delete_model(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<DeleteBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !body.confirm {
        return Err(ApiError::from_code("ollama.confirm_required"));
    }
    if !valid_model_name(&body.model) {
        return Err(ApiError::from_code("ollama.bad_model"));
    }
    let model = body.model.trim().to_string();
    let label = state
        .config
        .settings()
        .get("ollama")
        .and_then(|v| v.get("label"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let rt = runtime::select_runtime(&label, &state.paths.agents_dir);
    let msg = rt.delete_model(&state, &model).await?;
    state.workloads.invalidate();
    audit::record(&state.paths, "ollama_delete", &auth.username, &auth.client_id, &[("model", json!(model))]);
    Ok(Json(json!({ "ok": true, "message": msg })))
}

async fn unload_model(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ModelBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_model_name(&body.model) {
        return Err(ApiError::from_code("ollama.bad_model"));
    }
    let label = state
        .config
        .settings()
        .get("ollama")
        .and_then(|v| v.get("label"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let runtime = detect_runtime(&label, &state.paths.agents_dir);
    if runtime == "mlx-lm" {
        mlx_pair_control(&state, "stop")
            .await
            .map_err(|e| ApiError::with_detail("ollama.unavailable", e))?;
        state.workloads.invalidate();
        return Ok(Json(json!({ "ok": true })));
    }
    let base = ollama_base_url(&state);
    let resp = state
        .http_client
        .post(format!("{base}/api/generate"))
        .timeout(Duration::from_secs(10))
        .json(&json!({ "model": body.model, "keep_alive": 0 }))
        .send()
        .await;
    let ok = resp.map(|r| r.status().is_success()).unwrap_or(false);
    Ok(Json(json!({ "ok": ok })))
}

async fn quick_test(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<TestBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_model_name(&body.model) {
        return Err(ApiError::from_code("ollama.bad_model"));
    }
    if body.prompt.chars().count() > 2000 {
        return Err(ApiError::with_param("ollama.prompt_too_long", "max", 2000));
    }
    let base = ollama_base_url(&state);
    let started = std::time::Instant::now();
    let resp = state
        .http_client
        .post(format!("{base}/api/generate"))
        .timeout(Duration::from_secs(60))
        .json(&json!({
            "model": body.model,
            "prompt": body.prompt,
            "stream": false,
            "options": { "num_predict": body.num_predict.clamp(8, 512) },
        }))
        .send()
        .await
        .map_err(|e| ApiError::with_detail("ollama.unavailable", e.to_string()))?;
    let status = resp.status();
    let val = resp.json::<Value>().await.unwrap_or(json!({}));
    if !status.is_success() {
        let err_detail = val
            .get("error")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(ApiError::with_detail("ollama.unavailable", err_detail));
    }
    let dur_ms = started.elapsed().as_millis() as u64;
    let eval_ns = val.get("eval_duration").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let eval_cnt = val.get("eval_count").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let tok_s = if eval_ns > 0.0 {
        ((eval_cnt / (eval_ns / 1e9)) * 10.0).round() / 10.0
    } else {
        0.0
    };
    Ok(Json(json!({
        "ok": true,
        "model": body.model,
        "response": val.get("response").and_then(|v| v.as_str()).unwrap_or(""),
        "thinking": val.get("thinking").cloned().unwrap_or(Value::Null),
        "duration_s": (dur_ms as f64 / 100.0).round() / 10.0,
        "duration_ms": dur_ms,
        "tokens_per_s": tok_s,
    })))
}

async fn chat(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ChatBody>,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_model_name(&body.model) {
        return Err(ApiError::from_code("ollama.bad_model"));
    }
    let base = ollama_base_url(&state);
    let msgs: Vec<Value> = body
        .messages
        .into_iter()
        .take(20)
        .map(|m| json!({ "role": m.role, "content": m.content }))
        .collect();
    let resp = state
        .http_client
        .post(format!("{base}/api/chat"))
        .timeout(Duration::from_secs(90))
        .json(&json!({
            "model": body.model,
            "messages": msgs,
            "stream": false,
            "options": { "num_predict": body.num_predict.clamp(16, 1024) },
        }))
        .send()
        .await
        .map_err(|e| ApiError::with_detail("ollama.unavailable", e.to_string()))?;
    let status = resp.status();
    let val = resp.json::<Value>().await.unwrap_or(json!({}));
    if !status.is_success() {
        let err_detail = val
            .get("error")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(ApiError::with_detail("ollama.unavailable", err_detail));
    }
    let content = val
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let thinking = val
        .get("message")
        .and_then(|m| m.get("thinking"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let chunk = json!({
        "model": body.model,
        "message": {
            "role": "assistant",
            "content": content,
            "thinking": thinking,
        },
        "done": true,
    });
    let ndjson = format!("{}\n", serde_json::to_string(&chunk).unwrap_or_default());
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
        ndjson,
    ))
}
