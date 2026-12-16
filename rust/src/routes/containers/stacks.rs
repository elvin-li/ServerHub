use super::docker_bin;
use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::launchd::redact_secrets;
use crate::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Default)]
pub struct StackJobsState {
    pub jobs: Mutex<HashMap<String, Value>>,
}

#[derive(Deserialize)]
pub struct StackAction {
    #[serde(default = "default_update")]
    action: String,
}
fn default_update() -> String {
    "update".to_string()
}


pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/stacks", get(stacks))
        .route("/api/stacks/{stack_id}/run", post(stack_run))
        .route("/api/stacks/jobs/{job_id}", get(stack_job))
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
        let bin = docker_bin().unwrap_or_else(|| "docker".to_string());
        let args = match act.as_str() {
            "up" | "start" => vec!["compose", "up", "-d"],
            "down" | "stop" => vec!["compose", "down"],
            "restart" => vec!["compose", "restart"],
            _ => vec!["compose", "up", "-d", "--pull", "always"],
        };
        let mut cmd = tokio::process::Command::new(&bin);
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
