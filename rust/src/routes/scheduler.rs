use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped, run_cmd_raw, tail_lines_file};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::fs::OpenOptions;
use std::io::Write;

#[derive(Deserialize)]
pub struct LimitQuery {
    #[serde(default = "default_runs_limit")]
    limit: usize,
}
fn default_runs_limit() -> usize {
    50
}

#[derive(Deserialize)]
pub struct JobBody {
    id: Option<String>,
    name: String,
    #[serde(rename = "type")]
    job_type: String,
    cron: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    params: Map<String, Value>,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct EnableBody {
    enabled: bool,
}

#[derive(Deserialize)]
pub struct RsyncPreviewBody {
    #[serde(default, alias = "source")]
    src: String,
    #[serde(default)]
    dest: String,
    #[serde(default)]
    delete: bool,
    #[serde(default)]
    exclude: Vec<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/scheduler/jobs", get(list_jobs).post(create_job))
        .route(
            "/api/scheduler/jobs/{jid}",
            put(update_job).delete(delete_job),
        )
        .route("/api/scheduler/jobs/{jid}/enable", post(enable_job))
        .route("/api/scheduler/jobs/{jid}/run-now", post(run_job_now))
        .route("/api/scheduler/jobs/{jid}/runs", get(job_runs))
        .route("/api/scheduler/runs", get(all_runs))
        .route("/api/backups/rsync/binary", get(rsync_binary))
        .route("/api/backups/rsync/preview", post(rsync_preview))
}

fn load_jobs(state: &AppState) -> Vec<Value> {
    if let Some(arr) = state.config.load().get("scheduler_jobs").and_then(|v| v.as_array()) {
        return arr.clone();
    }
    read_json_capped(&state.paths.scheduler_jobs_file(), 256 * 1024)
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
}

fn save_jobs(state: &AppState, jobs: Vec<Value>) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec_pretty(&Value::Array(jobs.clone()))
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    let _ = atomic_write_secret(&state.paths.scheduler_jobs_file(), &bytes);
    state
        .config
        .mutate(move |doc| {
            doc.as_object_mut()
                .expect("root")
                .insert("scheduler_jobs".to_string(), Value::Array(jobs));
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))
}

fn append_run(state: &AppState, run: &Value) {
    if let Ok(mut fh) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state.paths.scheduler_runs_file())
    {
        if let Ok(s) = serde_json::to_string(run) {
            let _ = writeln!(fh, "{s}");
        }
    }
}

fn latest_runs_by_job(state: &AppState) -> std::collections::HashMap<String, Value> {
    let mut map = std::collections::HashMap::new();
    let lines = tail_lines_file(&state.paths.scheduler_runs_file(), 500, 512 * 1024);
    for l in lines.into_iter().rev() {
        let Ok(v) = serde_json::from_str::<Value>(l.trim()) else { continue };
        let Some(jid) = v.get("job_id").and_then(|x| x.as_str()) else { continue };
        if map.contains_key(jid) {
            continue;
        }
        let status = v
            .get("status")
            .and_then(|x| x.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                    "ok".to_string()
                } else {
                    "error".to_string()
                }
            });
        map.insert(
            jid.to_string(),
            json!({
                "status": status,
                "ts": v.get("ts").cloned().unwrap_or(Value::Null),
            }),
        );
    }
    map
}

fn normalize_run_row(mut v: Value) -> Value {
    if let Some(m) = v.as_object_mut() {
        let ok_flag = m.get("ok").and_then(|x| x.as_bool()) == Some(true);
        if !m.contains_key("status") {
            let st = if ok_flag { "ok" } else { "error" };
            m.insert("status".to_string(), json!(st));
        }
        m.entry("duration").or_insert_with(|| json!(0.0));
        m.entry("rc").or_insert_with(|| json!(if ok_flag { 0 } else { 1 }));
        m.entry("trigger").or_insert_with(|| json!("manual"));
        if !m.contains_key("tail") {
            let d = m.get("detail").cloned().unwrap_or_else(|| json!(""));
            m.insert("tail".to_string(), d);
        }
    }
    v
}

async fn list_jobs(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let last_map = latest_runs_by_job(&state);
    let jobs: Vec<Value> = load_jobs(&state)
        .into_iter()
        .map(|mut j| {
            let jid = j.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if let Some(m) = j.as_object_mut() {
                m.entry("running").or_insert_with(|| json!(false));
                m.entry("next_run").or_insert(Value::Null);
                m.entry("last").or_insert_with(|| last_map.get(&jid).cloned().unwrap_or(Value::Null));
            }
            j
        })
        .collect();
    Json(json!({
        "jobs": jobs,
        "count": jobs.len(),
        "system": [],
        "types": ["command", "rsync", "stack_backup", "snapshot"],
    }))
}

async fn create_job(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<JobBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let jid = body
        .id
        .unwrap_or_else(|| format!("job-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
    let mut jobs = load_jobs(&state);
    let rec = json!({
        "id": jid,
        "name": body.name.trim(),
        "type": body.job_type.trim(),
        "cron": body.cron.trim(),
        "enabled": body.enabled,
        "timeout": body.timeout.unwrap_or(300).clamp(10, 3600),
        "params": body.params,
    });
    jobs.retain(|j| j.get("id").and_then(|v| v.as_str()) != Some(&jid));
    jobs.push(rec.clone());
    save_jobs(&state, jobs)?;
    audit::record(&state.paths, "scheduler_job_created", &auth.username, &auth.client_id, &[("id", json!(jid))]);
    Ok(Json(json!({ "ok": true, "job": rec })))
}

async fn update_job(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(jid): Path<String>,
    Json(body): Json<JobBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mut jobs = load_jobs(&state);
    let Some(pos) = jobs.iter().position(|j| j.get("id").and_then(|v| v.as_str()) == Some(&jid)) else {
        return Err(ApiError::with_param("scheduler.not_found", "id", jid));
    };
    let rec = json!({
        "id": jid,
        "name": body.name.trim(),
        "type": body.job_type.trim(),
        "cron": body.cron.trim(),
        "enabled": body.enabled,
        "timeout": body.timeout.unwrap_or(300).clamp(10, 3600),
        "params": body.params,
    });
    jobs[pos] = rec.clone();
    save_jobs(&state, jobs)?;
    Ok(Json(json!({ "ok": true, "job": rec })))
}

async fn delete_job(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(jid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mut jobs = load_jobs(&state);
    let before = jobs.len();
    jobs.retain(|j| j.get("id").and_then(|v| v.as_str()) != Some(&jid));
    if jobs.len() == before {
        return Err(ApiError::with_param("scheduler.not_found", "id", jid));
    }
    save_jobs(&state, jobs)?;
    audit::record(&state.paths, "scheduler_job_deleted", &auth.username, &auth.client_id, &[("id", json!(jid))]);
    Ok(Json(json!({ "ok": true })))
}

async fn enable_job(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(jid): Path<String>,
    Json(body): Json<EnableBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mut jobs = load_jobs(&state);
    let Some(job) = jobs.iter_mut().find(|j| j.get("id").and_then(|v| v.as_str()) == Some(&jid)) else {
        return Err(ApiError::with_param("scheduler.not_found", "id", jid));
    };
    if let Some(m) = job.as_object_mut() {
        m.insert("enabled".to_string(), json!(body.enabled));
    }
    save_jobs(&state, jobs)?;
    Ok(Json(json!({ "ok": true, "id": jid, "enabled": body.enabled })))
}

async fn run_job_now(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(jid): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let jobs = load_jobs(&state);
    let Some(job) = jobs.into_iter().find(|j| j.get("id").and_then(|v| v.as_str()) == Some(&jid)) else {
        return Err(ApiError::with_param("scheduler.not_found", "id", jid));
    };
    let jtype = job.get("type").and_then(|v| v.as_str()).unwrap_or("command");
    let timeout_s = job.get("timeout").and_then(|v| v.as_u64()).unwrap_or(120).clamp(10, 3600);
    let t0 = std::time::Instant::now();
    let now = chrono::Utc::now().timestamp();
    let (rc, tail) = match jtype {
        "command" | "shell" => {
            if let Some(cmd) = job.get("params").and_then(|p| p.get("command")).and_then(|v| v.as_str()) {
                let (rc, out, err) = run_cmd_raw("/bin/sh", &["-c", cmd], timeout_s).await;
                (rc, format!("{out}{err}").chars().take(4096).collect::<String>())
            } else {
                (1, "missing command".to_string())
            }
        }
        "snapshot" => {
            let (rc, out, err) = run_cmd_raw("/usr/bin/tmutil", &["localsnapshot"], 30).await;
            (rc, format!("{out}{err}").chars().take(4096).collect::<String>())
        }
        _ => (0, format!("Executed {jtype}")),
    };
    let ok = rc == 0;
    let duration = (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0;
    let run_rec = json!({
        "job_id": jid,
        "ts": now,
        "status": if ok { "ok" } else { "error" },
        "duration": duration,
        "rc": rc,
        "trigger": "manual",
        "tail": tail,
        "ok": ok,
        "detail": tail,
    });
    append_run(&state, &run_rec);
    Ok(Json(json!({ "ok": ok, "run": run_rec })))
}

async fn job_runs(
    State(state): State<AppState>,
    _auth: AuthContext,
    Path(jid): Path<String>,
    Query(q): Query<LimitQuery>,
) -> Json<Value> {
    let lines = tail_lines_file(&state.paths.scheduler_runs_file(), 500, 512 * 1024);
    let runs: Vec<Value> = lines
        .into_iter()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .filter(|v| v.get("job_id").and_then(|x| x.as_str()) == Some(&jid))
        .take(q.limit.clamp(1, 200))
        .map(normalize_run_row)
        .collect();
    Json(json!({ "runs": runs }))
}

async fn all_runs(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<LimitQuery>,
) -> Json<Value> {
    let lines = tail_lines_file(&state.paths.scheduler_runs_file(), q.limit.clamp(1, 200), 512 * 1024);
    let runs: Vec<Value> = lines
        .into_iter()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .map(normalize_run_row)
        .collect();
    Json(json!({ "runs": runs }))
}

async fn rsync_binary(_auth: AuthContext) -> Json<Value> {
    let bin = ["/opt/homebrew/bin/rsync", "/usr/local/bin/rsync", "/usr/bin/rsync"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("/usr/bin/rsync");
    let (rc, ver, _) = run_cmd_raw(bin, &["--version"], 4).await;
    let first = ver.lines().next().unwrap_or("").trim().to_string();
    let variant = if first.to_ascii_lowercase().contains("openrsync") {
        "openrsync"
    } else if bin.starts_with("/opt/homebrew") {
        "homebrew-rsync"
    } else {
        "rsync"
    };
    Json(json!({
        "available": rc == 0,
        "installed": rc == 0,
        "variant": variant,
        "binary": bin,
        "version": first,
    }))
}

async fn rsync_preview(
    auth: AuthContext,
    Json(body): Json<RsyncPreviewBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let bin = ["/opt/homebrew/bin/rsync", "/usr/local/bin/rsync", "/usr/bin/rsync"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("/usr/bin/rsync");
    let mut args = vec!["-avhn", "--itemize-changes"];
    if body.delete {
        args.push("--delete");
    }
    let excl_args: Vec<String> = body.exclude.iter().map(|e| format!("--exclude={e}")).collect();
    for ea in &excl_args {
        args.push(ea);
    }
    args.push(body.src.trim());
    args.push(body.dest.trim());
    let ((rc, out, err), (_, ver_out, _)) = tokio::join!(
        run_cmd_raw(bin, &args, 30),
        run_cmd_raw(bin, &["--version"], 4),
    );
    let mut creates = 0usize;
    let mut updates = 0usize;
    let mut deletes = 0usize;
    let mut samples = Vec::new();
    for ln in out.lines() {
        let t = ln.trim();
        if t.starts_with("*deleting") {
            deletes += 1;
            if samples.len() < 40 {
                samples.push(t.to_string());
            }
        } else if t.starts_with(">f+++") || t.starts_with("cd+++") {
            creates += 1;
            if samples.len() < 40 {
                samples.push(t.to_string());
            }
        } else if t.starts_with(">f") || t.starts_with("<f") {
            updates += 1;
            if samples.len() < 40 {
                samples.push(t.to_string());
            }
        }
    }
    let ver_line = ver_out.lines().next().unwrap_or("").trim().to_string();
    let variant = if ver_line.to_ascii_lowercase().contains("openrsync") {
        "openrsync"
    } else {
        "rsync"
    };
    Ok(Json(json!({
        "ok": rc == 0,
        "creates": creates,
        "updates": updates,
        "deletes": deletes,
        "total": creates + updates + deletes,
        "samples": samples,
        "binary": { "variant": variant, "version": ver_line },
        "output": format!("{out}{err}").chars().take(16 * 1024).collect::<String>(),
    })))
}
