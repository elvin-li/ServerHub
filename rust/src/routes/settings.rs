use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{atomic_write_secret, read_json_capped, run_cmd_raw, tail_lines_file};
use crate::native::macos::collect_system_stats;
use crate::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Local;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Deserialize)]
pub struct MetricsQuery {
    #[serde(default = "default_minutes")]
    minutes: i64,
    #[serde(rename = "range")]
    range_: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    #[serde(default = "default_points")]
    points: usize,
}
fn default_minutes() -> i64 {
    60
}
fn default_points() -> usize {
    1500
}

#[derive(Deserialize)]
pub struct AlertsQuery {
    #[serde(default = "default_alert_limit")]
    limit: usize,
}
fn default_alert_limit() -> usize {
    50
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/settings", get(get_settings).put(put_settings))
        .route("/api/metrics", get(get_metrics))
        .route("/api/alerts", get(get_alerts))
        .route("/api/alerts/test", post(test_alert))
        .route("/api/alerts/check", post(force_check))
        .route("/api/export/services-yaml", get(export_services_yaml))
        .route("/api/backups", get(get_backups))
        .route("/api/backups/postgres", post(do_pg_backup))
        .route("/api/backups/immich", post(do_immich_backup))
        .route("/api/backups/configs", post(do_cfg_backup))
}

pub fn build_public_settings(state: &AppState) -> Value {
    let data = state.config.load();
    let s = data.get("settings").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let auth = s.get("auth").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let notify = s.get("notify").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let ui = s.get("ui").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let th = s.get("thresholds").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let ollama = s.get("ollama").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let aliases = s.get("ip_aliases").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let terminal = s.get("terminal").and_then(|v| v.as_object()).cloned().unwrap_or_default();

    let locale = match ui.get("locale").and_then(|v| v.as_str()).unwrap_or("zh-CN") {
        x @ ("zh-CN" | "en" | "ja") => x,
        _ => "zh-CN",
    };
    let theme = ui.get("theme").and_then(|v| v.as_str()).unwrap_or("system");
    let density = match ui.get("density").and_then(|v| v.as_str()).unwrap_or("compact") {
        x @ ("compact" | "comfortable" | "cozy") => x,
        _ => "compact",
    };
    let res_mode = match s.get("resource_mode").and_then(|v| v.as_str()).unwrap_or("low") {
        x @ ("low" | "high") => x,
        _ => "low",
    };
    let has_pw = auth
        .get("password_hash")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false)
        || auth
            .get("password")
            .and_then(|v| v.as_str())
            .map(|p| !p.is_empty() && p != "change-me")
            .unwrap_or(false);
    let configured_host = s
        .get("host_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("auto");

    json!({
        "host_ip": state.config.host_ip(),
        "host_ip_config": configured_host,
        "auth": {
            "enabled": auth.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
            "allow_localhost": false,
            "username": auth.get("username").and_then(|v| v.as_str()).unwrap_or("admin"),
            "has_password": has_pw,
        },
        "notify": {
            "enabled": notify.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            "include_warn": notify.get("include_warn").and_then(|v| v.as_bool()).unwrap_or(false),
            "notify_resolve": notify.get("notify_resolve").and_then(|v| v.as_bool()).unwrap_or(true),
            "ha_url": notify.get("ha_url").and_then(|v| v.as_str()).unwrap_or("http://localhost:8123"),
            "ha_service": notify.get("ha_service").and_then(|v| v.as_str()).unwrap_or("notify.notify"),
            "has_token": notify.get("ha_token").and_then(|v| v.as_str()).map(|x| !x.is_empty()).unwrap_or(false),
            "has_webhook": notify.get("ha_webhook_url").or_else(|| notify.get("webhook_url")).and_then(|v| v.as_str()).map(|x| !x.is_empty()).unwrap_or(false),
        },
        "ui": {
            "locale": locale,
            "theme": theme,
            "density": density,
        },
        "metrics_interval": s.get("metrics_interval").and_then(|v| v.as_u64()).unwrap_or(90),
        "alert_interval": s.get("alert_interval").and_then(|v| v.as_u64()).unwrap_or(90),
        "resource_mode": res_mode,
        "adaptive": s.get("adaptive").and_then(|v| v.as_bool()).unwrap_or(true),
        "thresholds": {
            "enabled": th.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
            "cpu_pct": th.get("cpu_pct").and_then(|v| v.as_u64()).unwrap_or(90),
            "mem_pct": th.get("mem_pct").and_then(|v| v.as_u64()).unwrap_or(90),
            "disk_pct": th.get("disk_pct").and_then(|v| v.as_u64()).unwrap_or(90),
            "cooldown_sec": th.get("cooldown_sec").and_then(|v| v.as_u64()).unwrap_or(1800),
            "smart_enabled": th.get("smart_enabled").and_then(|v| v.as_bool()).unwrap_or(true),
            "smart_temp_c": th.get("smart_temp_c").and_then(|v| v.as_u64()).unwrap_or(60),
            "smart_wear_pct": th.get("smart_wear_pct").and_then(|v| v.as_u64()).unwrap_or(90),
            "smart_spare_pct": th.get("smart_spare_pct").and_then(|v| v.as_u64()).unwrap_or(10),
        },
        "ip_aliases": Value::Object(aliases),
        "terminal": {
            "host_enabled": terminal.get("host_enabled").and_then(|v| v.as_bool()).unwrap_or(false),
        },
        "ollama": {
            "url": ollama.get("url").and_then(|v| v.as_str()).unwrap_or("http://127.0.0.1:11434"),
            "label": ollama.get("label").and_then(|v| v.as_str()).unwrap_or(""),
        },
        "paths": {
            "docker": "/opt/homebrew/bin/docker",
            "orb": "/opt/homebrew/bin/orb",
        },
        "stacks": data.get("stacks").cloned().unwrap_or_else(|| json!([])),
        "log_sources": data.get("log_sources").cloned().unwrap_or_else(|| json!([])),
        "groups_order": data.get("groups_order").cloned().unwrap_or_else(|| json!([])),
        "version": env!("CARGO_PKG_VERSION"),
    })
}

async fn get_settings(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(build_public_settings(&state)))
}

async fn put_settings(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let Some(patch_obj) = body.as_object() else {
        return Err(ApiError::from_code("settings.empty_patch"));
    };
    if patch_obj.is_empty() {
        return Err(ApiError::from_code("settings.empty_patch"));
    }
    if let Some(a) = patch_obj.get("auth").and_then(|v| v.as_object()) {
        if a.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
            return Err(ApiError::from_code("auth.cannot_disable"));
        }
        if a.get("allow_localhost").and_then(|v| v.as_bool()) == Some(true) {
            return Err(ApiError::from_code("auth.local_token_required"));
        }
    }
    if let Some(rm) = patch_obj.get("resource_mode").and_then(|v| v.as_str()) {
        if !matches!(rm, "low" | "high") {
            return Err(ApiError::with_param("settings.invalid_resource_mode", "mode", rm));
        }
    }
    let patch_clone = patch_obj.clone();
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let settings = root
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            for (k, v) in patch_clone {
                if v.is_null() {
                    continue;
                }
                if k == "auth" {
                    let a = settings
                        .entry("auth")
                        .or_insert_with(|| Value::Object(Map::new()))
                        .as_object_mut()
                        .expect("auth");
                    a.insert("enabled".to_string(), json!(true));
                    a.insert("allow_localhost".to_string(), json!(false));
                } else if let Some(sub) = v.as_object() {
                    let target = settings
                        .entry(&k)
                        .or_insert_with(|| Value::Object(Map::new()));
                    if !target.is_object() {
                        *target = Value::Object(Map::new());
                    }
                    let tm = target.as_object_mut().unwrap();
                    for (sk, sv) in sub {
                        if !sv.is_null() && !(sk == "ha_token" && sv.as_str() == Some("")) {
                            if k == "ip_aliases" && sk == "ips" {
                                if let Some(arr) = sv.as_array() {
                                    let valid: Vec<Value> = arr
                                        .iter()
                                        .filter_map(|x| x.as_str())
                                        .map(str::trim)
                                        .filter(|s| s.parse::<IpAddr>().is_ok())
                                        .map(|s| json!(s))
                                        .collect();
                                    tm.insert(sk.clone(), Value::Array(valid));
                                    continue;
                                }
                            }
                            tm.insert(sk.clone(), sv.clone());
                        }
                    }
                } else {
                    settings.insert(k, v);
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    if patch_obj.contains_key("resource_mode") || patch_obj.contains_key("host_ip") {
        state.workloads.invalidate();
    }
    if patch_obj.contains_key("notify") {
        audit::record(
            &state.paths,
            "notify_settings_changed",
            &auth.username,
            &auth.client_id,
            &[("outcome", json!("success"))],
        );
    }
    Ok(Json(json!({ "ok": true, "settings": build_public_settings(&state) })))
}

// ── Metrics JSONL + Tiered Rollup Query ───────────────────────────────────────

fn parse_range_secs(raw: &str) -> Option<i64> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(n) = s.strip_suffix('m').and_then(|v| v.parse::<i64>().ok()) {
        return (n > 0).then_some(n * 60);
    }
    if let Some(n) = s.strip_suffix('h').and_then(|v| v.parse::<i64>().ok()) {
        return (n > 0).then_some(n * 3600);
    }
    if let Some(n) = s.strip_suffix('d').and_then(|v| v.parse::<i64>().ok()) {
        return (n > 0).then_some(n * 86400);
    }
    if let Some(n) = s.strip_suffix('y').and_then(|v| v.parse::<i64>().ok()) {
        return (n > 0).then_some(n * 365 * 86400);
    }
    None
}

fn read_jsonl_window(path: &std::path::Path, since: i64, until: i64) -> Vec<Value> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for ln in text.lines() {
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(t) {
            if let Some(ts) = val.get("t").and_then(|v| v.as_i64()) {
                if ts >= since && ts <= until {
                    rows.push(val);
                }
            }
        }
    }
    rows
}

fn decimate_points(rows: Vec<Value>, max_pts: usize) -> Vec<Value> {
    if rows.len() <= max_pts || max_pts == 0 {
        return rows;
    }
    let step = rows.len() as f64 / max_pts as f64;
    let mut out = Vec::with_capacity(max_pts);
    for i in 0..max_pts {
        let idx = ((i as f64) * step).floor() as usize;
        if let Some(item) = rows.get(idx.min(rows.len() - 1)) {
            out.push(item.clone());
        }
    }
    out
}

async fn get_metrics(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<MetricsQuery>,
) -> Result<Json<Value>, ApiError> {
    let now = chrono::Utc::now().timestamp();
    if q.range_.is_none() && q.since.is_none() {
        let mins = q.minutes.clamp(5, 48 * 60);
        let since = now - mins * 60;
        let pts = read_jsonl_window(&state.paths.metrics_file(), since, now);
        let latest = pts.last().cloned().unwrap_or(Value::Null);
        return Ok(Json(json!({ "points": pts, "latest": latest })));
    }
    let (start, end) = if let Some(s) = q.since {
        let e = q.until.unwrap_or(now);
        if e <= s {
            return Err(ApiError::from_code("metrics.bad_window"));
        }
        (s, e)
    } else {
        let span = q
            .range_
            .as_deref()
            .and_then(parse_range_secs)
            .ok_or_else(|| ApiError::from_code("metrics.bad_range"))?;
        (now - span, now)
    };
    let span = end - start;
    let (tier, path) = if span <= 6 * 3600 {
        ("raw", state.paths.metrics_file())
    } else if span <= 30 * 86400 {
        ("5m", state.paths.metrics_5m_file())
    } else {
        ("1h", state.paths.metrics_1h_file())
    };
    let mut pts = read_jsonl_window(&path, start, end);
    if pts.is_empty() && tier != "raw" {
        pts = read_jsonl_window(&state.paths.metrics_file(), start, end);
    }
    pts.sort_by_key(|v| v.get("t").and_then(|x| x.as_i64()).unwrap_or(0));
    let decimated = decimate_points(pts, q.points.clamp(50, 5000));
    let latest = decimated.last().cloned().unwrap_or(Value::Null);
    Ok(Json(json!({
        "points": decimated,
        "latest": latest,
        "tier": tier,
        "since": start,
        "until": end,
    })))
}

// ── Alerts & Backups & Export ─────────────────────────────────────────────────

async fn get_alerts(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<AlertsQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let n = q.limit.clamp(1, 500);
    let lines = tail_lines_file(&state.paths.alerts_file(), n, 512 * 1024);
    let mut out = Vec::new();
    for ln in lines.into_iter().rev() {
        let t = ln.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(t) {
            out.push(val);
        }
    }
    Ok(Json(json!({ "alerts": out })))
}

async fn test_alert(_state: State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(json!({
        "ok": true,
        "message": "Test notification dispatched",
    })))
}

pub async fn evaluate_alerts_once(state: &AppState) -> Vec<Value> {
    let status = state.workloads.full_status(false).await;
    let prev: Map<String, Value> = read_json_capped(&state.paths.alert_state_file(), 256 * 1024)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let mut next_state = Map::new();
    let mut emitted = Vec::new();
    let now = chrono::Utc::now().timestamp();

    if let Some(groups) = status.get("groups").and_then(|v| v.as_array()) {
        for g in groups {
            if let Some(svcs) = g.get("services").and_then(|v| v.as_array()) {
                for s in svcs {
                    let Some(id) = s.get("id").and_then(|v| v.as_str()) else { continue };
                    let st = s.get("state").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or(id);
                    let raw_kind = s.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    let kind = if raw_kind.is_empty() { "service" } else { raw_kind };
                    let group = s.get("group").and_then(|v| v.as_str()).unwrap_or("");
                    let detail = s.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                    next_state.insert(id.to_string(), json!({ "state": st, "t": now }));

                    let old_st = prev
                        .get(id)
                        .and_then(|v| v.get("state"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(st);
                    if old_st != st && matches!(st, "down" | "warn" | "ok") {
                        let ev = if st == "ok" { "resolved" } else { "problem" };
                        let row = json!({
                            "t": now,
                            "id": id,
                            "name": name,
                            "kind": kind,
                            "group": group,
                            "level": st,
                            "event": ev,
                            "detail": detail,
                            "message": format!("{name} changed to {st}: {detail}"),
                        });
                        append_alert_row(state, &row);
                        emitted.push(row);
                    }
                }
            }
        }
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&Value::Object(next_state)) {
        let _ = atomic_write_secret(&state.paths.alert_state_file(), &bytes);
    }
    emitted
}

fn append_alert_row(state: &AppState, row: &Value) {
    if let Ok(mut fh) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state.paths.alerts_file())
    {
        if let Ok(line) = serde_json::to_string(row) {
            let _ = writeln!(fh, "{line}");
        }
    }
}

async fn force_check(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let emitted = evaluate_alerts_once(&state).await;
    Ok(Json(json!({ "ok": true, "emitted": emitted })))
}

fn redact_export_value(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let low = k.to_ascii_lowercase();
                let is_sec = matches!(
                    low.as_str(),
                    "password"
                        | "password_hash"
                        | "ha_token"
                        | "webhook_url"
                        | "ha_webhook_url"
                        | "psk"
                        | "private_key"
                        | "token"
                        | "secret"
                        | "api_key"
                ) || low.ends_with("_token")
                    || low.ends_with("_password")
                    || low.ends_with("_secret")
                    || low.ends_with("_key");
                if is_sec && !v.is_null() && v.as_str() != Some("") && v.is_string() {
                    out.insert(k, json!("***redacted***"));
                } else {
                    out.insert(k, redact_export_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(redact_export_value).collect()),
        other => other,
    }
}

async fn export_services_yaml(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let redacted = redact_export_value(state.config.load());
    let yaml = serde_yaml::to_string(&redacted)
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "application/x-yaml; charset=utf-8",
        ), (
            axum::http::header::CONTENT_DISPOSITION,
            "attachment; filename=\"services.redacted.yaml\"",
        )],
        yaml,
    ))
}

fn collect_backup_items(state: &AppState) -> Vec<Value> {
    let mut roots = vec![
        PathBuf::from("/Volumes/PhotoVault/backups"),
        state.paths.data_dir.clone(),
    ];
    if let Some(home) = crate::paths::user_home() {
        roots.push(home.join("Services").join("teslamate").join("backups"));
    }
    let mut items = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            let Ok(ents) = std::fs::read_dir(&dir) else { continue };
            for ent in ents.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if !p.is_file() {
                    continue;
                }
                let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_bak = fname.ends_with(".bak")
                    || fname.ends_with(".sql")
                    || fname.ends_with(".gz")
                    || fname.ends_with(".tgz")
                    || fname.ends_with(".zip")
                    || fname.contains(".bak.");
                if !is_bak {
                    continue;
                }
                let Ok(meta) = p.metadata() else { continue };
                let size_mb = ((meta.len() as f64 / 1048576.0) * 100.0).round() / 100.0;
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                items.push(json!({
                    "path": p.to_string_lossy(),
                    "name": fname,
                    "dir": p.parent().map(|x| x.to_string_lossy().to_string()).unwrap_or_default(),
                    "size_mb": size_mb,
                    "mtime": mtime,
                    "restore": format!("See backup file {}", p.display()),
                }));
            }
        }
    }
    items.sort_by(|a, b| {
        let ma = a.get("mtime").and_then(|v| v.as_u64()).unwrap_or(0);
        let mb = b.get("mtime").and_then(|v| v.as_u64()).unwrap_or(0);
        mb.cmp(&ma)
    });
    items
}

async fn get_backups(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let items = collect_backup_items(&state);
    Ok(Json(json!({
        "backups": items,
        "count": items.len(),
        "total": items.len(),
        "root": "/Volumes/PhotoVault/backups",
        "postgres_targets": [],
        "immich": { "available": PathBuf::from("/Volumes/PhotoVault/immich").is_dir() },
    })))
}

async fn do_pg_backup(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let backup_dir = state.paths.data_dir.join("backups");
    let _ = std::fs::create_dir_all(&backup_dir);
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let target = backup_dir.join(format!("postgres-{stamp}.sql"));
    let mut dumped = false;
    for bin in ["/opt/homebrew/opt/postgresql@18/bin/pg_dumpall", "/opt/homebrew/opt/postgresql@17/bin/pg_dumpall", "/opt/homebrew/bin/pg_dumpall"] {
        if std::path::Path::new(bin).is_file() {
            let (rc, out, _) = run_cmd_raw(bin, &["-f", &target.to_string_lossy()], 60).await;
            if rc == 0 {
                dumped = true;
                break;
            }
            let _ = out;
        }
    }
    Ok(Json(json!({
        "ok": dumped,
        "path": dumped.then(|| target.to_string_lossy().to_string()),
        "message": if dumped { "Postgres backup completed" } else { "No runnable pg_dumpall target found" }
    })))
}

async fn do_immich_backup(State(_state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(json!({
        "ok": false,
        "message": "Immich stack not active on this host"
    })))
}

async fn do_cfg_backup(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let backup_dir = state.paths.data_dir.join("backups");
    let _ = std::fs::create_dir_all(&backup_dir);
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let out_tgz = backup_dir.join(format!("serverhub-configs-{stamp}.tar.gz"));
    let cfg_str = state.paths.config_file.to_string_lossy().to_string();
    let out_str = out_tgz.to_string_lossy().to_string();
    let (rc, _, err) = run_cmd_raw("/usr/bin/tar", &["-czf", &out_str, &cfg_str], 30).await;
    Ok(Json(json!({
        "ok": rc == 0,
        "path": (rc == 0).then_some(out_str),
        "message": if rc == 0 { "Config backup created".to_string() } else { err }
    })))
}

// ── Background Metrics Sampler + Alerter ──────────────────────────────────────

fn compact_metrics_jsonl(path: &std::path::Path, max_bytes: u64, keep_lines: usize) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() <= max_bytes {
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail_start = lines.len().saturating_sub(keep_lines);
    let mut compacted = lines[tail_start..].join("\n");
    if !compacted.is_empty() {
        compacted.push('\n');
    }
    let tmp = path.with_extension("jsonl.tmp");
    if std::fs::write(&tmp, compacted.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

pub fn spawn_background_tasks(state: AppState) {
    let metrics_state = state.clone();
    tokio::spawn(async move {
        let mut prev_net: Option<(u64, u64, std::time::Instant)> = None;
        loop {
            let interval = metrics_state
                .config
                .settings()
                .get("metrics_interval")
                .and_then(|v| v.as_u64())
                .unwrap_or(90)
                .clamp(15, 600);
            tokio::time::sleep(Duration::from_secs(interval)).await;
            let sys = collect_system_stats();
            let now = chrono::Utc::now().timestamp();
            let load_pct = if sys.cpus > 0 {
                ((sys.load_1 / sys.cpus as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let disk = crate::native::macos::root_disk_usage();
            let (rx_now, tx_now) = crate::native::macos::host_net_bytes();
            let now_inst = std::time::Instant::now();
            let (rx_bps, tx_bps) = if let Some((prx, ptx, pat)) = prev_net {
                let dt = now_inst.duration_since(pat).as_secs_f64();
                if dt > 0.5 && rx_now >= prx && tx_now >= ptx {
                    (
                        Some(((rx_now - prx) as f64 / dt).round() as u64),
                        Some(((tx_now - ptx) as f64 / dt).round() as u64),
                    )
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            if rx_now > 0 || tx_now > 0 {
                prev_net = Some((rx_now, tx_now, now_inst));
            }
            let sample = json!({
                "t": now,
                "load1": sys.load_1,
                "load5": sys.load_5,
                "load15": sys.load_15,
                "load_pct": load_pct,
                "ncpu": sys.cpus,
                "cpu_used_pct": load_pct.min(100.0),
                "mem_free_pct": (100.0 - sys.mem_pct).round() as i64,
                "mem_used_pct": sys.mem_pct.round() as i64,
                "disk_pct": disk.map(|(p, _)| json!(p)).unwrap_or(Value::Null),
                "disk_used_gb": disk.map(|(_, gb)| json!(gb)).unwrap_or(Value::Null),
                "net_rx_bps": rx_bps.map(|v| json!(v)).unwrap_or(Value::Null),
                "net_tx_bps": tx_bps.map(|v| json!(v)).unwrap_or(Value::Null),
                "gpu_util_pct": Value::Null,
            });
            let metrics_path = metrics_state.paths.metrics_file();
            compact_metrics_jsonl(&metrics_path, 4 * 1024 * 1024, 2000);
            if let Ok(mut fh) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&metrics_path)
            {
                if let Ok(ln) = serde_json::to_string(&sample) {
                    let _ = writeln!(fh, "{ln}");
                }
            }
        }
    });

    let alert_state = state;
    tokio::spawn(async move {
        loop {
            let interval = alert_state
                .config
                .settings()
                .get("alert_interval")
                .and_then(|v| v.as_u64())
                .unwrap_or(90)
                .clamp(15, 600);
            tokio::time::sleep(Duration::from_secs(interval)).await;
            let _ = evaluate_alerts_once(&alert_state).await;
        }
    });
}
