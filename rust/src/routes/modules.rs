use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::native::macos::{
    collect_memory_breakdown, collect_system_stats, cpu_usage_ticks, format_uptime_short,
    host_net_bytes, root_disk_details,
};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Deserialize)]
pub struct BrewAction {
    action: String,
}

#[derive(Deserialize)]
pub struct ComposeSave {
    content: String,
    #[serde(default = "default_true")]
    #[allow(dead_code)]
    check: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub struct ComposeValidate {
    content: String,
    #[serde(default)]
    #[allow(dead_code)]
    cwd: Option<String>,
}

#[derive(Deserialize)]
pub struct ComposeCreate {
    id: String,
    name: String,
    content: String,
}

#[derive(Deserialize)]
pub struct SensorsQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
    #[serde(default)]
    light: bool,
}

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/modules", get(list_modules))
        .route("/api/brew/services", get(brew_services))
        .route("/api/brew/services/{name}/action", post(brew_action))
        .route("/api/compose/{stack_id}", get(compose_get).put(compose_put))
        .route("/api/compose/{stack_id}/validate", post(compose_validate_stack))
        .route("/api/compose/validate", post(compose_validate_text))
        .route("/api/compose", post(compose_create))
        .route("/api/bookmarks", get(bookmarks))
        .route("/api/system/sensors", get(sensors))
        .route("/api/nginx", get(nginx_overview))
        .route("/api/nginx/test", post(nginx_test))
        .route("/api/nginx/reload", post(nginx_reload))
        .route("/api/adaptive/compose-scan", get(adaptive_compose_scan))
}

async fn list_modules(_auth: AuthContext) -> Json<Value> {
    let mods = vec![
        json!({ "id": "workloads", "name": "Workloads", "description": "launchd, containers & scripts", "category": "core", "ui_routes": ["/services"], "enabled": true }),
        json!({ "id": "storage", "name": "Storage & SMART", "description": "Volumes, disks, SMART & pool", "category": "storage", "ui_routes": ["/array", "/pool", "/shares"], "enabled": true }),
        json!({ "id": "network", "name": "Network", "description": "Interfaces, DNS, failover & aliases", "category": "network", "ui_routes": ["/network", "/gateway"], "enabled": true }),
        json!({ "id": "wireguard", "name": "WireGuard VPN", "description": "Tunnel & peer management", "category": "network", "ui_routes": ["/wireguard"], "enabled": crate::native::bins::wg_bin().is_some() }),
        json!({ "id": "cloudflared", "name": "Cloudflare Tunnel", "description": "Zero-trust tunnel agent", "category": "network", "ui_routes": ["/gateway"], "enabled": crate::native::bins::cloudflared_bin().is_some() }),
        json!({ "id": "containers", "name": "Containers", "description": "Apple Container & Docker runtimes", "category": "compute", "ui_routes": ["/containers", "/compose"], "enabled": true }),
    ];
    let mut by_cat = serde_json::Map::new();
    for m in &mods {
        let cat = m.get("category").and_then(|v| v.as_str()).unwrap_or("other").to_string();
        by_cat.entry(cat).or_insert_with(|| json!([])).as_array_mut().unwrap().push(m.clone());
    }
    Json(json!({ "modules": mods, "by_category": by_cat }))
}

fn brew_bin() -> String {
    crate::native::bins::brew_bin().unwrap_or_else(|| "brew".to_string())
}

async fn brew_services(_auth: AuthContext) -> Json<Value> {
    let brew = brew_bin();
    let (rc, out, _) = run_cmd_raw(&brew, &["services", "list", "--json"], 10).await;
    if rc == 0 {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&out) {
            let mapped: Vec<Value> = items
                .into_iter()
                .map(|item| {
                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let raw_st = item.get("status").and_then(|v| v.as_str()).unwrap_or("none");
                    let state = match raw_st {
                        "started" => "ok",
                        "stopped" | "none" => "stopped",
                        "error" => "down",
                        _ => "warn",
                    };
                    let actions: Vec<&str> = if state == "ok" {
                        vec!["restart", "stop"]
                    } else {
                        vec!["start"]
                    };
                    json!({
                        "id": name,
                        "name": name,
                        "state": state,
                        "status": raw_st,
                        "user": item.get("user").cloned().unwrap_or(Value::Null),
                        "plist": item.get("file").cloned().unwrap_or(Value::Null),
                        "actions": actions,
                    })
                })
                .collect();
            return Json(json!({ "services": mapped }));
        }
    }
    Json(json!({ "services": [] }))
}

async fn brew_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(name): Path<String>,
    Json(body): Json<BrewAction>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !matches!(body.action.as_str(), "start" | "stop" | "restart") {
        return Err(ApiError::with_param("brew.bad_action", "action", body.action));
    }
    let brew = brew_bin();
    let (rc, out, err) = run_cmd_raw(&brew, &["services", &body.action, &name], 20).await;
    audit::record(&state.paths, "brew_action", &auth.username, &auth.client_id, &[("service", json!(name)), ("action", json!(body.action))]);
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}

fn resolve_stack_compose(state: &AppState, stack_id: &str) -> Result<(PathBuf, PathBuf), ApiError> {
    let stacks = state.config.load().get("stacks").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(st) = stacks.into_iter().find(|s| s.get("id").and_then(|v| v.as_str()) == Some(stack_id)) else {
        return Err(ApiError::with_param("compose.not_found", "id", stack_id));
    };
    let dir = st
        .get("dir")
        .or_else(|| st.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let file = st.get("file").and_then(|v| v.as_str()).unwrap_or("docker-compose.yml");
    let dir_pb = PathBuf::from(dir);
    let p = dir_pb.join(file);
    Ok((dir_pb, p))
}

async fn compose_get(State(state): State<AppState>, auth: AuthContext, Path(stack_id): Path<String>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let (dir, p) = resolve_stack_compose(&state, &stack_id)?;
    let content = std::fs::read_to_string(&p).unwrap_or_default();
    Ok(Json(json!({
        "id": stack_id,
        "path": dir.to_string_lossy(),
        "compose_path": p.to_string_lossy(),
        "content": content,
    })))
}

async fn compose_put(State(state): State<AppState>, auth: AuthContext, Path(stack_id): Path<String>, Json(body): Json<ComposeSave>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let (_, p) = resolve_stack_compose(&state, &stack_id)?;
    serde_yaml::from_str::<Value>(&body.content)
        .map_err(|e| ApiError::with_detail("compose.invalid_yaml", e.to_string()))?;
    std::fs::write(&p, &body.content).map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    audit::record(&state.paths, "compose.saved", &auth.username, &auth.client_id, &[("stack", json!(stack_id)), ("outcome", json!("success"))]);
    Ok(Json(json!({ "ok": true, "path": p.to_string_lossy(), "compose_path": p.to_string_lossy() })))
}

async fn compose_validate_stack(State(state): State<AppState>, auth: AuthContext, Path(stack_id): Path<String>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let (_, p) = resolve_stack_compose(&state, &stack_id)?;
    let content = std::fs::read_to_string(&p).map_err(|e| ApiError::with_detail("compose.not_found", e.to_string()))?;
    match serde_yaml::from_str::<Value>(&content) {
        Ok(_) => Ok(Json(json!({ "ok": true, "message": "Valid YAML" }))),
        Err(e) => Ok(Json(json!({ "ok": false, "message": e.to_string(), "error": e.to_string() }))),
    }
}

async fn compose_validate_text(auth: AuthContext, Json(body): Json<ComposeValidate>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    match serde_yaml::from_str::<Value>(&body.content) {
        Ok(_) => Ok(Json(json!({ "ok": true, "message": "Valid YAML" }))),
        Err(e) => {
            let msg = e.to_string();
            Ok(Json(json!({ "ok": false, "message": msg, "error": msg })))
        }
    }
}

async fn compose_create(State(state): State<AppState>, auth: AuthContext, Json(body): Json<ComposeCreate>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    serde_yaml::from_str::<Value>(&body.content)
        .map_err(|e| ApiError::with_detail("compose.invalid_yaml", e.to_string()))?;
    let id = body.id.trim().to_string();
    let Some(home) = crate::paths::user_home() else {
        return Err(ApiError::with_detail("internal", "home unavailable"));
    };
    let dir = home.join("Services").join(&id);
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    let file_path = dir.join("docker-compose.yml");
    std::fs::write(&file_path, &body.content).map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    let dir_s = dir.to_string_lossy().to_string();
    let id_c = id.clone();
    let name_c = body.name.clone();
    let _ = state.config.mutate(move |doc| {
        let arr = doc
            .as_object_mut()
            .expect("root")
            .entry("stacks")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .expect("stacks");
        arr.push(json!({ "id": id_c, "name": name_c, "dir": dir_s }));
        Ok(())
    });
    Ok(Json(json!({ "ok": true, "id": id, "path": file_path.to_string_lossy() })))
}

pub async fn collect_bookmarks(state: &AppState) -> Value {
    let mut entries: Vec<(String, String, Option<String>)> = Vec::new();
    let doc = state.config.load();
    let mut seen_urls = std::collections::HashSet::new();
    for ql in state.config.quick_links() {
        if seen_urls.insert(ql.url.clone()) {
            entries.push((ql.name, ql.url, None));
        }
    }
    if let Some(ovs) = doc.get("overrides").and_then(|v| v.as_object()) {
        for (sid, ov) in ovs {
            if let Some(raw_u) = ov.get("url").and_then(|v| v.as_str()) {
                let u = state.config.resolve_url(raw_u.trim());
                if !u.is_empty() && seen_urls.insert(u.clone()) {
                    let name = ov.get("name").and_then(|v| v.as_str()).unwrap_or(sid).to_string();
                    entries.push((name, u, Some(sid.clone())));
                }
            }
        }
    }
    if let Some(raw_b) = doc.get("bookmarks").and_then(|v| v.as_array()) {
        for item in raw_b {
            if let Some(m) = item.as_object() {
                let name = m.get("name").and_then(|v| v.as_str()).unwrap_or("Link").to_string();
                let u = m.get("url").and_then(|v| v.as_str()).map(|s| state.config.resolve_url(s)).unwrap_or_default();
                if !u.is_empty() && seen_urls.insert(u.clone()) {
                    entries.push((name, u, None));
                }
            }
        }
    }

    let mut futs = Vec::with_capacity(entries.len());
    for (idx, (name, url, sid_opt)) in entries.into_iter().enumerate() {
        let client = state.http_client.clone();
        futs.push(async move {
            let start = std::time::Instant::now();
            let res = client
                .get(&url)
                .timeout(std::time::Duration::from_millis(1200))
                .send()
                .await;
            let ms = start.elapsed().as_millis() as u64;
            match res {
                Ok(r) => {
                    let code = r.status().as_u16();
                    let ok = code < 500;
                    let health = if ok { "ok" } else { "error" };
                    json!({
                        "id": sid_opt.clone().unwrap_or_else(|| format!("bm-{idx}")),
                        "name": name,
                        "url": url,
                        "ok": ok,
                        "health": health,
                        "status": code,
                        "ms": ms,
                        "error": if ok { Value::Null } else { json!(format!("HTTP {code}")) },
                        "backend": sid_opt.map(|id| json!({ "id": id, "name": name })),
                    })
                }
                Err(e) => json!({
                    "id": sid_opt.clone().unwrap_or_else(|| format!("bm-{idx}")),
                    "name": name,
                    "url": url,
                    "ok": false,
                    "health": "error",
                    "status": Value::Null,
                    "ms": Value::Null,
                    "error": e.to_string(),
                    "backend": sid_opt.map(|id| json!({ "id": id, "name": name })),
                }),
            }
        });
    }
    let items = futures_util::future::join_all(futs).await;
    let up = items.iter().filter(|x| x.get("health").and_then(|v| v.as_str()) == Some("ok")).count();
    let stopped = items.iter().filter(|x| x.get("health").and_then(|v| v.as_str()) == Some("stopped")).count();
    let down = items.len().saturating_sub(up + stopped);
    json!({
        "bookmarks": items,
        "up": up,
        "stopped": stopped,
        "down": down,
        "checked_at": chrono::Local::now().format("%H:%M:%S").to_string(),
    })
}

async fn bookmarks(State(state): State<AppState>, _auth: AuthContext, Query(_q): Query<ForceQuery>) -> Json<Value> {
    Json(collect_bookmarks(&state).await)
}

async fn sensors(_auth: AuthContext, Query(q): Query<SensorsQuery>) -> Json<Value> {
    static NET_PREV: std::sync::Mutex<Option<(u64, u64, std::time::Instant)>> = std::sync::Mutex::new(None);
    let sys = collect_system_stats();
    let bd = collect_memory_breakdown(sys.mem_total_bytes);
    let ticks = cpu_usage_ticks();
    let (cpu_user, cpu_sys, cpu_idle, cpu_used) = match ticks {
        Some((u, s, i, used)) => (Some(u), Some(s), Some(i), used),
        None => (None, None, None, sys.load_pct.min(100.0)),
    };
    let disk = root_disk_details();
    let (rx_bytes, tx_bytes) = host_net_bytes();
    let now_inst = std::time::Instant::now();
    let (rx_bps, tx_bps) = {
        let mut guard = NET_PREV.lock().unwrap_or_else(|e| e.into_inner());
        let rates = if let Some((prx, ptx, pat)) = *guard {
            let dt = now_inst.duration_since(pat).as_secs_f64();
            if dt > 0.25 && rx_bytes >= prx && tx_bytes >= ptx {
                (
                    Some(((rx_bytes - prx) as f64 / dt).round() as u64),
                    Some(((tx_bytes - ptx) as f64 / dt).round() as u64),
                )
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        if rx_bytes > 0 || tx_bytes > 0 {
            *guard = Some((rx_bytes, tx_bytes, now_inst));
        }
        rates
    };

    let mut top_procs = Vec::new();
    let mut proc_total: Option<usize> = None;
    let mut proc_running: Option<usize> = None;
    if !q.light {
        let (rc, ps_out, _) = run_cmd_raw("/bin/ps", &["aux"], 4).await;
        if rc == 0 {
            struct TopProcCand<'a> {
                pid: i64,
                cpu: f64,
                mem: f64,
                rss_mb: f64,
                cmd_raw: &'a str,
            }
            let mut candidates: Vec<TopProcCand<'_>> = Vec::with_capacity(256);
            let mut total_cnt = 0usize;
            let mut run_cnt = 0usize;
            for line in ps_out.lines().skip(1) {
                let Some((pid_s, cpu_s, mem_s, rss_s, stat_s, cmd_raw)) = parse_ps_aux_line(line) else {
                    continue;
                };
                total_cnt += 1;
                if stat_s.starts_with('R') {
                    run_cnt += 1;
                }
                let pid = pid_s.parse::<i64>().unwrap_or(0);
                let cpu = cpu_s.parse::<f64>().unwrap_or(0.0);
                let mem = mem_s.parse::<f64>().unwrap_or(0.0);
                let rss_kb = rss_s.parse::<f64>().unwrap_or(0.0);
                let rss_mb = ((rss_kb / 1024.0) * 10.0).round() / 10.0;
                candidates.push(TopProcCand {
                    pid,
                    cpu,
                    mem,
                    rss_mb,
                    cmd_raw,
                });
            }
            let cmp_desc = |a: &TopProcCand<'_>, b: &TopProcCand<'_>| {
                b.cpu
                    .partial_cmp(&a.cpu)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.mem.partial_cmp(&a.mem).unwrap_or(std::cmp::Ordering::Equal))
            };
            if candidates.len() > 8 {
                candidates.select_nth_unstable_by(8, cmp_desc);
                candidates.truncate(8);
            }
            candidates.sort_by(cmp_desc);
            top_procs = candidates
                .into_iter()
                .map(|c| {
                    let short_name = c
                        .cmd_raw
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(40)
                        .collect::<String>();
                    json!({
                        "pid": c.pid,
                        "cpu": (c.cpu * 10.0).round() / 10.0,
                        "mem": (c.mem * 10.0).round() / 10.0,
                        "rss_mb": c.rss_mb,
                        "name": short_name,
                        "command": c.cmd_raw,
                    })
                })
                .collect();
            proc_total = Some(total_cnt);
            proc_running = Some(run_cnt);
        }
    }

    let thermal_pressure = if cpu_used > 85.0 { "Heavy" } else if cpu_used > 60.0 { "Moderate" } else { "Nominal" };
    Json(json!({
        "ts": chrono::Local::now().format("%H:%M:%S").to_string(),
        "uptime": {
            "uptime_sec": sys.uptime_sec,
            "uptime_hours": sys.uptime_hours,
            "uptime_text": format_uptime_short(sys.uptime_sec),
        },
        "cpu": {
            "user": cpu_user,
            "sys": cpu_sys,
            "idle": cpu_idle,
            "used_pct": cpu_used,
            "load1": sys.load1,
            "load5": sys.load5,
            "load15": sys.load15,
            "load_pct": sys.load_pct,
            "ncpu": sys.ncpu,
            "thermal": { "pressure": thermal_pressure },
            "proc_total": proc_total,
            "proc_running": proc_running,
        },
        "memory": bd,
        "disk": {
            "root_pct": disk.map(|d| d.0),
            "root_used_gb": disk.map(|d| d.1),
            "root_total_gb": disk.map(|d| d.2),
            "root_free_gb": disk.map(|d| d.3),
        },
        "network": {
            "rx_bps": rx_bps,
            "tx_bps": tx_bps,
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
        },
        "thermal": {
            "available": true,
            "pressure": thermal_pressure,
            "cpu_temp_c": Value::Null,
        },
        "gpu": Value::Null,
        "cpu_used_pct": cpu_used,
        "load1": sys.load1,
        "load5": sys.load5,
        "load15": sys.load15,
        "cpus": sys.cpus,
        "mem_pct": sys.mem_pct,
        "mem_used_bytes": sys.mem_used_bytes,
        "mem_total_bytes": sys.mem_total_bytes,
        "uptime_sec": sys.uptime_sec,
        "top_processes": top_procs,
    }))
}

fn nginx_bin() -> String {
    crate::native::bins::nginx_bin().unwrap_or_else(|| "nginx".to_string())
}

async fn nginx_overview(_auth: AuthContext) -> Json<Value> {
    let bin = nginx_bin();
    let installed = crate::native::bins::nginx_bin().is_some();
    let (_, pgrep, _) = run_cmd_raw("/usr/bin/pgrep", &["-x", "nginx"], 3).await;
    let pid = pgrep.lines().next().and_then(|s| s.trim().parse::<u64>().ok());
    let running = pid.is_some();
    let conf = crate::native::bins::nginx_conf_path();
    let mut sites = Vec::new();
    for dir in crate::native::bins::nginx_servers_dirs() {
        if let Ok(ents) = std::fs::read_dir(dir) {
            for ent in ents.flatten() {
                let p = ent.path();
                if p.is_file() {
                    if let Ok(txt) = std::fs::read_to_string(&p) {
                        let mut listens = Vec::new();
                        let mut names = Vec::new();
                        let mut upstreams = Vec::new();
                        for ln in txt.lines() {
                            let s = ln.trim().trim_end_matches(';');
                            if let Some(rest) = s.strip_prefix("listen ") {
                                listens.push(rest.trim().to_string());
                            } else if let Some(rest) = s.strip_prefix("server_name ") {
                                names.extend(rest.split_whitespace().map(str::to_string));
                            } else if let Some(rest) = s.strip_prefix("proxy_pass ") {
                                upstreams.push(rest.trim().to_string());
                            }
                        }
                        sites.push(json!({
                            "file": p.file_name().and_then(|s| s.to_str()).unwrap_or(""),
                            "path": p.to_string_lossy(),
                            "listens": listens,
                            "server_names": names,
                            "upstreams": upstreams,
                        }));
                    }
                }
            }
        }
    }
    Json(json!({
        "installed": installed,
        "running": running,
        "pid": pid,
        "label": if running { json!("nginx") } else { Value::Null },
        "binary": bin,
        "conf": conf,
        "conf_path": conf,
        "sites": sites,
    }))
}

async fn nginx_test(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let bin = nginx_bin();
    let (rc, out, err) = run_cmd_raw(&bin, &["-t"], 8).await;
    let msg = format!("{out}{err}").trim().to_string();
    Ok(Json(json!({ "ok": rc == 0, "message": msg, "output": msg })))
}

async fn nginx_reload(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let bin = nginx_bin();
    let (rc, out, err) = run_cmd_raw(&bin, &["-s", "reload"], 8).await;
    let msg = format!("{out}{err}").trim().to_string();
    audit::record(
        &state.paths,
        "nginx.reloaded",
        &auth.username,
        &auth.client_id,
        &[("outcome", json!(if rc == 0 { "success" } else { "failure" }))],
    );
    Ok(Json(json!({ "ok": rc == 0, "message": msg, "output": msg })))
}

async fn adaptive_compose_scan(_auth: AuthContext) -> Json<Value> {
    let mut found = Vec::new();
    if let Some(home) = crate::paths::user_home() {
        let services = home.join("Services");
        if let Ok(ents) = std::fs::read_dir(&services) {
            for ent in ents.flatten() {
                let d = ent.path();
                if d.is_dir() && (d.join("docker-compose.yml").is_file() || d.join("compose.yml").is_file()) {
                    found.push(json!({
                        "name": ent.file_name().to_string_lossy(),
                        "dir": d.to_string_lossy(),
                    }));
                }
            }
        }
    }
    Json(json!({ "stacks": found }))
}

fn parse_ps_aux_line(line: &str) -> Option<(&str, &str, &str, &str, &str, &str)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut col = 0usize;
    let mut pid_s = "";
    let mut cpu_s = "";
    let mut mem_s = "";
    let mut rss_s = "";
    let mut stat_s = "";

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        if col == 10 {
            let cmd = line[i..].trim_end();
            return Some((pid_s, cpu_s, mem_s, rss_s, stat_s, cmd));
        }
        let start = i;
        while i < len && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let token = &line[start..i];
        match col {
            1 => pid_s = token,
            2 => cpu_s = token,
            3 => mem_s = token,
            5 => rss_s = token,
            7 => stat_s = token,
            _ => {}
        }
        col += 1;
    }
    None
}
