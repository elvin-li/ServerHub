use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::native::macos::collect_system_stats;
use crate::routes::storage::{collect_physical_disks, collect_volumes};
use crate::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Local;
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Deserialize)]
pub struct LimitQuery {
    #[serde(default = "default_proc_limit")]
    limit: usize,
}
fn default_proc_limit() -> usize {
    60
}

#[derive(Deserialize)]
pub struct SyslogQuery {
    #[serde(default = "default_syslog_min")]
    minutes: usize,
    #[serde(default = "default_syslog_limit")]
    limit: usize,
    #[serde(default)]
    #[allow(dead_code)]
    level: String,
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}
fn default_syslog_min() -> usize {
    15
}
fn default_syslog_limit() -> usize {
    150
}

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

#[derive(Deserialize)]
pub struct ApplyUpdateBody {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
    #[allow(dead_code)]
    stash: bool,
}

#[derive(Deserialize)]
pub struct BrewUpgradeBody {
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct DockerPruneBody {
    #[serde(default = "default_what")]
    what: String,
    #[serde(default)]
    confirm: bool,
}
fn default_what() -> String {
    "system".to_string()
}

#[derive(Deserialize)]
pub struct NetPingBody {
    host: String,
    #[serde(default = "default_ping_count")]
    count: usize,
}
fn default_ping_count() -> usize {
    4
}

#[derive(Deserialize)]
pub struct NetDnsBody {
    name: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/system/processes", get(system_processes))
        .route("/api/system/diagnostics", get(system_diagnostics))
        .route("/api/system/scheduler", get(system_scheduler))
        .route("/api/tools/catalog", get(tools_catalog))
        .route("/api/tools/syslog", get(tools_syslog))
        .route("/api/tools/hardware", get(tools_hardware))
        .route("/api/tools/updates", get(tools_updates))
        .route("/api/tools/updates/apply", post(tools_apply_update))
        .route("/api/tools/updates/brew", post(tools_brew_upgrade))
        .route("/api/tools/about", get(tools_about))
        .route("/api/tools/agents", get(tools_agents))
        .route("/api/tools/ports", get(tools_ports))
        .route("/api/tools/docker/prune", post(tools_docker_prune))
        .route("/api/tools/net/ping", post(tools_net_ping))
        .route("/api/tools/net/dns", post(tools_net_dns))
        .route("/api/tools/net/flush-dns", post(tools_flush_dns))
}

async fn system_processes(_auth: AuthContext, Query(q): Query<LimitQuery>) -> Json<Value> {
    let lim = q.limit.clamp(5, 250);
    let (_, out, _) = run_cmd_raw("/bin/ps", &["-arcwwwxo", "pid,ppid,user,%cpu,%mem,rss,time,comm"], 5).await;
    let mut procs = Vec::new();
    for line in out.lines().skip(1).take(lim) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8 {
            procs.push(json!({
                "pid": cols[0].parse::<i64>().unwrap_or(0),
                "ppid": cols[1].parse::<i64>().unwrap_or(0),
                "user": cols[2],
                "cpu": cols[3].parse::<f64>().unwrap_or(0.0),
                "mem": cols[4].parse::<f64>().unwrap_or(0.0),
                "rss_kb": cols[5].parse::<u64>().unwrap_or(0),
                "time": cols[6],
                "command": cols[7..].join(" "),
            }));
        }
    }
    Json(json!({ "processes": procs, "count": procs.len() }))
}

async fn system_diagnostics(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let (st, vols, (_, host, _), (_, brand, _)) = tokio::join!(
        state.workloads.full_status(false),
        collect_volumes(),
        run_cmd_raw("/bin/hostname", &[], 3),
        run_cmd_raw("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"], 3),
    );
    let sys = collect_system_stats();
    let root_vol = vols.iter().find(|v| v.get("mount").and_then(|x| x.as_str()) == Some("/"));
    let root_pct = root_vol.and_then(|v| v.get("pct").cloned()).unwrap_or(json!(0));
    let root_free_gb = root_vol.and_then(|v| v.get("avail_gb").cloned()).unwrap_or(json!(0));
    let orb_cli = ["/opt/homebrew/bin/orb", "/usr/local/bin/orb"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("");
    let docker_cli = ["/opt/homebrew/bin/docker", "/usr/local/bin/docker"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("");
    Json(json!({
        "hostname": host.trim(),
        "cpu": brand.trim(),
        "ncpu": sys.cpus,
        "mem_gb": ((sys.mem_total_bytes as f64 / 1073741824.0) * 10.0).round() / 10.0,
        "load": [sys.load_1, sys.load_5, sys.load_15],
        "uptime_human": sys.uptime,
        "root_disk_pct": root_pct,
        "root_disk_free_gb": root_free_gb,
        "platform": format!("macOS {} ({})", sys.os_version, sys.arch),
        "orbstack": !orb_cli.is_empty(),
        "docker_cli": docker_cli,
        "orb_cli": orb_cli,
        "python": Value::Null,
        "host_ip": state.config.host_ip(),
        "metrics_points": 0,
        "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "version": env!("CARGO_PKG_VERSION"),
        "system": sys,
        "counts": st.get("counts").cloned().unwrap_or(json!({})),
        "problems": st.get("problems").cloned().unwrap_or(json!([])),
    }))
}

async fn system_scheduler(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let Ok(ents) = std::fs::read_dir(&state.paths.agents_dir) else {
        return Json(json!({ "timers": [] }));
    };
    let mut timers = Vec::new();
    for ent in ents.flatten() {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("plist") || !p.is_file() {
            continue;
        }
        let Ok(val) = plist::Value::from_file(&p) else { continue };
        let Some(dict) = val.as_dictionary() else { continue };
        if dict.contains_key("StartInterval") || dict.contains_key("StartCalendarInterval") {
            let label = dict.get("Label").and_then(|v| v.as_string()).unwrap_or("");
            let iv = dict.get("StartInterval").and_then(|v| v.as_signed_integer());
            let prog = dict
                .get("ProgramArguments")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string())
                .or_else(|| dict.get("Program").and_then(|v| v.as_string()))
                .unwrap_or("");
            let cal = dict.get("StartCalendarInterval").map(|_| "calendar").unwrap_or("");
            timers.push(json!({
                "label": label,
                "plist": p.to_string_lossy(),
                "start_interval": iv,
                "interval_sec": iv.unwrap_or(0),
                "calendar": cal,
                "program": prog,
            }));
        }
    }
    Json(json!({ "timers": timers }))
}

async fn tools_catalog(_auth: AuthContext) -> Json<Value> {
    let items = vec![
        json!({ "id": "hardware", "name": "Hardware Info", "label": "Hardware Info", "desc": "CPU, memory, storage & physical disks", "tab": "hardware" }),
        json!({ "id": "updates", "name": "Updates", "label": "Updates", "desc": "Panel, Homebrew & macOS updates", "tab": "updates" }),
        json!({ "id": "ports", "name": "Listening Ports", "label": "Listening Ports", "desc": "TCP sockets in LISTEN state", "tab": "ports" }),
        json!({ "id": "agents", "name": "LaunchAgents", "label": "LaunchAgents", "desc": "User launchd jobs & intervals", "tab": "agents" }),
        json!({ "id": "processes", "name": "Processes", "label": "Processes", "desc": "Top CPU/memory processes", "tab": "processes" }),
        json!({ "id": "syslog", "name": "System Log", "label": "System Log", "desc": "Unified macOS log entries", "tab": "syslog" }),
        json!({ "id": "diagnostics", "name": "Diagnostics", "label": "Diagnostics", "desc": "Runtime health & bundle export", "tab": "diagnostics" }),
        json!({ "id": "net", "name": "Network Diagnostics", "label": "Network Diagnostics", "desc": "Ping, DNS lookup & cache flush", "tab": "net" }),
        json!({ "id": "docker", "name": "Docker Disk Usage", "label": "Docker Disk Usage", "desc": "Images, containers & prune", "tab": "docker" }),
        json!({ "id": "about", "name": "About", "label": "About", "desc": "ServerHub version & environment", "tab": "about" }),
    ];
    Json(json!({ "tiles": items, "tools": items }))
}

async fn tools_syslog(_auth: AuthContext, Query(q): Query<SyslogQuery>) -> Json<Value> {
    let last_arg = format!("{}m", q.minutes.clamp(1, 1440));
    let mut args = vec!["show", "--last", &last_arg, "--style", "compact"];
    let pred;
    let lvl = q.level.trim().to_ascii_lowercase();
    if matches!(lvl.as_str(), "error" | "fault" | "default" | "info") {
        pred = format!("messageType == {lvl}");
        args.push("--predicate");
        args.push(&pred);
    }
    let (_, out, _) = run_cmd_raw("/usr/bin/log", &args, 12).await;
    let lines: Vec<&str> = out.lines().take(q.limit.clamp(10, 1000)).collect();
    Json(json!({ "lines": lines, "count": lines.len() }))
}

async fn tools_hardware(_auth: AuthContext) -> Json<Value> {
    let ((_, hw_text, _), (_, mem_text, _), (_, stor_text, _), disks) = tokio::join!(
        run_cmd_raw("/usr/sbin/system_profiler", &["SPHardwareDataType"], 10),
        run_cmd_raw("/usr/sbin/system_profiler", &["SPMemoryDataType"], 10),
        run_cmd_raw("/usr/sbin/system_profiler", &["SPStorageDataType"], 10),
        collect_physical_disks(),
    );
    let mut sections = Map::new();
    sections.insert("hardware".to_string(), json!({ "data_type": "SPHardwareDataType", "text": hw_text.trim() }));
    sections.insert("memory".to_string(), json!({ "data_type": "SPMemoryDataType", "text": mem_text.trim() }));
    sections.insert("storage".to_string(), json!({ "data_type": "SPStorageDataType", "text": stor_text.trim() }));
    Json(json!({
        "sections": Value::Object(sections),
        "disks": disks,
        "system": collect_system_stats(),
    }))
}

async fn tools_updates(State(state): State<AppState>, _auth: AuthContext, Query(_q): Query<ForceQuery>) -> Json<Value> {
    let (_, outdated_raw, _) = run_cmd_raw("/opt/homebrew/bin/brew", &["outdated", "--json"], 12).await;
    let parsed: Value = serde_json::from_str(&outdated_raw).unwrap_or_else(|_| json!({ "formulae": [], "casks": [] }));
    let mut outdated = Vec::new();
    if let Some(arr) = parsed.get("formulae").and_then(|v| v.as_array()) {
        for f in arr {
            if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                let installed = f
                    .get("installed_versions")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let current = f.get("current_version").and_then(|v| v.as_str()).unwrap_or("");
                outdated.push(json!({ "name": name, "installed": installed, "current": current, "kind": "formula" }));
            }
        }
    }
    if let Some(arr) = parsed.get("casks").and_then(|v| v.as_array()) {
        for c in arr {
            if let Some(name) = c.get("name").and_then(|v| v.as_str()) {
                let installed = c.get("installed_versions").and_then(|v| v.as_str()).unwrap_or("");
                let current = c.get("current_version").and_then(|v| v.as_str()).unwrap_or("");
                outdated.push(json!({ "name": name, "installed": installed, "current": current, "kind": "cask" }));
            }
        }
    }
    let ver = env!("CARGO_PKG_VERSION");
    Json(json!({
        "github": {
            "current": ver,
            "ok": true,
            "latest": ver,
            "update_available": false,
            "dirty": false,
            "notes": "",
            "html_url": "",
            "error": Value::Null,
        },
        "brew": {
            "count": outdated.len(),
            "outdated": outdated,
        },
        "macos": {
            "checking": false,
            "ok": true,
            "lines": [],
            "raw": "",
        },
        "hint": "",
        "version": ver,
        "runtime_root": state.paths.runtime_root.to_string_lossy(),
    }))
}

async fn tools_apply_update(State(state): State<AppState>, auth: AuthContext, Json(body): Json<ApplyUpdateBody>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    if !body.confirm { return Err(ApiError::from_code("tools.confirm_required")); }
    let job_id = format!("upd-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    {
        let mut jobs = state.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(job_id.clone(), json!({ "id": job_id, "running": false, "status": "done", "log": "Running native serverhub-rs release binary" }));
    }
    Ok(Json(json!({ "ok": true, "job_id": job_id, "message": "Running native serverhub-rs release binary" })))
}

async fn tools_brew_upgrade(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<BrewUpgradeBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    if !body.confirm { return Err(ApiError::from_code("tools.confirm_required")); }
    let job_id = format!("brew-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let jid_bg = job_id.clone();
    let st_bg = state.clone();
    {
        let mut jobs = state.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(job_id.clone(), json!({ "id": job_id, "running": true, "status": "running", "log": "" }));
    }
    tokio::spawn(async move {
        let (rc, out, err) = run_cmd_raw("/opt/homebrew/bin/brew", &["upgrade"], 180).await;
        let mut jobs = st_bg.stack_jobs.jobs.lock().unwrap_or_else(|e| e.into_inner());
        jobs.insert(
            jid_bg.clone(),
            json!({
                "id": jid_bg,
                "running": false,
                "status": if rc == 0 { "done" } else { "error" },
                "log": format!("{out}{err}"),
            }),
        );
    });
    audit::record(&state.paths, "brew_upgrade", &auth.username, &auth.client_id, &[]);
    Ok(Json(json!({ "ok": true, "job_id": job_id })))
}

async fn tools_about(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let sys = collect_system_stats();
    Json(json!({
        "name": "ServerHub",
        "version": env!("CARGO_PKG_VERSION"),
        "backend": "rust",
        "host_ip": state.config.host_ip(),
        "platform": format!("macOS {} ({})", sys.os_version, sys.arch),
        "python": Value::Null,
        "base": state.paths.runtime_root.to_string_lossy(),
        "runtime_root": state.paths.runtime_root.to_string_lossy(),
        "tagline": "macOS Home Server Workbench & Service Panel",
        "credits": [],
        "links": [],
        "github": "",
        "system": sys,
    }))
}

async fn tools_agents(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let jobs = state.workloads.launchd.list_jobs(false).await;
    let items: Vec<Value> = jobs
        .values()
        .map(|j| {
            let mut interval_sec: Value = Value::Null;
            let mut calendar: Value = Value::Null;
            let mut program: String = String::new();
            let mut keep_alive = false;
            if let Some(ref pp) = j.plist_path {
                if let Ok(val) = plist::Value::from_file(pp) {
                    if let Some(d) = val.as_dictionary() {
                        if let Some(iv) = d.get("StartInterval").and_then(|v| v.as_signed_integer()) {
                            interval_sec = json!(iv);
                        }
                        if d.contains_key("StartCalendarInterval") {
                            calendar = json!("calendar");
                        }
                        keep_alive = d.get("KeepAlive").and_then(|v| v.as_boolean()).unwrap_or(false);
                        program = d
                            .get("ProgramArguments")
                            .and_then(|v| v.as_array())
                            .and_then(|a| a.first())
                            .and_then(|v| v.as_string())
                            .or_else(|| d.get("Program").and_then(|v| v.as_string()))
                            .unwrap_or("")
                            .to_string();
                    }
                }
            }
            json!({
                "label": j.label,
                "running": j.running,
                "pid": j.pid,
                "last_exit": j.last_exit,
                "plist": j.plist_path,
                "run_at_load": j.run_at_load,
                "keep_alive": keep_alive,
                "interval_sec": interval_sec,
                "calendar": calendar,
                "program": program,
            })
        })
        .collect();
    Json(json!({ "agents": items, "count": items.len(), "hint": "" }))
}

async fn tools_ports(State(_state): State<AppState>, _auth: AuthContext, Query(q): Query<LimitQuery>) -> Json<Value> {
    let (_, out, _) = run_cmd_raw("/usr/sbin/lsof", &["-nP", "-iTCP", "-sTCP:LISTEN"], 6).await;
    let lim = q.limit.clamp(10, 500);
    let mut items = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for ln in out.lines().skip(1) {
        if items.len() >= lim {
            break;
        }
        let cols: Vec<&str> = ln.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let cmd = cols[0];
        let pid = cols[1].parse::<u64>().unwrap_or(0);
        let user = cols[2];
        let name = cols[8];
        let port = name
            .rsplit(':')
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if port == 0 || !seen.insert((name.to_string(), pid)) {
            continue;
        }
        items.push(json!({
            "command": cmd,
            "process": cmd,
            "pid": pid,
            "user": user,
            "name": name,
            "port": port,
        }));
    }
    Json(json!({ "ports": items, "count": items.len() }))
}

async fn tools_docker_prune(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<DockerPruneBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    if !body.confirm { return Err(ApiError::from_code("tools.confirm_required")); }
    if crate::native::apple_container::is_apple_engine(&state) {
        let (ok, msg) = crate::routes::containers::apple_prune(&state, &body.what).await;
        let df = if ok {
            Some(crate::routes::containers::apple_df_payload(&state).await)
        } else {
            None
        };
        audit::record(&state.paths, "docker_pruned", &auth.username, &auth.client_id, &[("what", json!(body.what))]);
        return Ok(Json(json!({ "ok": ok, "what": body.what, "message": msg, "df": df })));
    }
    let sub = match body.what.as_str() {
        "images" => vec!["image", "prune", "-f"],
        "volumes" => vec!["volume", "prune", "-f"],
        "networks" => vec!["network", "prune", "-f"],
        _ => vec!["system", "prune", "-f"],
    };
    let bin = ["/opt/homebrew/bin/docker", "/usr/local/bin/docker"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file());
    let (rc, msg) = if let Some(b) = bin {
        let (rc, out, err) = run_cmd_raw(b, &sub, 60).await;
        (rc, format!("{out}{err}").trim().to_string())
    } else {
        (0, "No Docker binary found".to_string())
    };
    audit::record(&state.paths, "docker_pruned", &auth.username, &auth.client_id, &[("what", json!(body.what))]);
    Ok(Json(json!({ "ok": rc == 0, "message": msg })))
}

fn valid_net_target(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

async fn tools_net_ping(_auth: AuthContext, Json(body): Json<NetPingBody>) -> Result<Json<Value>, ApiError> {
    if !valid_net_target(&body.host) {
        return Err(ApiError::from_code("tools.bad_host"));
    }
    let cnt = body.count.clamp(1, 10).to_string();
    let (rc, out, err) = run_cmd_raw("/sbin/ping", &["-c", &cnt, body.host.trim()], 15).await;
    Ok(Json(json!({ "ok": rc == 0, "output": format!("{out}{err}").trim() })))
}

async fn tools_net_dns(_auth: AuthContext, Json(body): Json<NetDnsBody>) -> Result<Json<Value>, ApiError> {
    if !valid_net_target(&body.name) {
        return Err(ApiError::from_code("tools.bad_host"));
    }
    let host = body.name.trim();
    let args_a = ["+short", "A", host];
    let args_aaaa = ["+short", "AAAA", host];
    let ((rc_a, out_a, err_a), (_, out_aaaa, _)) = tokio::join!(
        run_cmd_raw("/usr/bin/dig", &args_a, 8),
        run_cmd_raw("/usr/bin/dig", &args_aaaa, 8),
    );
    let mut results = Vec::new();
    for ip in out_a.lines().map(str::trim).filter(|s| !s.is_empty()) {
        results.push(json!({ "family": "A", "ip": ip }));
    }
    for ip in out_aaaa.lines().map(str::trim).filter(|s| !s.is_empty()) {
        results.push(json!({ "family": "AAAA", "ip": ip }));
    }
    let combined = format!("{out_a}{out_aaaa}{err_a}").trim().to_string();
    Ok(Json(json!({
        "ok": rc_a == 0,
        "results": results,
        "dig": combined,
        "output": combined,
    })))
}

async fn tools_flush_dns(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin { return Err(ApiError::from_code("auth.admin_required")); }
    let (rc, out, err) = run_cmd_raw("/usr/bin/dscacheutil", &["-flushcache"], 8).await;
    Ok(Json(json!({ "ok": rc == 0, "message": format!("{out}{err}").trim() })))
}
