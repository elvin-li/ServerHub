use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::native::macos::collect_system_stats;
use crate::routes::status::MaintenanceRunner;
use crate::routes::storage::{collect_physical_disks, collect_volumes};
use crate::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Local;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const UPDATE_CACHE_TTL: Duration = Duration::from_secs(600);
const MACOS_CACHE_TTL: Duration = Duration::from_secs(3600);
const DEFAULT_GITHUB_REPO: &str = "elvin-li/ServerHub";

#[derive(Default)]
struct MacosCacheState {
    checked_at: Option<Instant>,
    value: Option<Value>,
    running: bool,
}

static GITHUB_CACHE: OnceLock<Mutex<Option<(Instant, Value)>>> = OnceLock::new();
static BREW_UPDATES_CACHE: OnceLock<Mutex<Option<(Instant, Value)>>> = OnceLock::new();
static MACOS_UPDATES_CACHE: OnceLock<Mutex<MacosCacheState>> = OnceLock::new();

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
    force: bool,
}

#[derive(Deserialize)]
pub struct ApplyUpdateBody {
    #[serde(default)]
    confirm: bool,
    #[serde(default)]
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

fn parse_version(raw: &str) -> Vec<u64> {
    raw.trim()
        .trim_start_matches(['v', 'V'])
        .split('.')
        .map(|seg| {
            let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u64>().unwrap_or(0)
        })
        .collect()
}

fn valid_release_tag(tag: &str) -> bool {
    let s = tag.trim();
    if s.is_empty() || s.len() > 64 || s.starts_with('-') {
        return false;
    }
    let body = s.strip_prefix(['v', 'V']).unwrap_or(s);
    body.chars().next().is_some_and(|c| c.is_ascii_digit())
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn parse_github_repo_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let rest = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("ssh://git@github.com/"))
        .or_else(|| trimmed.strip_prefix("git@github.com:"))?;
    let mut parts = rest.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    if owner.is_empty()
        || repo.is_empty()
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

async fn detect_github_repo(root: &Path) -> (String, String) {
    let root_s = root.to_string_lossy().to_string();
    for remote in ["github", "origin"] {
        let (rc, out, _) =
            run_cmd_raw("/usr/bin/git", &["-C", &root_s, "remote", "get-url", remote], 4).await;
        if rc == 0 {
            if let Some(repo) = parse_github_repo_from_url(&out) {
                return (remote.to_string(), repo);
            }
        }
    }
    ("origin".to_string(), DEFAULT_GITHUB_REPO.to_string())
}

fn github_empty(error: &str, repo: &str) -> Value {
    json!({
        "ok": false,
        "current": env!("CARGO_PKG_VERSION"),
        "latest": "",
        "tag": "",
        "html_url": "",
        "published_at": "",
        "notes": "",
        "update_available": false,
        "error": error,
        "repo": repo,
        "source": "release",
    })
}

fn release_from_payload(payload: &Value, repo: &str, source: &str) -> Option<Value> {
    let obj = payload.as_object()?;
    let tag = obj
        .get("tag_name")
        .or_else(|| obj.get("name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| valid_release_tag(s))?
        .to_string();
    let raw_html = obj
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let html_url = if raw_html.starts_with("https://github.com/") {
        raw_html.to_string()
    } else {
        format!("https://github.com/{repo}/releases/tag/{tag}")
    };
    let notes: String = obj
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(1500)
        .collect();
    let current = env!("CARGO_PKG_VERSION");
    let latest_raw = tag.trim_start_matches(['v', 'V']);
    let latest = if latest_raw.is_empty() {
        tag.as_str()
    } else {
        latest_raw
    };
    let newer = parse_version(latest) > parse_version(current);
    let published_at: String = obj
        .get("published_at")
        .or_else(|| obj.get("created_at"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(40)
        .collect();
    Some(json!({
        "ok": true,
        "current": current,
        "latest": latest,
        "tag": tag,
        "html_url": html_url,
        "published_at": published_at,
        "notes": notes,
        "update_available": newer,
        "error": "",
        "repo": repo,
        "source": source,
    }))
}

async fn github_get_json(url: &str) -> Result<(reqwest::StatusCode, Value), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(url)
        .header("User-Agent", format!("ServerHub/{}", env!("CARGO_PKG_VERSION")))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let val = resp.json::<Value>().await.unwrap_or(Value::Null);
    Ok((status, val))
}

async fn fetch_github_release(root: &Path, force: bool) -> (String, Value) {
    let (remote, repo) = detect_github_repo(root).await;
    if !force {
        let cache = GITHUB_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = cache.lock() {
            if let Some((at, val)) = guard.as_ref() {
                if at.elapsed() < UPDATE_CACHE_TTL {
                    return (remote, val.clone());
                }
            }
        }
    }
    let rel_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let result = match github_get_json(&rel_url).await {
        Ok((st, payload)) if st.is_success() => {
            release_from_payload(&payload, &repo, "release")
                .unwrap_or_else(|| github_empty("unreadable github release", &repo))
        }
        Ok((st, _)) if st == reqwest::StatusCode::NOT_FOUND => {
            let tags_url = format!("https://api.github.com/repos/{repo}/tags?per_page=5");
            match github_get_json(&tags_url).await {
                Ok((tst, tval)) if tst.is_success() => {
                    let first_tag = tval
                        .as_array()
                        .and_then(|arr| arr.first())
                        .and_then(|x| x.get("name"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    let fake = json!({
                        "tag_name": first_tag,
                        "html_url": format!("https://github.com/{repo}/releases/tag/{first_tag}"),
                        "body": "",
                    });
                    release_from_payload(&fake, &repo, "tag")
                        .unwrap_or_else(|| github_empty("no github releases or tags", &repo))
                }
                Ok((tst, _)) => github_empty(&format!("HTTP {tst}"), &repo),
                Err(e) => github_empty(&e, &repo),
            }
        }
        Ok((st, payload)) => {
            let msg = payload
                .get("message")
                .and_then(|v| v.as_str())
                .map(|m| m.chars().take(180).collect::<String>())
                .unwrap_or_else(|| format!("HTTP {st}"));
            github_empty(&msg, &repo)
        }
        Err(e) => github_empty(&e, &repo),
    };
    if result.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        let cache = GITHUB_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), result.clone()));
        }
    }
    (remote, result)
}

pub fn cached_github_update() -> Value {
    let Some(cache) = GITHUB_CACHE.get() else {
        return json!({});
    };
    if let Ok(guard) = cache.lock() {
        if let Some((_, val)) = guard.as_ref() {
            return val.clone();
        }
    }
    json!({})
}

fn find_brew_bin() -> Option<&'static str> {
    ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
}

async fn collect_brew_outdated(force: bool) -> Value {
    if !force {
        let cache = BREW_UPDATES_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = cache.lock() {
            if let Some((at, val)) = guard.as_ref() {
                if at.elapsed() < UPDATE_CACHE_TTL {
                    return val.clone();
                }
            }
        }
    }
    let Some(brew) = find_brew_bin() else {
        return json!({ "ok": false, "outdated": [], "count": 0, "raw": "" });
    };
    let (rc, out, err) = run_cmd_raw(brew, &["outdated", "--verbose"], 30).await;
    let all_lines: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let count = all_lines.len();
    let truncated: Vec<String> = all_lines.into_iter().take(40).collect();
    let val = json!({
        "ok": rc == 0,
        "outdated": truncated,
        "count": count,
        "raw": if rc == 0 { String::new() } else { err.chars().take(200).collect() },
    });
    if rc == 0 {
        let cache = BREW_UPDATES_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), val.clone()));
        }
    }
    val
}

fn parse_softwareupdate_output(rc: i32, out: &str, err: &str) -> Value {
    let mut lines = Vec::new();
    for raw in format!("{out}\n{err}").lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('*')
            || trimmed.starts_with("Title:")
            || trimmed.contains("No new software available")
        {
            lines.push(trimmed.to_string());
        }
    }
    let has_updates = lines.iter().any(|l| l.starts_with('*') || l.starts_with("Title:"));
    let raw_str = if lines.is_empty() {
        format!("{out}\n{err}").trim().chars().take(600).collect()
    } else {
        String::new()
    };
    json!({
        "ok": rc == 0,
        "checking": false,
        "lines": lines,
        "raw": raw_str,
        "has_updates": has_updates,
    })
}

async fn collect_macos_updates(force: bool) -> Value {
    if !Path::new("/usr/sbin/softwareupdate").is_file() {
        return json!({ "ok": true, "checking": false, "lines": [], "raw": "", "has_updates": false });
    }
    let cache = MACOS_UPDATES_CACHE.get_or_init(|| Mutex::new(MacosCacheState::default()));
    let should_spawn = {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if !force {
            if let (Some(at), Some(val)) = (guard.checked_at, guard.value.as_ref()) {
                if at.elapsed() < MACOS_CACHE_TTL {
                    return val.clone();
                }
            }
        }
        if guard.running {
            false
        } else {
            guard.running = true;
            true
        }
    };
    if should_spawn {
        tokio::spawn(async move {
            let (rc, out, err) = run_cmd_raw("/usr/sbin/softwareupdate", &["-l"], 150).await;
            let parsed = parse_softwareupdate_output(rc, &out, &err);
            let cache = MACOS_UPDATES_CACHE.get_or_init(|| Mutex::new(MacosCacheState::default()));
            let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            guard.checked_at = Some(Instant::now());
            guard.value = Some(parsed);
            guard.running = false;
        });
    }
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.running {
            if let Some(val) = guard.value.as_ref() {
                return val.clone();
            }
            break;
        }
    }
    json!({
        "ok": false,
        "checking": true,
        "lines": [],
        "raw": "checking",
        "has_updates": false,
    })
}

async fn git_checkout_dirty(root: &Path) -> (bool, bool) {
    if !root.join(".git").is_dir() {
        return (false, false);
    }
    let root_s = root.to_string_lossy().to_string();
    let (rc, out, err) = run_cmd_raw("/usr/bin/git", &["-C", &root_s, "status", "--porcelain"], 8).await;
    let dirty = rc != 0 || !out.trim().is_empty() || !err.trim().is_empty();
    (true, dirty)
}

async fn tools_updates(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<ForceQuery>,
) -> Json<Value> {
    let root = &state.paths.runtime_root;
    let ((_, mut github), brew, macos, (is_git, dirty)) = tokio::join!(
        fetch_github_release(root, q.force),
        collect_brew_outdated(q.force),
        collect_macos_updates(q.force),
        git_checkout_dirty(root),
    );
    if let Some(obj) = github.as_object_mut() {
        let avail = obj.get("ok").and_then(|v| v.as_bool()) == Some(true)
            && obj.get("update_available").and_then(|v| v.as_bool()) == Some(true)
            && is_git;
        obj.insert("git".to_string(), json!(is_git));
        obj.insert("dirty".to_string(), json!(dirty));
        obj.insert("can_apply".to_string(), json!(avail));
    }
    let ver = env!("CARGO_PKG_VERSION");
    Json(json!({
        "github": github,
        "brew": brew,
        "macos": macos,
        "hint": "",
        "version": ver,
        "runtime_root": state.paths.runtime_root.to_string_lossy(),
    }))
}

async fn tools_apply_update(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<ApplyUpdateBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !body.confirm {
        return Err(ApiError::from_code("tools.confirm_required"));
    }
    let root = &state.paths.runtime_root;
    if !root.join(".git").is_dir() {
        return Err(ApiError::from_code("tools.not_a_git_checkout"));
    }
    let (remote, gh) = fetch_github_release(root, true).await;
    if gh.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let err = gh.get("error").and_then(|v| v.as_str()).unwrap_or("github");
        return Err(ApiError::with_param("tools.github_unreachable", "error", err));
    }
    let tag = gh
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let update_available = gh
        .get("update_available")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !update_available || !valid_release_tag(&tag) {
        return Err(ApiError::from_code("tools.no_update"));
    }
    let (_, dirty) = git_checkout_dirty(root).await;
    if dirty && !body.stash {
        return Err(ApiError::from_code("tools.dirty_tree"));
    }
    let stash_step = if dirty && body.stash {
        "/usr/bin/git stash push -u -m serverhub-pre-update && "
    } else {
        ""
    };
    let q_root = shell_quote(&root.to_string_lossy());
    let q_remote = shell_quote(&remote);
    let q_tag = shell_quote(&tag);
    let cmd = format!(
        "set -euo pipefail; cd {q_root}; \
         {stash_step}\
         /usr/bin/git fetch --tags {q_remote}; \
         /usr/bin/git merge --ff-only {q_tag}; \
         export PATH=\"$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"; \
         if [ -f rust/Cargo.toml ] && command -v cargo >/dev/null 2>&1; then cargo build --release --manifest-path rust/Cargo.toml; fi; \
         if [ -f rust/target/release/serverhub-rs ]; then xattr -c rust/target/release/serverhub-rs 2>/dev/null || true; codesign --force --sign - rust/target/release/serverhub-rs 2>/dev/null || true; fi; \
         if [ -d /Applications/ServerHub.app ] && [ -x macos/build_app.sh ]; then ./macos/build_app.sh /Applications/ServerHub.app; fi; \
         uid=\"$(id -u)\"; \
         for lbl in com.elvin.serverhub local.serverhub.panel local.serverhub; do \
           if launchctl print \"gui/${{uid}}/${{lbl}}\" >/dev/null 2>&1; then \
             nohup /bin/sh -c \"sleep 2; launchctl kickstart -k \\\"gui/${{uid}}/${{lbl}}\\\"\" >/dev/null 2>&1 & \
           fi; \
         done"
    );
    MaintenanceRunner::spawn_job(
        Arc::clone(&state.maintenance),
        "panel-update".to_string(),
        cmd,
        900,
        state.config.maintenance_env(),
    )?;
    if let Some(cache) = GITHUB_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
    }
    audit::record(
        &state.paths,
        "panel_update",
        &auth.username,
        &auth.client_id,
        &[("tag", json!(tag)), ("stashed", json!(dirty && body.stash))],
    );
    let latest = gh.get("latest").cloned().unwrap_or(json!(""));
    Ok(Json(json!({
        "ok": true,
        "job_id": "panel-update",
        "tag": tag,
        "latest": latest,
        "stashed": dirty && body.stash,
        "message": format!("Updating to {tag}"),
    })))
}

async fn tools_brew_upgrade(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<BrewUpgradeBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !body.confirm {
        return Err(ApiError::from_code("tools.confirm_required"));
    }
    let Some(brew) = find_brew_bin() else {
        return Err(ApiError::from_code("tools.brew_busy"));
    };
    let cmd = format!("{} upgrade --quiet", shell_quote(brew));
    MaintenanceRunner::spawn_job(
        Arc::clone(&state.maintenance),
        "brew-upgrade".to_string(),
        cmd,
        1800,
        state.config.maintenance_env(),
    )?;
    if let Some(cache) = BREW_UPDATES_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
    }
    audit::record(&state.paths, "brew_upgrade", &auth.username, &auth.client_id, &[]);
    Ok(Json(json!({ "ok": true, "job_id": "brew-upgrade" })))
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
        "github": cached_github_update(),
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
