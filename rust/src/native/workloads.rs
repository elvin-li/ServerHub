use crate::config::{valid_service_id, ConfigStore, ProbeConfig, ServiceLink};
use crate::error::ApiError;
use crate::native::apple_container::AppleContainerClient;
use crate::native::launchd::{redact_secrets, LaunchdJob, LaunchdManager};
use crate::native::macos::{collect_system_stats, process_rss_bytes};
use crate::native::ports::PortScanner;
use crate::probe::{probe_one, run_probes, ProbeResult};
use chrono::Local;
use reqwest::Client;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;

const STATUS_TTL: Duration = Duration::from_secs(8);

struct CachedStatus {
    at: Instant,
    payload: Value,
}

pub struct WorkloadsEngine {
    pub config: Arc<ConfigStore>,
    pub launchd: Arc<LaunchdManager>,
    pub apple: Arc<AppleContainerClient>,
    pub ports: Arc<PortScanner>,
    http_client: Client,
    status_cache: Mutex<Option<CachedStatus>>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl WorkloadsEngine {
    pub fn new(
        config: Arc<ConfigStore>,
        launchd: Arc<LaunchdManager>,
        apple: Arc<AppleContainerClient>,
        ports: Arc<PortScanner>,
        http_client: Client,
    ) -> Self {
        Self {
            config,
            launchd,
            apple,
            ports,
            http_client,
            status_cache: Mutex::new(None),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn invalidate(&self) {
        if let Ok(mut g) = self.status_cache.lock() {
            *g = None;
        }
        self.launchd.invalidate();
        self.apple.invalidate();
    }

    pub fn cached_status(&self) -> Option<Value> {
        self.status_cache
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.payload.clone()))
    }

    pub async fn full_status(&self, force: bool) -> Value {
        if !force {
            if let Ok(g) = self.status_cache.lock() {
                if let Some(hit) = &*g {
                    if hit.at.elapsed() < STATUS_TTL {
                        return hit.payload.clone();
                    }
                }
            }
        }

        // Single-flight lock coalesces concurrent cold refreshes onto one subprocess sweep.
        let _refresh_guard = self.refresh_lock.lock().await;
        if !force {
            if let Ok(g) = self.status_cache.lock() {
                if let Some(hit) = &*g {
                    if hit.at.elapsed() < STATUS_TTL {
                        return hit.payload.clone();
                    }
                }
            }
        }

        let (launchd_jobs, port_snap, apple_inv) = tokio::join!(
            self.launchd.list_jobs(force),
            self.ports.snapshot(force),
            self.apple.inventory("containers", force),
        );

        let apple_map: HashMap<String, Value> = apple_inv
            .as_ref()
            .map(|rows| {
                rows.iter()
                    .filter_map(|r| {
                        r.get("name")
                            .and_then(|v| v.as_str())
                            .map(|n| (n.to_string(), r.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let engine_up = apple_inv.is_some();

        let overrides = self.config.overrides_map();
        let scripts = self.config.scripts();
        let mut flat: Vec<Map<String, Value>> = Vec::new();
        let mut claimed_ports: HashSet<u16> = HashSet::new();
        let mut claimed_names: HashSet<String> = HashSet::new();
        let mut probe_specs: Vec<(String, ProbeConfig)> = Vec::new();

        // 1. Configured scripts (including Apple containers & custom native scripts)
        for sc in &scripts {
            let sid = sc.id.trim().to_string();
            if sid.is_empty() {
                continue;
            }
            let ov = self.config.override_for(&sid);
            if ov.hide == Some(true) {
                continue;
            }
            claimed_names.insert(sid.clone());

            let mut ports: Vec<u16> = sc.ports.clone();
            if let Some(p) = sc.port {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            for p in &ov.ports {
                if !ports.contains(p) {
                    ports.push(*p);
                }
            }
            if let Some(p) = ov.port {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            for p in &ports {
                claimed_ports.insert(*p);
            }

            let mut row = Map::new();
            row.insert("id".to_string(), Value::String(sid.clone()));
            row.insert(
                "name".to_string(),
                Value::String(ov.name.clone().or(sc.name.clone()).unwrap_or_else(|| sid.clone())),
            );
            row.insert(
                "group".to_string(),
                Value::String(
                    ov.group
                        .clone()
                        .or(sc.group.clone())
                        .unwrap_or_else(|| "应用".to_string()),
                ),
            );
            row.insert("adopted".to_string(), Value::Bool(sc.adopted_from.is_some()));
            row.insert(
                "ports".to_string(),
                Value::Array(ports.iter().map(|p| json!(p)).collect()),
            );
            if let Some(p) = ports.first() {
                row.insert("port".to_string(), json!(p));
            }
            let url = ov
                .url
                .as_deref()
                .or(sc.url.as_deref())
                .map(|u| self.config.resolve_url(u));
            if let Some(u) = url {
                row.insert("url".to_string(), Value::String(u));
            }
            let merged_links = resolve_links(&self.config, &sc.links, &ov.links);
            row.insert(
                "links".to_string(),
                if merged_links.is_empty() {
                    Value::Null
                } else {
                    json!(merged_links)
                },
            );

            if let Some(ct_name) = sc.apple_container.as_deref() {
                row.insert("kind".to_string(), Value::String("container".to_string()));
                row.insert("backend".to_string(), Value::String("apple".to_string()));
                row.insert("apple_container".to_string(), Value::String(ct_name.to_string()));
                if !engine_up {
                    row.insert("state".to_string(), Value::String("warn".to_string()));
                    row.insert(
                        "detail".to_string(),
                        Value::String("Apple container engine unavailable".to_string()),
                    );
                    row.insert("actions".to_string(), json!(["logs"]));
                } else if let Some(ct) = apple_map.get(ct_name) {
                    let st_raw = ct.get("state").and_then(|v| v.as_str()).unwrap_or("stopped");
                    let (st, actions) = if st_raw == "running" {
                        ("ok", json!(["restart", "stop", "logs"]))
                    } else if st_raw == "stopped" {
                        ("stopped", json!(["start", "logs"]))
                    } else {
                        ("down", json!(["start", "logs"]))
                    };
                    let ip_txt = ct
                        .get("addresses")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let mem_mb = ct
                        .get("memory")
                        .and_then(|v| v.as_u64())
                        .map(|b| b / 1_048_576);
                    let mut detail_parts = vec![format!("Apple container: {st_raw}")];
                    if !ip_txt.is_empty() {
                        detail_parts.push(ip_txt.to_string());
                    }
                    if let Some(m) = mem_mb {
                        detail_parts.push(format!("{m} MiB"));
                    }
                    row.insert("state".to_string(), Value::String(st.to_string()));
                    row.insert("detail".to_string(), Value::String(detail_parts.join(" · ")));
                    row.insert("actions".to_string(), actions);
                    row.insert("meta".to_string(), ct.clone());
                } else {
                    row.insert("state".to_string(), Value::String("down".to_string()));
                    row.insert(
                        "detail".to_string(),
                        Value::String("Apple container: missing".to_string()),
                    );
                    row.insert("actions".to_string(), json!(["start"]));
                }
            } else {
                row.insert("kind".to_string(), Value::String("script".to_string()));
                let any_open = !ports.is_empty() && ports.iter().any(|p| port_snap.open_ports.contains(p));
                let state = if any_open { "ok" } else { "stopped" };
                let mut detail_bits = Vec::new();
                detail_bits.push(if state == "ok" { "Running" } else { "Stopped" }.to_string());
                if !ports.is_empty() {
                    detail_bits.push(
                        ports
                            .iter()
                            .map(|p| format!(":{p}"))
                            .collect::<Vec<_>>()
                            .join(" "),
                    );
                }
                let mut actions = Vec::new();
                if sc.start.is_some() && sc.stop.is_some() {
                    if state == "ok" {
                        actions.extend(["restart", "stop"]);
                    } else {
                        actions.push("start");
                    }
                }
                row.insert("state".to_string(), Value::String(state.to_string()));
                row.insert("detail".to_string(), Value::String(detail_bits.join(" · ")));
                row.insert("actions".to_string(), json!(actions));
            }

            if let Some(probe_cfg) = ov.probe.or(sc.probe.clone()) {
                probe_specs.push((sid.clone(), probe_cfg));
            }
            flat.push(row);
        }

        // 2. launchd agents
        let mut sorted_labels: Vec<String> = launchd_jobs.keys().cloned().collect();
        sorted_labels.sort();
        for lbl in sorted_labels {
            let Some(job) = launchd_jobs.get(&lbl) else {
                continue;
            };
            let ov = self.config.override_for(&lbl);
            if ov.hide == Some(true) {
                continue;
            }
            claimed_names.insert(lbl.clone());

            let mut ports = job
                .pid
                .and_then(|p| port_snap.by_pid.get(&p).cloned())
                .unwrap_or_default();
            for p in &ov.ports {
                if !ports.contains(p) {
                    ports.push(*p);
                }
            }
            if let Some(p) = ov.port {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
            ports.sort_unstable();
            ports.dedup();
            for p in &ports {
                claimed_ports.insert(*p);
            }

            let rss_bytes = job.pid.and_then(process_rss_bytes);
            let state = if job.running {
                "ok"
            } else if job.last_exit.unwrap_or(0) != 0 {
                "down"
            } else {
                "stopped"
            };

            let mut detail_parts = Vec::new();
            if let Some(pid) = job.pid {
                if pid > 0 {
                    detail_parts.push(format!("PID {pid}"));
                }
            }
            if let Some(rss) = rss_bytes {
                detail_parts.push(format!("{:.1} MiB", rss as f64 / 1_048_576.0));
            }
            if !ports.is_empty() {
                detail_parts.push(
                    ports
                        .iter()
                        .map(|p| format!(":{p}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            } else if !job.running {
                if let Some(code) = job.last_exit {
                    if code != 0 {
                        detail_parts.push(format!("exit {code}"));
                    } else {
                        detail_parts.push("Stopped".to_string());
                    }
                } else {
                    detail_parts.push("Stopped".to_string());
                }
            }

            let group = ov
                .group
                .clone()
                .unwrap_or_else(|| infer_launchd_group(&lbl).to_string());
            let name = ov.name.clone().unwrap_or_else(|| lbl.clone());
            let links = resolve_links(&self.config, &[], &ov.links);
            let url = ov
                .url
                .as_deref()
                .map(|u| self.config.resolve_url(u))
                .or_else(|| ports.first().map(|p| format!("http://{}:{p}", self.config.host_ip())));

            let mut row = Map::new();
            row.insert("id".to_string(), Value::String(lbl.clone()));
            row.insert("kind".to_string(), Value::String("launchd".to_string()));
            row.insert("name".to_string(), Value::String(name));
            row.insert("group".to_string(), Value::String(group));
            row.insert("state".to_string(), Value::String(state.to_string()));
            row.insert("detail".to_string(), Value::String(detail_parts.join(" · ")));
            if let Some(pid) = job.pid {
                row.insert("pid".to_string(), json!(pid));
            }
            if let Some(rss) = rss_bytes {
                row.insert("rss_bytes".to_string(), json!(rss));
            }
            if let Some(u) = url {
                row.insert("url".to_string(), Value::String(u));
            }
            row.insert(
                "links".to_string(),
                if links.is_empty() { Value::Null } else { json!(links) },
            );
            row.insert(
                "ports".to_string(),
                Value::Array(ports.iter().map(|p| json!(p)).collect()),
            );
            if let Some(p) = ports.first() {
                row.insert("port".to_string(), json!(p));
            }
            row.insert(
                "actions".to_string(),
                if job.running {
                    json!(["restart", "stop", "logs"])
                } else {
                    json!(["start", "logs"])
                },
            );
            row.insert(
                "meta".to_string(),
                json!({
                    "plist": job.plist_path,
                    "working_dir": job.working_dir,
                    "program_args": job.program_args,
                    "run_at_load": job.run_at_load,
                    "keep_alive": job.keep_alive,
                    "last_exit": job.last_exit,
                    "log_files": ov.log_files,
                }),
            );

            if let Some(probe_cfg) = ov.probe {
                probe_specs.push((lbl.clone(), probe_cfg));
            }
            flat.push(row);
        }

        // 3. Apple containers not already represented in scripts[]
        if let Some(ct_rows) = &apple_inv {
            for ct in ct_rows {
                let Some(cname) = ct.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if claimed_names.contains(cname)
                    || flat
                        .iter()
                        .any(|r| r.get("apple_container").and_then(|v| v.as_str()) == Some(cname))
                {
                    continue;
                }
                let sid = format!("apple.{cname}");
                let ov = self.config.override_for(&sid);
                if ov.hide == Some(true) {
                    continue;
                }
                let st_raw = ct.get("state").and_then(|v| v.as_str()).unwrap_or("stopped");
                let st = if st_raw == "running" { "ok" } else { "stopped" };
                let mut row = Map::new();
                row.insert("id".to_string(), Value::String(sid.clone()));
                row.insert("kind".to_string(), Value::String("container".to_string()));
                row.insert("backend".to_string(), Value::String("apple".to_string()));
                row.insert("apple_container".to_string(), Value::String(cname.to_string()));
                row.insert("name".to_string(), Value::String(ov.name.unwrap_or_else(|| cname.to_string())));
                row.insert("group".to_string(), Value::String(ov.group.unwrap_or_else(|| "Apple 容器".to_string())));
                row.insert("state".to_string(), Value::String(st.to_string()));
                row.insert("detail".to_string(), Value::String(format!("Apple container: {st_raw}")));
                row.insert("actions".to_string(), if st == "ok" { json!(["restart", "stop", "logs"]) } else { json!(["start", "logs"]) });
                row.insert("meta".to_string(), ct.clone());
                flat.push(row);
            }
        }

        // 4. Auto-discovered orphan TCP listeners
        let adaptive_on = self
            .config
            .settings()
            .get("adaptive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if adaptive_on {
            for lp in &port_snap.all {
                if claimed_ports.contains(&lp.port) || is_ephemeral_ignored_proc(&lp.process) {
                    continue;
                }
                let sid = format!("auto.port.{}", lp.port);
                if claimed_names.contains(&sid) || overrides.get(&sid).and_then(|v| v.get("hide")).and_then(|v| v.as_bool()) == Some(true) {
                    continue;
                }
                claimed_ports.insert(lp.port);
                let mut row = Map::new();
                row.insert("id".to_string(), Value::String(sid));
                row.insert("kind".to_string(), Value::String("auto".to_string()));
                row.insert("auto".to_string(), Value::Bool(true));
                row.insert("name".to_string(), Value::String(format!("{} (:{} )", lp.process, lp.port).replace(" )", ")")));
                row.insert("group".to_string(), Value::String("Auto-discovered".to_string()));
                row.insert("state".to_string(), Value::String("ok".to_string()));
                let rss = process_rss_bytes(lp.pid);
                let detail = if let Some(b) = rss {
                    format!("PID {} · {:.1} MiB · :{}", lp.pid, b as f64 / 1_048_576.0, lp.port)
                } else {
                    format!("PID {} · :{}", lp.pid, lp.port)
                };
                row.insert("detail".to_string(), Value::String(detail));
                row.insert("pid".to_string(), json!(lp.pid));
                if let Some(b) = rss {
                    row.insert("rss_bytes".to_string(), json!(b));
                }
                row.insert("port".to_string(), json!(lp.port));
                row.insert("ports".to_string(), json!([lp.port]));
                row.insert("actions".to_string(), json!([]));
                flat.push(row);
            }
        }

        // 5. Run all generalized declarative HTTP probes concurrently
        let probe_results = run_probes(&self.http_client, probe_specs).await;
        for row in &mut flat {
            let sid = row.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if let Some(pr) = probe_results.get(&sid) {
                let cur_state = row.get("state").and_then(|v| v.as_str()).unwrap_or("stopped");
                if pr.degraded && cur_state == "ok" {
                    row.insert("state".to_string(), Value::String("warn".to_string()));
                }
                if !pr.summary.is_empty() {
                    let old_detail = row.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                    let merged = if old_detail.is_empty() {
                        pr.summary.clone()
                    } else {
                        format!("{old_detail} · {}", pr.summary)
                    };
                    row.insert("detail".to_string(), Value::String(merged));
                }
                row.insert("probe".to_string(), serde_json::to_value(pr).unwrap_or(Value::Null));
            }
        }

        // 6. Group, count, and cache
        let mut counts_ok = 0usize;
        let mut counts_warn = 0usize;
        let mut counts_down = 0usize;
        let mut counts_stopped = 0usize;
        let mut counts_unknown = 0usize;
        let mut problems = Vec::new();
        let mut by_group: BTreeMap<String, Vec<Value>> = BTreeMap::new();

        for row in flat {
            let st = row.get("state").and_then(|v| v.as_str()).unwrap_or("unknown");
            match st {
                "ok" => counts_ok += 1,
                "warn" => counts_warn += 1,
                "down" => counts_down += 1,
                "stopped" => counts_stopped += 1,
                _ => counts_unknown += 1,
            }
            let val = Value::Object(row.clone());
            if st != "ok" && st != "stopped" && problems.len() < 30 {
                problems.push(val.clone());
            }
            let grp = row
                .get("group")
                .and_then(|v| v.as_str())
                .unwrap_or("Other")
                .to_string();
            by_group.entry(grp).or_default().push(val);
        }

        let mut order = self.config.groups_order();
        for extra in ["Apple 容器", "Auto-discovered"] {
            if !order.iter().any(|g| g == extra) {
                order.push(extra.to_string());
            }
        }
        let mut ordered_groups = Vec::new();
        for gname in order {
            if let Some(svcs) = by_group.remove(&gname) {
                ordered_groups.push(json!({ "group": gname, "services": svcs }));
            }
        }
        for (gname, svcs) in by_group {
            ordered_groups.push(json!({ "group": gname, "services": svcs }));
        }

        let settings = self.config.settings();
        let locale = settings
            .get("ui")
            .and_then(|v| v.get("locale"))
            .and_then(|v| v.as_str())
            .unwrap_or("zh-CN");
        let res_mode = settings
            .get("resource_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("low");

        let sys_stats = collect_system_stats();
        let quick_links = self.config.quick_links();
        let container_engine = settings
            .get("container_engine")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(if engine_up || std::path::Path::new("/opt/homebrew/bin/container").is_file() {
                "apple"
            } else {
                "docker"
            });
        let payload = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "ts": Local::now().format("%H:%M:%S").to_string(),
            "groups": ordered_groups,
            "system": sys_stats,
            "counts": {
                "ok": counts_ok,
                "warn": counts_warn,
                "down": counts_down,
                "stopped": counts_stopped,
                "unknown": counts_unknown,
            },
            "links": quick_links,
            "engine_up": engine_up,
            "container_engine": container_engine,
            "problems": problems,
            "service_total": counts_ok + counts_warn + counts_down + counts_stopped + counts_unknown,
            "adaptive": {
                "orphan_count": 0,
                "auto_labeled": 0,
            },
            "resource_mode": res_mode,
            "locale": locale,
            "panel_update": {},
        });

        if let Ok(mut g) = self.status_cache.lock() {
            *g = Some(CachedStatus {
                at: Instant::now(),
                payload: payload.clone(),
            });
        }
        payload
    }

    pub async fn find_service(&self, sid: &str, force: bool) -> Option<Value> {
        let status = self.full_status(force).await;
        let groups = status.get("groups")?.as_array()?;
        for g in groups {
            if let Some(svcs) = g.get("services").and_then(|v| v.as_array()) {
                for s in svcs {
                    if s.get("id").and_then(|v| v.as_str()) == Some(sid) {
                        return Some(s.clone());
                    }
                }
            }
        }
        None
    }

    pub async fn do_action(&self, sid: &str, action: &str) -> Result<String, ApiError> {
        if !valid_service_id(sid) {
            return Err(ApiError::with_param("services.not_found", "id", sid));
        }
        if !matches!(action, "start" | "stop" | "restart" | "run" | "pause" | "unpause" | "remove" | "kill") {
            return Err(ApiError::with_param("services.bad_action", "action", action));
        }
        let mapped_action = match action {
            "run" => "start",
            "kill" => "stop",
            other => other,
        };

        // 1. Check Apple container or managed script
        if let Some(sc) = self.config.scripts().into_iter().find(|s| s.id == sid) {
            if let Some(ct_name) = sc.apple_container.as_deref() {
                let res = self
                    .apple
                    .container_action(ct_name, mapped_action)
                    .await
                    .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?;
                self.invalidate();
                return Ok(res);
            }
            let cmd_opt = match mapped_action {
                "start" => sc.start.clone(),
                "stop" => sc.stop.clone(),
                "restart" => {
                    if let Some(stop_cmd) = sc.stop.clone() {
                        let _ = run_shell_command(&stop_cmd, 60).await;
                    }
                    sc.start.clone()
                }
                _ => None,
            };
            let Some(cmd_line) = cmd_opt else {
                return Err(ApiError::with_param("services.bad_action", "action", action));
            };
            let res = run_shell_command(&cmd_line, 90)
                .await
                .map_err(|e| ApiError::with_detail("services.bad_action", e))?;
            self.invalidate();
            return Ok(res);
        }

        // 2. Standalone Apple container `apple.<name>`
        if let Some(ct_name) = sid.strip_prefix("apple.") {
            let res = self
                .apple
                .container_action(ct_name, mapped_action)
                .await
                .map_err(|e| ApiError::with_detail("container.apple_action_failed", e))?;
            self.invalidate();
            return Ok(res);
        }

        // 3. launchd job
        let jobs = self.launchd.list_jobs(false).await;
        if jobs.contains_key(sid) {
            let res = self
                .launchd
                .run_action(sid, mapped_action)
                .await
                .map_err(|e| ApiError::with_detail("services.bad_action", e))?;
            self.invalidate();
            return Ok(res);
        }

        Err(ApiError::with_param("services.not_found", "id", sid))
    }

    pub async fn service_logs(&self, sid: &str, lines: usize) -> Result<String, ApiError> {
        let ov = self.config.override_for(sid);
        if let Some(svc) = self.find_service(sid, false).await {
            if let Some(ct_name) = svc.get("apple_container").and_then(|v| v.as_str()) {
                let raw = self
                    .apple
                    .container_logs(ct_name, lines)
                    .await
                    .map_err(|e| ApiError::with_detail("container.apple_logs_unavailable", e))?;
                return Ok(redact_secrets(&raw));
            }
        }
        let jobs = self.launchd.list_jobs(false).await;
        if let Some(job) = jobs.get(sid) {
            return Ok(self.launchd.read_logs(job, &ov.log_files, lines));
        }
        if !ov.log_files.is_empty() {
            let dummy = LaunchdJob {
                label: sid.to_string(),
                pid: None,
                last_exit: None,
                running: false,
                program_args: Vec::new(),
                working_dir: None,
                stdout_path: None,
                stderr_path: None,
                run_at_load: false,
                keep_alive: false,
                plist_path: None,
            };
            return Ok(self.launchd.read_logs(&dummy, &ov.log_files, lines));
        }
        Err(ApiError::with_param("services.not_found", "id", sid))
    }

    pub async fn resolve_log_paths(&self, sid: &str) -> Vec<PathBuf> {
        let ov = self.config.override_for(sid);
        let jobs = self.launchd.list_jobs(false).await;
        if let Some(job) = jobs.get(sid) {
            return self.launchd.resolve_log_paths(job, &ov.log_files);
        }
        Vec::new()
    }

    pub async fn run_probe_for_service(&self, sid: &str) -> Option<ProbeResult> {
        let ov = self.config.override_for(sid);
        let probe_cfg = ov.probe.or_else(|| {
            self.config
                .scripts()
                .into_iter()
                .find(|s| s.id == sid)
                .and_then(|s| s.probe)
        })?;
        Some(probe_one(&self.http_client, &probe_cfg).await)
    }

    pub fn find_probe_config(&self, sid: &str) -> Option<ProbeConfig> {
        let ov = self.config.override_for(sid);
        ov.probe.or_else(|| {
            self.config
                .scripts()
                .into_iter()
                .find(|s| s.id == sid)
                .and_then(|s| s.probe)
        })
    }
}

fn resolve_links(cfg: &ConfigStore, base: &[ServiceLink], ov: &[ServiceLink]) -> Vec<ServiceLink> {
    let src = if ov.is_empty() { base } else { ov };
    src.iter()
        .map(|l| ServiceLink {
            name: l.name.clone(),
            url: cfg.resolve_url(&l.url),
        })
        .collect()
}

fn infer_launchd_group(label: &str) -> &'static str {
    if label.starts_with("com.gravity.") {
        "Gravity 量化"
    } else if label.starts_with("com.homeassistant.") || label == "local.xiaomihub" || label == "local.music-assistant" {
        "智能家居"
    } else if label.contains("sub2api") || label.contains("perplexity") || label.contains("mlx") {
        "AI 服务"
    } else if label.contains("cloudflared") || label.contains("nginx") {
        "网关"
    } else if label.contains("scheduler") || label.contains("watchdog") || label.contains("logrotate") || label.contains("backup") {
        "定时任务"
    } else {
        "原生服务"
    }
}

fn is_ephemeral_ignored_proc(proc_name: &str) -> bool {
    matches!(
        proc_name,
        "ControlCe" | "rapportd" | "sharingd" | "identitys" | "AirPlayXP"
    )
}

async fn run_shell_command(cmd_line: &str, timeout_secs: u64) -> Result<String, String> {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", cmd_line])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| format!("command timed out after {timeout_secs}s"))?
        .map_err(|e| format!("failed to spawn shell: {e}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(combined.trim().to_string())
    } else {
        Err(combined.trim().to_string())
    }
}
