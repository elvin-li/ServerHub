use crate::config::{valid_service_id, ConfigStore, ProbeConfig, ScriptEntry, ServiceLink, ServiceOverride};
use crate::error::ApiError;
use crate::native::apple_container::AppleContainerClient;
use crate::native::launchd::{redact_secrets, LaunchdJob, LaunchdManager};
use crate::native::macos::{collect_system_stats, process_task_stats};
use crate::native::ports::{ListeningPort, PortScanner};
use crate::probe::{probe_one, run_probes, ProbeResult};
use chrono::Local;
use reqwest::Client;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;

const STATUS_TTL: Duration = Duration::from_secs(8);
const TELEMETRY_MAX_SAMPLES: usize = 24;
const TELEMETRY_SAMPLE_MIN_GAP: Duration = Duration::from_secs(10);
const ORPHAN_GROUP_NAME: &str = "自动发现";

#[derive(Clone, Copy, Debug)]
struct TelemetrySample {
    ts: i64,
    rss_mib_x10: u32,
    cpu_x10: u16,
}

#[derive(Default)]
struct ServiceTelemetryState {
    last_pid: Option<i32>,
    last_cpu_ns: u64,
    last_sample_at: Option<Instant>,
    last_cpu_pct: Option<f64>,
    last_ring_at: Option<Instant>,
    samples: VecDeque<TelemetrySample>,
}

#[derive(Default)]
struct TelemetryRing {
    services: HashMap<String, ServiceTelemetryState>,
}

impl TelemetryRing {
    fn record(
        &mut self,
        sid: &str,
        pid: Option<i32>,
        rss_bytes: Option<u64>,
        cpu_ns: Option<u64>,
        direct_cpu_pct: Option<f64>,
    ) -> (Option<f64>, Vec<f64>) {
        let now_inst = Instant::now();
        let entry = self.services.entry(sid.to_string()).or_default();
        let mut cpu_pct = direct_cpu_pct.map(|v| (v * 10.0).round() / 10.0);

        if cpu_pct.is_none() {
            if let (Some(p), Some(ns)) = (pid.filter(|p| *p > 0), cpu_ns) {
                if entry.last_pid == Some(p) {
                    if let Some(prev_at) = entry.last_sample_at {
                        let elapsed = now_inst.saturating_duration_since(prev_at).as_secs_f64();
                        if elapsed >= 1.0 && ns >= entry.last_cpu_ns {
                            let d_ns = (ns - entry.last_cpu_ns) as f64;
                            let pct = ((d_ns / (elapsed * 1_000_000_000.0)) * 100.0)
                                .clamp(0.0, 1600.0);
                            let rounded = (pct * 10.0).round() / 10.0;
                            cpu_pct = Some(rounded);
                            entry.last_cpu_pct = cpu_pct;
                            entry.last_cpu_ns = ns;
                            entry.last_sample_at = Some(now_inst);
                        } else {
                            cpu_pct = entry.last_cpu_pct;
                        }
                    }
                } else {
                    entry.last_pid = Some(p);
                    entry.last_cpu_ns = ns;
                    entry.last_sample_at = Some(now_inst);
                    entry.last_cpu_pct = None;
                }
            } else {
                entry.last_pid = None;
                entry.last_cpu_ns = 0;
                entry.last_sample_at = None;
                entry.last_cpu_pct = None;
            }
        } else {
            entry.last_cpu_pct = cpu_pct;
        }

        let should_push = (rss_bytes.is_some() || cpu_pct.is_some())
            && (entry.samples.is_empty()
                || entry
                    .last_ring_at
                    .map(|at| now_inst.saturating_duration_since(at) >= TELEMETRY_SAMPLE_MIN_GAP)
                    .unwrap_or(true));
        if should_push {
            let rss_mib_x10 = rss_bytes
                .map(|b| (((b as f64 / 1_048_576.0) * 10.0).round()).clamp(0.0, u32::MAX as f64) as u32)
                .unwrap_or(0);
            let cpu_x10 = cpu_pct
                .map(|c| ((c * 10.0).round()).clamp(0.0, u16::MAX as f64) as u16)
                .unwrap_or(0);
            if entry.samples.len() >= TELEMETRY_MAX_SAMPLES {
                entry.samples.pop_front();
            }
            entry.samples.push_back(TelemetrySample {
                ts: chrono::Utc::now().timestamp(),
                rss_mib_x10,
                cpu_x10,
            });
            entry.last_ring_at = Some(now_inst);
        }

        let spark = if entry.samples.len() >= 2 {
            let skip = entry.samples.len().saturating_sub(16);
            entry
                .samples
                .iter()
                .skip(skip)
                .map(|s| s.rss_mib_x10 as f64 / 10.0)
                .collect()
        } else {
            Vec::new()
        };
        (cpu_pct, spark)
    }

    fn prune_missing(&mut self, active_ids: &HashSet<String>) {
        self.services.retain(|id, _| active_ids.contains(id));
    }

    fn history(&self, sid: &str) -> Vec<Value> {
        let Some(entry) = self.services.get(sid) else {
            return Vec::new();
        };
        entry
            .samples
            .iter()
            .map(|s| {
                json!({
                    "ts": s.ts,
                    "rss_mib": s.rss_mib_x10 as f64 / 10.0,
                    "cpu_pct": s.cpu_x10 as f64 / 10.0,
                })
            })
            .collect()
    }
}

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
    telemetry: Mutex<TelemetryRing>,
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
            telemetry: Mutex::new(TelemetryRing::default()),
        }
    }

    pub fn service_telemetry_history(&self, sid: &str) -> Vec<Value> {
        self.telemetry
            .lock()
            .map(|ring| ring.history(sid))
            .unwrap_or_default()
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

        let now_ts = chrono::Utc::now().timestamp();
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
            if ov.hide == Some(true) {
                continue;
            }
            claimed_names.insert(sid.clone());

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
                        .unwrap_or_else(|| "家庭应用".to_string()),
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
                    let mem_bytes = if st == "ok" {
                        ct.get("memory_used")
                            .and_then(|v| v.as_u64())
                            .or_else(|| ct.get("memory").and_then(|v| v.as_u64()))
                    } else {
                        None
                    };
                    let mem_mb = mem_bytes.map(|b| b as f64 / 1_048_576.0);
                    let direct_cpu = ct.get("cpu_pct_num").and_then(|v| v.as_f64());
                    let threads = ct.get("num_processes").and_then(|v| v.as_u64());
                    let mut detail_parts = vec![format!("Apple container: {st_raw}")];
                    if !ip_txt.is_empty() {
                        detail_parts.push(ip_txt.to_string());
                    }
                    if let Some(m) = mem_mb {
                        detail_parts.push(format!("{m:.1} MiB"));
                    }
                    row.insert("state".to_string(), Value::String(st.to_string()));
                    row.insert("detail".to_string(), Value::String(detail_parts.join(" · ")));
                    row.insert("actions".to_string(), actions);
                    if let Some(b) = mem_bytes.filter(|b| *b > 0) {
                        row.insert("rss_bytes".to_string(), json!(b));
                    }
                    if let Some(t) = threads {
                        row.insert("threads".to_string(), json!(t));
                    }
                    if st == "ok" {
                        let (cpu_pct, spark) = self
                            .telemetry
                            .lock()
                            .map(|mut ring| ring.record(&sid, None, mem_bytes, None, direct_cpu))
                            .unwrap_or((direct_cpu, Vec::new()));
                        if let Some(c) = cpu_pct {
                            row.insert("cpu_pct".to_string(), json!(c));
                        }
                        if !spark.is_empty() {
                            row.insert("rss_spark".to_string(), json!(spark));
                        }
                    }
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
                let matched_pids: Vec<i32> = {
                    let mut pids: Vec<i32> = port_snap
                        .all
                        .iter()
                        .filter(|lp| ports.contains(&lp.port))
                        .map(|lp| lp.pid)
                        .filter(|p| *p > 0)
                        .collect();
                    pids.sort_unstable();
                    pids.dedup();
                    pids
                };
                let primary_pid = matched_pids.first().copied();
                let mut total_rss = 0u64;
                let mut total_cpu_ns = 0u64;
                let mut total_threads = 0u32;
                let mut got_stats = false;
                for pid in &matched_pids {
                    if let Some(st) = process_task_stats(*pid) {
                        got_stats = true;
                        total_rss = total_rss.saturating_add(st.rss_bytes);
                        total_cpu_ns = total_cpu_ns.saturating_add(st.cpu_ns);
                        total_threads = total_threads.saturating_add(st.threads);
                    }
                }
                let rss_opt = got_stats.then_some(total_rss);
                let cpu_ns_opt = got_stats.then_some(total_cpu_ns);

                let mut detail_bits = Vec::new();
                if let Some(pid) = primary_pid {
                    detail_bits.push(format!("PID {pid}"));
                } else {
                    detail_bits.push(if state == "ok" { "Running" } else { "Stopped" }.to_string());
                }
                if let Some(rss) = rss_opt.filter(|r| *r > 0) {
                    detail_bits.push(format!("{:.1} MiB", rss as f64 / 1_048_576.0));
                }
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
                if let Some(pid) = primary_pid {
                    row.insert("pid".to_string(), json!(pid));
                }
                if let Some(rss) = rss_opt.filter(|r| *r > 0) {
                    row.insert("rss_bytes".to_string(), json!(rss));
                }
                if got_stats && total_threads > 0 {
                    row.insert("threads".to_string(), json!(total_threads));
                }
                let (cpu_pct, spark) = self
                    .telemetry
                    .lock()
                    .map(|mut ring| ring.record(&sid, primary_pid, rss_opt, cpu_ns_opt, None))
                    .unwrap_or((None, Vec::new()));
                if let Some(c) = cpu_pct {
                    row.insert("cpu_pct".to_string(), json!(c));
                }
                if !spark.is_empty() {
                    row.insert("rss_spark".to_string(), json!(spark));
                }
                row.insert("state".to_string(), Value::String(state.to_string()));
                row.insert("detail".to_string(), Value::String(detail_bits.join(" · ")));
                row.insert("actions".to_string(), json!(actions));
            }

            let (paused, _) = effective_monitor_paused(&ov, now_ts);
            if !paused {
                if let Some(probe_cfg) = ov.probe.or(sc.probe.clone()) {
                    probe_specs.push((sid.clone(), probe_cfg));
                }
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
            if ov.hide == Some(true) {
                continue;
            }
            claimed_names.insert(lbl.clone());

            let task_stats = job.pid.and_then(process_task_stats);
            let rss_bytes = task_stats.map(|s| s.rss_bytes);
            let cpu_ns = task_stats.map(|s| s.cpu_ns);
            let threads = task_stats.map(|s| s.threads);
            let (cpu_pct, spark) = self
                .telemetry
                .lock()
                .map(|mut ring| ring.record(&lbl, job.pid, rss_bytes, cpu_ns, None))
                .unwrap_or((None, Vec::new()));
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
            if let Some(c) = cpu_pct {
                row.insert("cpu_pct".to_string(), json!(c));
            }
            if let Some(t) = threads.filter(|t| *t > 0) {
                row.insert("threads".to_string(), json!(t));
            }
            if !spark.is_empty() {
                row.insert("rss_spark".to_string(), json!(spark));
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
                    "disabled": job.disabled,
                    "start_interval": job.start_interval,
                    "last_exit": job.last_exit,
                    "log_files": ov.log_files,
                }),
            );

            let (paused, _) = effective_monitor_paused(&ov, now_ts);
            if !paused {
                if let Some(probe_cfg) = ov.probe {
                    probe_specs.push((lbl.clone(), probe_cfg));
                }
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
                let mem_bytes = if st == "ok" {
                    ct.get("memory_used")
                        .and_then(|v| v.as_u64())
                        .or_else(|| ct.get("memory").and_then(|v| v.as_u64()))
                } else {
                    None
                };
                let direct_cpu = ct.get("cpu_pct_num").and_then(|v| v.as_f64());
                let threads = ct.get("num_processes").and_then(|v| v.as_u64());
                let mut row = Map::new();
                row.insert("id".to_string(), Value::String(sid.clone()));
                row.insert("kind".to_string(), Value::String("container".to_string()));
                row.insert("backend".to_string(), Value::String("apple".to_string()));
                row.insert("apple_container".to_string(), Value::String(cname.to_string()));
                row.insert("name".to_string(), Value::String(ov.name.unwrap_or_else(|| cname.to_string())));
                row.insert("group".to_string(), Value::String(ov.group.unwrap_or_else(|| "数据与监控".to_string())));
                row.insert("state".to_string(), Value::String(st.to_string()));
                let mut detail_parts = vec![format!("Apple container: {st_raw}")];
                if let Some(b) = mem_bytes.filter(|b| *b > 0) {
                    row.insert("rss_bytes".to_string(), json!(b));
                    detail_parts.push(format!("{:.1} MiB", b as f64 / 1_048_576.0));
                }
                if let Some(t) = threads {
                    row.insert("threads".to_string(), json!(t));
                }
                if st == "ok" {
                    let (cpu_pct, spark) = self
                        .telemetry
                        .lock()
                        .map(|mut ring| ring.record(&sid, None, mem_bytes, None, direct_cpu))
                        .unwrap_or((direct_cpu, Vec::new()));
                    if let Some(c) = cpu_pct {
                        row.insert("cpu_pct".to_string(), json!(c));
                    }
                    if !spark.is_empty() {
                        row.insert("rss_spark".to_string(), json!(spark));
                    }
                }
                row.insert("detail".to_string(), Value::String(detail_parts.join(" · ")));
                row.insert("actions".to_string(), if st == "ok" { json!(["restart", "stop", "logs"]) } else { json!(["start", "logs"]) });
                row.insert("meta".to_string(), ct.clone());
                flat.push(row);
            }
        }

        // 4. Auto-discovered orphan TCP listeners (coalesced per PID, filtering ephemeral & desktop noise)
        let adaptive_on = self
            .config
            .settings()
            .get("adaptive")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mut orphan_count = 0usize;
        if adaptive_on {
            for row in build_orphan_rows(
                &port_snap.all,
                &mut claimed_ports,
                &claimed_names,
                &overrides,
            ) {
                let sid = row
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let pid = row.get("pid").and_then(|v| v.as_i64()).map(|v| v as i32);
                let rss = row.get("rss_bytes").and_then(|v| v.as_u64());
                let cpu_ns = row.get("_cpu_ns").and_then(|v| v.as_u64());
                let mut clean_row = row;
                clean_row.remove("_cpu_ns");
                let (cpu_pct, spark) = self
                    .telemetry
                    .lock()
                    .map(|mut ring| ring.record(&sid, pid, rss, cpu_ns, None))
                    .unwrap_or((None, Vec::new()));
                if let Some(c) = cpu_pct {
                    clean_row.insert("cpu_pct".to_string(), json!(c));
                }
                if !spark.is_empty() {
                    clean_row.insert("rss_spark".to_string(), json!(spark));
                }
                orphan_count += 1;
                flat.push(clean_row);
            }
        }

        let active_ids: HashSet<String> = flat
            .iter()
            .filter_map(|r| r.get("id").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        if let Ok(mut ring) = self.telemetry.lock() {
            ring.prune_missing(&active_ids);
        }

        for row in &mut flat {
            let sid = row.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let ov = self.config.override_for(&sid);
            let job_opt = launchd_jobs.get(&sid);
            apply_policy_and_pause(row, &ov, job_opt, now_ts);
        }

        // Reconcile container <-> native migrations and missing container/script configs
        let mut reconcile_items = reconcile_workloads_rows(
            &mut flat,
            &overrides,
            &scripts,
            &apple_map,
            engine_up,
        );
        let auto_reconcile = self
            .config
            .settings()
            .get("auto_reconcile")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if auto_reconcile && engine_up {
            let mut pruned_old_ids: HashSet<String> = HashSet::new();
            for item in &reconcile_items {
                if item.get("auto_prunable").and_then(|v| v.as_bool()) == Some(true) {
                    if let Some(old_id) = item.get("old_id").and_then(|v| v.as_str()) {
                        let new_id = item.get("new_id").and_then(|v| v.as_str());
                        if self.persist_reconcile_entry(old_id, new_id).is_ok() {
                            pruned_old_ids.insert(old_id.to_string());
                        }
                    }
                }
            }
            if !pruned_old_ids.is_empty() {
                flat.retain(|row| {
                    row.get("id")
                        .and_then(|v| v.as_str())
                        .map(|id| !pruned_old_ids.contains(id))
                        .unwrap_or(true)
                });
                reconcile_items.retain(|item| {
                    item.get("old_id")
                        .and_then(|v| v.as_str())
                        .map(|id| !pruned_old_ids.contains(id))
                        .unwrap_or(true)
                });
            }
        }

        // 5. Run all generalized declarative HTTP probes concurrently (paused rows already skipped)
        let probe_results = run_probes(&self.http_client, probe_specs).await;
        for row in &mut flat {
            let sid = row.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let is_paused = row.get("monitor_paused").and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(pr) = probe_results.get(&sid) {
                let cur_state = row.get("state").and_then(|v| v.as_str()).unwrap_or("stopped");
                if !is_paused && pr.degraded && cur_state == "ok" {
                    row.insert("state".to_string(), Value::String("warn".to_string()));
                }
                row.insert("probe".to_string(), serde_json::to_value(pr).unwrap_or(Value::Null));
            }
        }

        // 6. Group, aggregate telemetry, and cache
        let mut counts_ok = 0usize;
        let mut counts_warn = 0usize;
        let mut counts_down = 0usize;
        let mut counts_stopped = 0usize;
        let mut counts_unknown = 0usize;
        let mut counts_paused = 0usize;
        let mut managed_rss_bytes = 0u64;
        let mut managed_cpu_sum = 0f64;
        let mut active_pids = 0usize;
        let mut problems = Vec::new();
        let mut by_group: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let mut top_candidates: Vec<(u64, Value)> = Vec::new();

        for row in flat {
            let st = row.get("state").and_then(|v| v.as_str()).unwrap_or("unknown");
            let is_paused = row.get("monitor_paused").and_then(|v| v.as_bool()).unwrap_or(false);
            if is_paused {
                counts_paused += 1;
            }
            match st {
                "ok" => counts_ok += 1,
                "warn" => counts_warn += 1,
                "down" => counts_down += 1,
                "stopped" => counts_stopped += 1,
                _ => counts_unknown += 1,
            }
            let rss = row.get("rss_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            managed_rss_bytes = managed_rss_bytes.saturating_add(rss);
            if let Some(cpu) = row.get("cpu_pct").and_then(|v| v.as_f64()) {
                if cpu.is_finite() && cpu > 0.0 {
                    managed_cpu_sum += cpu;
                }
            }
            if row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0) > 0
                || (row.get("kind").and_then(|v| v.as_str()) == Some("container") && st == "ok")
            {
                active_pids += 1;
            }
            let grp = row
                .get("group")
                .and_then(|v| v.as_str())
                .unwrap_or("家庭应用")
                .to_string();
            if rss > 0 {
                top_candidates.push((
                    rss,
                    json!({
                        "id": row.get("id").cloned().unwrap_or(Value::Null),
                        "name": row.get("name").cloned().unwrap_or(Value::Null),
                        "group": grp,
                        "state": st,
                        "rss_bytes": rss,
                        "cpu_pct": row.get("cpu_pct").cloned().unwrap_or(Value::Null),
                    }),
                ));
            }
            let val = Value::Object(row.clone());
            let is_stale_or_superseded = row.get("superseded_by").is_some() || row.get("stale_reason").is_some();
            if !is_paused && !is_stale_or_superseded && st != "ok" && st != "stopped" && problems.len() < 30 {
                problems.push(val.clone());
            }
            by_group.entry(grp).or_default().push(val);
        }

        top_candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
        let top_memory: Vec<Value> = top_candidates.into_iter().take(6).map(|(_, v)| v).collect();

        let mut order = self.config.groups_order();
        for extra in [ORPHAN_GROUP_NAME, "Auto-discovered", "数据与监控"] {
            if !order.iter().any(|g| g == extra) {
                order.push(extra.to_string());
            }
        }
        let mut ordered_groups = Vec::new();
        let mut group_memory = Vec::new();
        let mut push_group = |gname: String, svcs: Vec<Value>| {
            let mut grp_rss = 0u64;
            let mut grp_ok = 0usize;
            for s in &svcs {
                grp_rss = grp_rss.saturating_add(s.get("rss_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
                if s.get("state").and_then(|v| v.as_str()) == Some("ok") {
                    grp_ok += 1;
                }
            }
            let total_count = svcs.len();
            group_memory.push(json!({
                "group": gname,
                "rss_bytes": grp_rss,
                "count": total_count,
                "ok_count": grp_ok,
            }));
            ordered_groups.push(json!({
                "group": gname,
                "rss_bytes": grp_rss,
                "ok_count": grp_ok,
                "total_count": total_count,
                "services": svcs,
            }));
        };
        for gname in order {
            if let Some(svcs) = by_group.remove(&gname) {
                push_group(gname, svcs);
            }
        }
        for (gname, svcs) in by_group {
            push_group(gname, svcs);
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
                "paused": counts_paused,
            },
            "links": quick_links,
            "engine_up": engine_up,
            "container_engine": container_engine,
            "problems": problems,
            "service_total": counts_ok + counts_warn + counts_down + counts_stopped + counts_unknown,
            "adaptive": {
                "orphan_count": orphan_count,
                "auto_labeled": 0,
            },
            "telemetry": {
                "managed_rss_bytes": managed_rss_bytes,
                "managed_cpu_pct": (managed_cpu_sum * 10.0).round() / 10.0,
                "active_pids": active_pids,
                "group_memory": group_memory,
                "top_memory": top_memory,
            },
            "resource_mode": res_mode,
            "locale": locale,
            "reconcile": {
                "count": reconcile_items.len(),
                "items": reconcile_items,
            },
            "panel_update": crate::routes::tools::cached_github_update(),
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

        let jobs_for_policy = self.launchd.list_jobs(false).await;
        if matches!(mapped_action, "start" | "restart") {
            let ov = self.config.override_for(sid);
            if effective_run_policy(&ov, jobs_for_policy.get(sid)) == "disabled" {
                return Err(ApiError::from_code("services.policy_disabled"));
            }
        }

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
                disabled: false,
                start_interval: None,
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

    pub fn persist_reconcile_entry(
        &self,
        old_id: &str,
        new_id: Option<&str>,
    ) -> Result<Value, String> {
        let old_owned = old_id.to_string();
        let new_owned = new_id.map(str::trim).filter(|s| !s.is_empty() && *s != old_id).map(str::to_string);
        let migrated_keys = Arc::new(Mutex::new(Vec::<String>::new()));
        let mk_ref = Arc::clone(&migrated_keys);
        let removed_flag = Arc::new(Mutex::new(false));
        let rf_ref = Arc::clone(&removed_flag);

        self.config
            .mutate(move |doc| {
                let root = doc.as_object_mut().expect("root");
                let mut old_script_obj: Option<Map<String, Value>> = None;
                if let Some(arr) = root.get_mut("scripts").and_then(|v| v.as_array_mut()) {
                    if let Some(pos) = arr
                        .iter()
                        .position(|item| item.get("id").and_then(|v| v.as_str()) == Some(old_owned.as_str()))
                    {
                        let removed = arr.remove(pos);
                        if let Some(m) = removed.as_object() {
                            old_script_obj = Some(m.clone());
                        }
                        if let Ok(mut g) = rf_ref.lock() {
                            *g = true;
                        }
                    }
                }

                let apple_ct_name = old_script_obj
                    .as_ref()
                    .and_then(|m| m.get("apple_container"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);

                let ovs = root
                    .entry("overrides")
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .expect("overrides");
                let old_ov_obj = ovs
                    .remove(&old_owned)
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                if let Some(ref ct) = apple_ct_name {
                    let alt = format!("apple.{ct}");
                    ovs.remove(&alt);
                }

                if let Some(ref nid) = new_owned {
                    let target = ovs
                        .entry(nid.clone())
                        .or_insert_with(|| Value::Object(Map::new()))
                        .as_object_mut()
                        .expect("target override");
                    let sc_map = old_script_obj.as_ref();
                    let pick = |key: &str| -> Option<Value> {
                        old_ov_obj
                            .get(key)
                            .filter(|v| !v.is_null())
                            .cloned()
                            .or_else(|| sc_map.and_then(|s| s.get(key)).filter(|v| !v.is_null()).cloned())
                    };
                    for key in ["name", "group", "url", "links", "probe", "log_files", "run_policy"] {
                        let missing_in_target = target
                            .get(key)
                            .map(|v| v.is_null() || (v.as_array().map(|a| a.is_empty()).unwrap_or(false)))
                            .unwrap_or(true);
                        if !missing_in_target {
                            continue;
                        }
                        if let Some(val) = pick(key) {
                            let is_empty = val.as_str().map(|s| s.trim().is_empty()).unwrap_or(false)
                                || val.as_array().map(|a| a.is_empty()).unwrap_or(false);
                            if !is_empty {
                                target.insert(key.to_string(), val);
                                if let Ok(mut g) = mk_ref.lock() {
                                    g.push(key.to_string());
                                }
                            }
                        }
                    }
                    if target.is_empty() {
                        ovs.remove(nid);
                    }
                }
                Ok(())
            })
            .map_err(|e| e.to_string())?;

        self.invalidate();
        let keys = migrated_keys.lock().map(|g| g.clone()).unwrap_or_default();
        let removed_script = removed_flag.lock().map(|g| *g).unwrap_or(false);
        Ok(json!({
            "old_id": old_id,
            "new_id": new_id,
            "removed_script": removed_script,
            "migrated_keys": keys,
        }))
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

fn strip_runtime_affixes(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in [
        "apple-",
        "apple.",
        "docker-",
        "docker.",
        "homebrew.mxcl.",
        "local.",
        "com.",
        "org.",
        "io.",
        "net.",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if !rest.is_empty() {
                s = rest.to_string();
                break;
            }
        }
    }
    loop {
        let mut stripped = false;
        for suffix in [
            ".rs", "-rs", ".go", "-go", ".py", "-py", ".native", "-native", ".core", "-core",
            ".server", "-server", ".service", "-service", ".daemon", "-daemon", ".app", "-app",
        ] {
            if let Some(head) = s.strip_suffix(suffix) {
                if head.len() >= 4 {
                    s = head.to_string();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

pub fn canonical_workload_key(
    id: &str,
    name: Option<&str>,
    apple_container: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_slug = |raw: &str| {
        let slug = strip_runtime_affixes(raw);
        if slug.len() >= 4 && !out.contains(&slug) {
            out.push(slug);
        }
    };
    if let Some(ct) = apple_container {
        push_slug(ct);
    }
    push_slug(id);
    if let Some(nm) = name {
        // Strip parenthetical annotations such as "（原生）" or "(Native)" before extracting ASCII slug
        let head = nm.split(['(', '（', '·']).next().unwrap_or(nm).trim();
        let ascii_slug: String = head
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if ascii_slug.len() >= 4 && !out.contains(&ascii_slug) {
            out.push(ascii_slug);
        }
    }
    out
}

fn kind_zh(kind: &str) -> &'static str {
    match kind {
        "container" => "容器",
        "launchd" => " LaunchAgent",
        "script" => "脚本",
        "auto" => "自动发现",
        _ => "工作负载",
    }
}

pub fn reconcile_workloads_rows(
    flat: &mut [Map<String, Value>],
    overrides: &Map<String, Value>,
    scripts: &[ScriptEntry],
    apple_map: &HashMap<String, Value>,
    engine_up: bool,
) -> Vec<Value> {
    let active_rows: Vec<(usize, String, String, Vec<String>)> = flat
        .iter()
        .enumerate()
        .filter(|(_, r)| r.get("state").and_then(|v| v.as_str()) == Some("ok"))
        .map(|(idx, r)| {
            let id = r.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let kind = r.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = r.get("name").and_then(|v| v.as_str());
            let ct = r.get("apple_container").and_then(|v| v.as_str());
            let keys = canonical_workload_key(&id, name, ct);
            (idx, id, kind, keys)
        })
        .collect();

    let scripts_by_id: HashMap<&str, &ScriptEntry> = scripts
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();

    let mut items = Vec::new();

    for old_idx in 0..flat.len() {
        let old_state = flat[old_idx]
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("stopped")
            .to_string();
        if old_state == "ok" {
            continue;
        }
        let old_id = flat[old_idx]
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let old_kind = flat[old_idx]
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let old_name = flat[old_idx]
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&old_id)
            .to_string();
        let old_group = flat[old_idx]
            .get("group")
            .and_then(|v| v.as_str())
            .unwrap_or("家庭应用")
            .to_string();
        let old_ct = flat[old_idx]
            .get("apple_container")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let missing_script_path = scripts_by_id
            .get(old_id.as_str())
            .and_then(|sc| sc.apple_container.is_none().then_some(sc.start.as_deref()).flatten())
            .and_then(|cmd| cmd.split_whitespace().next())
            .filter(|tok| tok.starts_with('/'))
            .filter(|tok| !std::path::Path::new(tok).exists())
            .map(str::to_string);

        if old_kind != "container" && missing_script_path.is_none() {
            continue;
        }

        let old_keys = canonical_workload_key(&old_id, Some(&old_name), old_ct.as_deref());
        let matched = active_rows.iter().find(|(_, nid, nkind, nkeys)| {
            nid != &old_id
                && nkind != &old_kind
                && nkeys.iter().any(|nk| old_keys.contains(nk))
        });

        if let Some((new_idx, new_id, new_kind, _)) = matched {
            let new_idx = *new_idx;
            let new_id = new_id.clone();
            let new_kind = new_kind.clone();
            let new_ov = overrides.get(&new_id).and_then(|v| v.as_object());
            let has_custom_name = new_ov
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let has_custom_group = new_ov
                .and_then(|m| m.get("group"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);

            let new_cur_name = flat[new_idx]
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&new_id)
                .to_string();
            let resolved_new_name = if !has_custom_name && (new_cur_name == new_id || new_cur_name.is_empty()) {
                flat[new_idx].insert("name".to_string(), Value::String(old_name.clone()));
                old_name.clone()
            } else {
                new_cur_name
            };
            if !has_custom_group && scripts_by_id.contains_key(old_id.as_str()) {
                flat[new_idx].insert("group".to_string(), Value::String(old_group.clone()));
            }
            let old_url = flat[old_idx]
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let target_missing_url = flat[new_idx]
                .get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
            if target_missing_url {
                if let Some(u) = old_url {
                    flat[new_idx].insert("url".to_string(), Value::String(u));
                }
            }
            flat[new_idx].insert("migrated_from".to_string(), Value::String(old_id.clone()));

            let ct_exists = engine_up
                && old_ct
                    .as_deref()
                    .map(|c| apple_map.contains_key(c))
                    .unwrap_or(false);
            let auto_prunable = engine_up && old_ct.is_some() && !ct_exists;
            let reason = if new_kind == "container" {
                "migrated_to_container"
            } else {
                "migrated_to_native"
            };
            flat[old_idx].insert("superseded_by".to_string(), Value::String(new_id.clone()));
            flat[old_idx].insert("stale_reason".to_string(), Value::String(reason.to_string()));
            flat[old_idx].insert("state".to_string(), Value::String("stopped".to_string()));
            flat[old_idx].insert(
                "detail".to_string(),
                Value::String(format!("已迁移至 {new_id}（旧配置可清理）")),
            );
            if let Some(arr) = flat[old_idx].get("actions").and_then(|v| v.as_array()) {
                let filtered: Vec<Value> = arr
                    .iter()
                    .filter(|a| a.as_str() != Some("start"))
                    .cloned()
                    .collect();
                flat[old_idx].insert("actions".to_string(), Value::Array(filtered));
            }

            items.push(json!({
                "id": format!("migrate:{old_id}->{new_id}"),
                "kind": "runtime_migrated",
                "old_id": old_id,
                "old_name": old_name,
                "old_kind": old_kind,
                "old_container": old_ct,
                "new_id": new_id,
                "new_name": resolved_new_name,
                "new_kind": new_kind,
                "container_exists": ct_exists,
                "engine_up": engine_up,
                "auto_prunable": auto_prunable,
                "summary": format!(
                    "{old_name} 已从{} ({old_id}) 迁移至{} ({new_id})",
                    kind_zh(&old_kind),
                    kind_zh(&new_kind)
                ),
            }));
        } else if engine_up && old_kind == "container" {
            if let Some(ref ct) = old_ct {
                if !apple_map.contains_key(ct) && scripts_by_id.contains_key(old_id.as_str()) {
                    flat[old_idx].insert(
                        "stale_reason".to_string(),
                        Value::String("container_missing".to_string()),
                    );
                    flat[old_idx].insert("state".to_string(), Value::String("stopped".to_string()));
                    flat[old_idx].insert(
                        "detail".to_string(),
                        Value::String("容器已删除（残留配置可清理）".to_string()),
                    );
                    if let Some(arr) = flat[old_idx].get("actions").and_then(|v| v.as_array()) {
                        let filtered: Vec<Value> = arr
                            .iter()
                            .filter(|a| a.as_str() != Some("start"))
                            .cloned()
                            .collect();
                        flat[old_idx].insert("actions".to_string(), Value::Array(filtered));
                    }
                    items.push(json!({
                        "id": format!("orphan:{old_id}"),
                        "kind": "orphan_container_config",
                        "old_id": old_id,
                        "old_name": old_name,
                        "old_kind": old_kind,
                        "old_container": old_ct,
                        "new_id": Value::Null,
                        "new_name": Value::Null,
                        "new_kind": Value::Null,
                        "container_exists": false,
                        "engine_up": true,
                        "auto_prunable": true,
                        "summary": format!("容器 {ct} 已删除，旧配置 {old_id} 可清理"),
                    }));
                }
            }
        } else if let Some(missing_path) = missing_script_path {
            flat[old_idx].insert(
                "stale_reason".to_string(),
                Value::String("script_missing".to_string()),
            );
            flat[old_idx].insert("state".to_string(), Value::String("stopped".to_string()));
            items.push(json!({
                "id": format!("orphan:{old_id}"),
                "kind": "orphan_script_config",
                "old_id": old_id,
                "old_name": old_name,
                "old_kind": old_kind,
                "old_container": Value::Null,
                "new_id": Value::Null,
                "new_name": Value::Null,
                "new_kind": Value::Null,
                "container_exists": false,
                "engine_up": engine_up,
                "auto_prunable": false,
                "summary": format!("启动脚本不存在 ({missing_path})，配置 {old_id} 可清理"),
            }));
        }
    }

    items
}

pub fn effective_monitor_paused(ov: &ServiceOverride, now_ts: i64) -> (bool, Option<i64>) {
    if ov.monitor_paused != Some(true) {
        return (false, None);
    }
    if let Some(until) = ov.monitor_paused_until {
        if until > now_ts {
            return (true, Some(until));
        }
        return (false, None);
    }
    (true, None)
}

pub fn effective_run_policy(ov: &ServiceOverride, job: Option<&LaunchdJob>) -> &'static str {
    if let Some(rp) = ov.run_policy.as_deref() {
        match rp {
            "always" => return "always",
            "on_demand" => return "on_demand",
            "disabled" => return "disabled",
            _ => {}
        }
    }
    if let Some(j) = job {
        if j.disabled {
            return "disabled";
        }
        if j.keep_alive {
            return "always";
        }
    }
    "on_demand"
}

fn apply_policy_and_pause(
    row: &mut Map<String, Value>,
    ov: &ServiceOverride,
    job_opt: Option<&LaunchdJob>,
    now_ts: i64,
) {
    let policy = effective_run_policy(ov, job_opt);
    let (paused, paused_until) = effective_monitor_paused(ov, now_ts);
    let cur_state = row
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("stopped")
        .to_string();
    let is_running = cur_state == "ok";
    let mut detail = row
        .get("detail")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let next_state = if paused {
        if is_running {
            "ok"
        } else {
            "stopped"
        }
    } else if !is_running {
        match policy {
            "disabled" => {
                if !detail.contains("已禁用") {
                    detail = if detail.is_empty() {
                        "已禁用".to_string()
                    } else {
                        format!("{detail} · 已禁用")
                    };
                }
                "stopped"
            }
            "always" => {
                if !detail.contains("应持续运行") {
                    detail = if detail.is_empty() {
                        "应持续运行(已停止)".to_string()
                    } else {
                        format!("{detail} · 应持续运行")
                    };
                }
                "down"
            }
            _ => cur_state.as_str(),
        }
    } else if policy == "disabled" {
        if !detail.contains("禁止运行") {
            detail = if detail.is_empty() {
                "策略为禁止运行".to_string()
            } else {
                format!("{detail} · 策略为禁止运行")
            };
        }
        "warn"
    } else {
        "ok"
    };

    row.insert("state".to_string(), Value::String(next_state.to_string()));
    if !detail.is_empty() {
        row.insert("detail".to_string(), Value::String(detail));
    }
    row.insert("run_policy".to_string(), Value::String(policy.to_string()));
    row.insert("monitor_paused".to_string(), Value::Bool(paused));
    if let Some(u) = paused_until {
        row.insert("monitor_paused_until".to_string(), json!(u));
    }
    if let Some(note) = ov
        .monitor_note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        row.insert("monitor_note".to_string(), Value::String(note.to_string()));
    }
    if !is_running && policy == "disabled" {
        if let Some(arr) = row.get("actions").and_then(|v| v.as_array()) {
            let filtered: Vec<Value> = arr
                .iter()
                .filter(|a| a.as_str() != Some("start"))
                .cloned()
                .collect();
            row.insert("actions".to_string(), Value::Array(filtered));
        }
    }
}

fn build_orphan_rows(
    all_ports: &[ListeningPort],
    claimed_ports: &mut HashSet<u16>,
    claimed_names: &HashSet<String>,
    overrides: &Map<String, Value>,
) -> Vec<Map<String, Value>> {
    // Group unclaimed, non-ephemeral listeners by PID so multi-port processes are never double-counted.
    let mut by_pid: BTreeMap<i32, (String, Vec<u16>)> = BTreeMap::new();
    for lp in all_ports {
        if claimed_ports.contains(&lp.port) || is_ephemeral_ignored_proc(&lp.process) {
            continue;
        }
        if lp.loopback && lp.port >= 49152 {
            continue;
        }
        let entry = by_pid
            .entry(lp.pid)
            .or_insert_with(|| (lp.process.clone(), Vec::new()));
        if !entry.1.contains(&lp.port) {
            entry.1.push(lp.port);
        }
    }

    let mut out = Vec::new();
    for (pid, (proc_name, mut ports)) in by_pid {
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            continue;
        }
        let hidden = ports.iter().any(|p| {
            let sid = format!("auto.port.{p}");
            claimed_names.contains(&sid)
                || overrides
                    .get(&sid)
                    .and_then(|v| v.get("hide"))
                    .and_then(|v| v.as_bool())
                    == Some(true)
        });
        if hidden {
            for p in ports {
                claimed_ports.insert(p);
            }
            continue;
        }
        let primary_port = ports[0];
        let sid = format!("auto.port.{primary_port}");
        for p in &ports {
            claimed_ports.insert(*p);
        }
        let display_proc = proc_name.replace("\\x20", " ");
        let ports_str = ports
            .iter()
            .map(|p| format!(":{p}"))
            .collect::<Vec<_>>()
            .join(" ");
        let task_stats = process_task_stats(pid);
        let rss = task_stats.map(|s| s.rss_bytes);
        let mut detail_parts = vec![format!("PID {pid}")];
        if let Some(b) = rss {
            detail_parts.push(format!("{:.1} MiB", b as f64 / 1_048_576.0));
        }
        detail_parts.push(ports_str);

        let mut row = Map::new();
        row.insert("id".to_string(), Value::String(sid));
        row.insert("kind".to_string(), Value::String("auto".to_string()));
        row.insert("auto".to_string(), Value::Bool(true));
        row.insert(
            "name".to_string(),
            Value::String(if ports.len() == 1 {
                format!("{display_proc} (:{primary_port})")
            } else {
                format!("{display_proc} (:{primary_port} +{})", ports.len() - 1)
            }),
        );
        row.insert("group".to_string(), Value::String(ORPHAN_GROUP_NAME.to_string()));
        row.insert("state".to_string(), Value::String("ok".to_string()));
        row.insert("detail".to_string(), Value::String(detail_parts.join(" · ")));
        row.insert("pid".to_string(), json!(pid));
        if let Some(b) = rss {
            row.insert("rss_bytes".to_string(), json!(b));
        }
        if let Some(st) = task_stats {
            row.insert("_cpu_ns".to_string(), json!(st.cpu_ns));
            if st.threads > 0 {
                row.insert("threads".to_string(), json!(st.threads));
            }
        }
        row.insert("port".to_string(), json!(primary_port));
        row.insert("ports".to_string(), json!(ports));
        row.insert("actions".to_string(), json!([]));
        out.push(row);
    }
    out
}

fn infer_launchd_group(label: &str) -> &'static str {
    if label.starts_with("com.gravity.") {
        "Gravity 量化"
    } else if label.starts_with("com.homeassistant.")
        || label == "local.xiaomihub"
        || label == "local.music-assistant"
    {
        "智能家居"
    } else if label.contains("sub2api") || label.contains("perplexity") || label.contains("mlx") {
        "AI 服务"
    } else if label.contains("cloudflared")
        || label.contains("nginx")
        || label.contains("tcp-bridge")
        || label.contains("homeops")
    {
        "网关与代理"
    } else if label.contains("postgres")
        || label.contains("redis")
        || label.contains("mosquitto")
        || label.contains("grafana")
    {
        "数据与监控"
    } else if label.contains("serverhub")
        || label.contains("scheduler")
        || label.contains("watchdog")
        || label.contains("logrotate")
        || label.contains("backup")
        || label.contains("resign")
        || label.contains("pin-dummy")
        || label.contains("cf-ips")
    {
        "系统与调度"
    } else {
        "家庭应用"
    }
}

fn is_ephemeral_ignored_proc(proc_name: &str) -> bool {
    let norm = proc_name.replace("\\x20", " ").trim().to_ascii_lowercase();
    const IGNORED_PREFIXES: &[&str] = &[
        "controlce",
        "controlcenter",
        "rapportd",
        "sharingd",
        "identitys",
        "identityservicesd",
        "airplayxp",
        "ardagent",
        "remoted",
        "mdnsresponder",
        "windowserver",
        "antigravity",
        "language_server",
        "clash-verge",
        "clash",
        "mihomo",
        "cursor",
        "code",
        "electron",
        "raycast",
        "sunshine",
        "spotlight",
        "siri",
        "replicatord",
        "cloudd",
        "nsurlsessiond",
        "trustd",
        "apsd",
        "helpd",
        "commcenter",
        "loginwindow",
        "finder",
        "dock",
        "systemuiserver",
        "google",
        "chrome",
        "safari",
        "firefox",
        "arc",
        "wechat",
        "telegram",
        "discord",
        "slack",
        "spotify",
        "music",
        "orbstack",
        "orchard",
    ];
    IGNORED_PREFIXES
        .iter()
        .any(|p| norm == *p || norm.starts_with(p))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphan_coalesces_multi_port_pid_and_filters_noise() {
        let ports = vec![
            ListeningPort {
                pid: 100,
                process: "language_server".to_string(),
                port: 51234,
                loopback: true,
            },
            ListeningPort {
                pid: 200,
                process: "ControlCe".to_string(),
                port: 7000,
                loopback: false,
            },
            ListeningPort {
                pid: 300,
                process: "ephemeral-tool".to_string(),
                port: 55001,
                loopback: true,
            },
            ListeningPort {
                pid: 400,
                process: "my-daemon".to_string(),
                port: 9091,
                loopback: false,
            },
            ListeningPort {
                pid: 400,
                process: "my-daemon".to_string(),
                port: 9090,
                loopback: false,
            },
            ListeningPort {
                pid: 500,
                process: "hidden-hidden".to_string(),
                port: 3010,
                loopback: false,
            },
        ];
        let mut claimed_ports = HashSet::from([3010]);
        let claimed_names = HashSet::new();
        let overrides = Map::new();
        let rows = build_orphan_rows(&ports, &mut claimed_ports, &claimed_names, &overrides);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], json!("auto.port.9090"));
        assert_eq!(rows[0]["ports"], json!([9090, 9091]));
        assert_eq!(rows[0]["group"], json!(ORPHAN_GROUP_NAME));
    }

    #[test]
    fn telemetry_ring_caps_history_and_computes_sparkline() {
        let mut ring = TelemetryRing::default();
        for i in 0..30 {
            if let Some(e) = ring.services.get_mut("svc.a") {
                e.last_ring_at = Some(Instant::now() - Duration::from_secs(20));
            }
            ring.record("svc.a", Some(123), Some((100 + i) * 1_048_576), Some(1_000_000), Some(1.5));
        }
        let hist = ring.history("svc.a");
        assert_eq!(hist.len(), TELEMETRY_MAX_SAMPLES);
        assert_eq!(hist.last().unwrap()["rss_mib"], json!(129.0));
        let (_, spark) = ring.record("svc.a", Some(123), Some(129 * 1_048_576), Some(1_000_000), Some(1.5));
        assert_eq!(spark.len(), 16);
    }
}
