use crate::paths::ServerHubPaths;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::process::Command;

const INVENTORY_TTL: Duration = Duration::from_secs(15);
const EMPTY_INVENTORY_TTL: Duration = Duration::from_secs(60);
const UNAVAILABLE_TTL: Duration = Duration::from_secs(45);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppleContainerSummary {
    pub name: String,
    pub image: Option<String>,
    pub state: Option<String>,
    pub cpus: Option<u64>,
    pub memory: Option<u64>,
    pub networks: Vec<String>,
    pub addresses: Vec<String>,
}

struct CacheEntry {
    at: Instant,
    rows: Vec<Value>,
}

pub struct AppleContainerClient {
    paths: ServerHubPaths,
    cache: Mutex<HashMap<String, CacheEntry>>,
    stats_cache: Mutex<Option<(Instant, Vec<Value>)>>,
    unavailable_until: Mutex<Option<Instant>>,
}

impl AppleContainerClient {
    pub fn new(paths: ServerHubPaths) -> Self {
        Self {
            paths,
            cache: Mutex::new(HashMap::new()),
            stats_cache: Mutex::new(None),
            unavailable_until: Mutex::new(None),
        }
    }

    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.stats_cache.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.unavailable_until.lock() {
            *guard = None;
        }
    }

    pub async fn run(&self, args: &[&str], timeout_secs: u64) -> Result<String, String> {
        let Some(bin) = self.paths.container_bin() else {
            return Err("Apple container CLI not installed".to_string());
        };
        let mut cmd = Command::new(&bin);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let fut = cmd.output();
        let out = tokio::time::timeout(Duration::from_secs(timeout_secs), fut)
            .await
            .map_err(|_| "container CLI timed out".to_string())?
            .map_err(|e| format!("failed to spawn container CLI: {e}"))?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            Ok(combined)
        } else {
            Err(combined.trim().to_string())
        }
    }

    /// Runs `container <args...> --format json` and parses stdout only.
    pub async fn read_json(&self, args: &[&str], timeout_secs: u64) -> Option<Value> {
        let mut full_args: Vec<&str> = Vec::with_capacity(args.len() + 2);
        full_args.extend_from_slice(args);
        full_args.extend_from_slice(&["--format", "json"]);
        self.run_json_direct(&full_args, timeout_secs).await
    }

    /// Runs `container <args...>` directly and parses JSON stdout.
    pub async fn run_json_direct(&self, args: &[&str], timeout_secs: u64) -> Option<Value> {
        let bin = self.paths.container_bin()?;
        let mut cmd = Command::new(&bin);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
            .await
            .ok()?
            .ok()?;
        if !out.status.success() {
            return None;
        }
        serde_json::from_slice::<Value>(&out.stdout).ok()
    }

    pub async fn stats(&self, force: bool) -> Vec<Value> {
        if !force {
            if let Ok(guard) = self.stats_cache.lock() {
                if let Some((at, rows)) = guard.as_ref() {
                    if at.elapsed() < INVENTORY_TTL {
                        return rows.clone();
                    }
                }
            }
        }
        let Some(val) = self.read_json(&["stats", "--no-stream"], 10).await else {
            return Vec::new();
        };
        let rows = val.as_array().cloned().unwrap_or_default();
        if let Ok(mut guard) = self.stats_cache.lock() {
            *guard = Some((Instant::now(), rows.clone()));
        }
        rows
    }

    pub async fn system_df(&self) -> Option<Value> {
        self.read_json(&["system", "df"], 10).await
    }

    pub async fn system_status(&self) -> Option<Value> {
        self.read_json(&["system", "status"], 8).await
    }

    pub async fn builder_status(&self) -> Value {
        match self.run(&["builder", "status"], 8).await {
            Ok(raw) => {
                let trimmed = raw.trim().to_string();
                let low = trimmed.to_ascii_lowercase();
                let running = !low.contains("not running") && !low.contains("stopped");
                json!({ "running": running, "raw": trimmed })
            }
            Err(err) => json!({ "running": false, "raw": err.trim().to_string() }),
        }
    }

    pub async fn system_action(&self, action: &str) -> Result<String, String> {
        let res = match action {
            "start" => self.run(&["system", "start"], 45).await,
            "stop" => self.run(&["system", "stop"], 30).await,
            other => Err(format!("Unsupported system action: {other}")),
        };
        self.invalidate();
        res
    }

    pub async fn builder_action(&self, action: &str) -> Result<String, String> {
        let res = match action {
            "start" => self.run(&["builder", "start"], 60).await,
            "stop" => self.run(&["builder", "stop"], 30).await,
            "delete" | "rm" => self.run(&["builder", "delete"], 30).await,
            other => Err(format!("Unsupported builder action: {other}")),
        };
        self.invalidate();
        res
    }

    pub async fn inspect(&self, name: &str) -> Option<Value> {
        let mut val = self.run_json_direct(&["inspect", name], 10).await?;
        sanitize_inspect_value(&mut val);
        Some(val)
    }

    pub async fn inventory(&self, kind: &str, force: bool) -> Option<Vec<Value>> {
        if !force {
            if let Ok(guard) = self.cache.lock() {
                if let Some(hit) = guard.get(kind) {
                    let ttl = if hit.rows.is_empty() {
                        EMPTY_INVENTORY_TTL
                    } else {
                        INVENTORY_TTL
                    };
                    if hit.at.elapsed() < ttl {
                        return Some(hit.rows.clone());
                    }
                }
            }
            if let Ok(guard) = self.unavailable_until.lock() {
                if let Some(until) = *guard {
                    if Instant::now() < until {
                        return None;
                    }
                }
            }
        }
        let args: &[&str] = match kind {
            "containers" => &["ls", "-a"],
            "image" => &["image", "ls"],
            "volume" => &["volume", "ls"],
            "network" => &["network", "ls"],
            _ => return None,
        };
        let raw_val = match self.read_json(args, 10).await {
            Some(v) => {
                if let Ok(mut guard) = self.unavailable_until.lock() {
                    *guard = None;
                }
                v
            }
            None => {
                if let Ok(mut guard) = self.unavailable_until.lock() {
                    *guard = Some(Instant::now() + UNAVAILABLE_TTL);
                }
                return None;
            }
        };
        let rows = raw_val.as_array()?.clone();
        let mut parsed = Vec::with_capacity(rows.len());
        let mut has_running = false;
        for row in rows {
            let Some(id) = row.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            let cfg = row.get("configuration").and_then(|v| v.as_object());
            let status = row.get("status").and_then(|v| v.as_object());
            if kind == "containers" {
                let resources = cfg
                    .and_then(|c| c.get("resources"))
                    .and_then(|v| v.as_object());
                let image_ref = cfg
                    .and_then(|c| c.get("image"))
                    .and_then(|i| i.get("reference"))
                    .and_then(|v| v.as_str());
                let state = status.and_then(|s| s.get("state")).and_then(|v| v.as_str());
                if state == Some("running") {
                    has_running = true;
                }
                let nets = status
                    .and_then(|s| s.get("networks"))
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let net_names: Vec<Value> = nets
                    .iter()
                    .filter_map(|n| n.get("network").cloned())
                    .collect();
                let addrs: Vec<Value> = nets
                    .iter()
                    .filter_map(|n| n.get("ipv4Address").cloned())
                    .collect();
                let gateway = nets
                    .first()
                    .and_then(|n| n.get("ipv4Gateway"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let mounts: Vec<Value> = cfg
                    .and_then(|c| c.get("mounts"))
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| {
                                let src = m.get("source").and_then(|v| v.as_str())?;
                                let dst = m.get("destination").and_then(|v| v.as_str())?;
                                Some(json!({ "source": src, "destination": dst }))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let published_ports: Vec<String> = cfg
                    .and_then(|c| c.get("publishedPorts"))
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|p| {
                                if let Some(s) = p.as_str() {
                                    return Some(s.to_string());
                                }
                                let host = p.get("hostPort").and_then(|v| v.as_u64())?;
                                let ct_port = p.get("containerPort").and_then(|v| v.as_u64())?;
                                let proto = p.get("proto").and_then(|v| v.as_str()).unwrap_or("tcp");
                                Some(format!("{host}:{ct_port}/{proto}"))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let arch = cfg
                    .and_then(|c| c.get("platform"))
                    .and_then(|p| p.get("architecture"))
                    .and_then(|v| v.as_str());
                let os = cfg
                    .and_then(|c| c.get("platform"))
                    .and_then(|p| p.get("os"))
                    .and_then(|v| v.as_str());
                let created_at = cfg.and_then(|c| c.get("creationDate")).and_then(|v| v.as_str());
                let started_at = status.and_then(|s| s.get("startedDate")).and_then(|v| v.as_str());
                parsed.push(json!({
                    "name": id,
                    "image": image_ref,
                    "state": state,
                    "cpus": resources.and_then(|r| r.get("cpus")).and_then(|v| v.as_u64()),
                    "memory": resources.and_then(|r| r.get("memoryInBytes")).and_then(|v| v.as_u64()),
                    "networks": net_names,
                    "addresses": addrs,
                    "gateway": gateway,
                    "mounts": mounts,
                    "published_ports": published_ports,
                    "arch": arch,
                    "os": os,
                    "created_at": created_at,
                    "started_at": started_at,
                }));
            } else if kind == "image" {
                let name = cfg
                    .and_then(|c| c.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(id);
                let digest = cfg
                    .and_then(|c| c.get("descriptor"))
                    .and_then(|d| d.get("digest"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let created_at = cfg
                    .and_then(|c| c.get("creationDate"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let size_bytes = row
                    .get("variants")
                    .and_then(|v| v.as_array())
                    .and_then(|vars| {
                        vars.iter()
                            .find(|v| {
                                v.pointer("/config/architecture").and_then(|a| a.as_str())
                                    == Some("arm64")
                            })
                            .or_else(|| vars.first())
                            .and_then(|v| v.get("size"))
                            .and_then(|s| s.as_u64())
                    });
                parsed.push(json!({
                    "name": name,
                    "detail": digest,
                    "digest": digest,
                    "created_at": created_at,
                    "size_bytes": size_bytes,
                }));
            } else if kind == "network" {
                let name = cfg
                    .and_then(|c| c.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(id);
                let subnet = status
                    .and_then(|s| s.get("ipv4Subnet"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let gateway = status
                    .and_then(|s| s.get("ipv4Gateway"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let mode = cfg
                    .and_then(|c| c.get("mode"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let builtin = cfg
                    .and_then(|c| c.get("labels"))
                    .and_then(|l| l.get("com.apple.container.resource.role"))
                    .and_then(|v| v.as_str())
                    == Some("builtin");
                parsed.push(json!({
                    "name": name,
                    "detail": subnet,
                    "subnet": subnet,
                    "gateway": gateway,
                    "mode": mode,
                    "builtin": builtin,
                }));
            } else {
                let name = cfg
                    .and_then(|c| c.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(id);
                let detail = cfg
                    .and_then(|c| c.get("driver"))
                    .cloned()
                    .unwrap_or(Value::Null);
                parsed.push(json!({
                    "name": name,
                    "detail": detail,
                }));
            }
        }
        if kind == "containers" && has_running {
            let st_rows = self.stats(force).await;
            let stats_by_id: HashMap<&str, &Value> = st_rows
                .iter()
                .filter_map(|r| r.get("id").and_then(|v| v.as_str()).map(|id| (id, r)))
                .collect();
            for item in &mut parsed {
                let Some(obj) = item.as_object_mut() else {
                    continue;
                };
                let cname = obj
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if let Some(srow) = stats_by_id.get(cname.as_str()) {
                    if let Some(cpu_u) = srow.get("cpuUtilization").and_then(|v| v.as_f64()) {
                        if cpu_u.is_finite() {
                            let pct = (cpu_u * 1000.0).round() / 10.0;
                            obj.insert("cpu_pct".to_string(), json!(format!("{pct:.1}%")));
                            obj.insert("cpu_pct_num".to_string(), json!(pct));
                        }
                    }
                    if let Some(mem_used) = srow.get("memoryUsageBytes").and_then(|v| v.as_u64()) {
                        obj.insert("memory_used".to_string(), json!(mem_used));
                    }
                    for (src_k, dst_k) in [
                        ("networkRxBytes", "network_rx"),
                        ("networkTxBytes", "network_tx"),
                        ("blockReadBytes", "block_read"),
                        ("blockWriteBytes", "block_write"),
                        ("numProcesses", "num_processes"),
                    ] {
                        if let Some(v) = srow.get(src_k).cloned() {
                            obj.insert(dst_k.to_string(), v);
                        }
                    }
                }
            }
        }
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(
                kind.to_string(),
                CacheEntry {
                    at: Instant::now(),
                    rows: parsed.clone(),
                },
            );
        }
        Some(parsed)
    }

    pub async fn container_action(&self, name: &str, action: &str) -> Result<String, String> {
        let res = match action {
            "restart" => {
                let _ = self.run(&["stop", name], 25).await;
                self.run(&["start", name], 25).await
            }
            "start" => self.run(&["start", name], 25).await,
            "stop" => self.run(&["stop", name], 25).await,
            "remove" | "rm" => self.run(&["rm", "-f", name], 25).await,
            other => Err(format!("Unsupported action: {other}")),
        };
        self.invalidate();
        res
    }

    pub async fn image_pull(&self, image: &str) -> Result<String, String> {
        let res = self.run(&["image", "pull", image], 600).await;
        self.invalidate();
        res
    }

    pub async fn image_delete(&self, image: &str, force: bool) -> Result<String, String> {
        let res = if force {
            self.run(&["image", "delete", "-f", image], 30).await
        } else {
            self.run(&["image", "delete", image], 30).await
        };
        self.invalidate();
        res
    }

    pub async fn volume_create(&self, name: &str, size: Option<&str>) -> Result<String, String> {
        let res = match size.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sz) => self.run(&["volume", "create", "-s", sz, name], 20).await,
            None => self.run(&["volume", "create", name], 20).await,
        };
        self.invalidate();
        res
    }

    pub async fn volume_delete(&self, name: &str) -> Result<String, String> {
        let res = self.run(&["volume", "delete", name], 20).await;
        self.invalidate();
        res
    }

    pub async fn network_create(
        &self,
        name: &str,
        subnet: Option<&str>,
        internal: bool,
    ) -> Result<String, String> {
        let mut args: Vec<&str> = vec!["network", "create"];
        if internal {
            args.push("--internal");
        }
        if let Some(sub) = subnet.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--subnet");
            args.push(sub);
        }
        args.push(name);
        let res = self.run(&args, 20).await;
        self.invalidate();
        res
    }

    pub async fn network_delete(&self, name: &str) -> Result<String, String> {
        let res = self.run(&["network", "delete", name], 20).await;
        self.invalidate();
        res
    }

    pub async fn container_exec(&self, name: &str, shell: &str, command: &str) -> Result<String, String> {
        self.run(&["exec", name, shell, "-c", command], 45).await
    }

    pub async fn container_run(&self, args: &[String]) -> Result<String, String> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let res = self.run(&refs, 120).await;
        self.invalidate();
        res
    }

    pub async fn container_logs(&self, name: &str, tail: usize) -> Result<String, String> {
        let n = tail.clamp(10, 400).to_string();
        self.run(&["logs", "-n", &n, name], 10).await
    }
}

pub fn sanitize_inspect_value(val: &mut Value) {
    let items: Vec<&mut Value> = match val {
        Value::Array(arr) => arr.iter_mut().collect(),
        other => vec![other],
    };
    for item in items {
        let Some(env) = item
            .pointer_mut("/configuration/initProcess/environment")
            .and_then(|v| v.as_array_mut())
        else {
            continue;
        };
        for entry in env.iter_mut() {
            let Some(raw) = entry.as_str() else {
                continue;
            };
            if let Some((k, v)) = raw.split_once('=') {
                let up = k.to_ascii_uppercase();
                if ["PASS", "SECRET", "KEY", "TOKEN", "CREDENTIAL", "AUTH", "DSN", "COOKIE", "JWT"]
                    .iter()
                    .any(|pat| up.contains(pat))
                {
                    *entry = Value::String(format!("{k}=***"));
                } else if let Some(scheme_pos) = v.find("://") {
                    let after_scheme = &v[scheme_pos + 3..];
                    let host_end = after_scheme.find('/').unwrap_or(after_scheme.len());
                    if let Some(at_pos) = after_scheme[..host_end].rfind('@') {
                        let scheme = &v[..scheme_pos + 3];
                        let tail = &after_scheme[at_pos + 1..];
                        *entry = Value::String(format!("{k}={scheme}***@{tail}"));
                    }
                }
            }
        }
    }
}

pub fn is_apple_engine(state: &crate::AppState) -> bool {
    match state
        .config
        .settings()
        .get("container_engine")
        .and_then(|v| v.as_str())
        .unwrap_or("")
    {
        "apple" => true,
        "docker" => false,
        _ => state.paths.container_bin().is_some(),
    }
}
