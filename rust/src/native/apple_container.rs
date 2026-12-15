use crate::paths::ServerHubPaths;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::process::Command;

const INVENTORY_TTL: Duration = Duration::from_secs(15);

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
}

impl AppleContainerClient {
    pub fn new(paths: ServerHubPaths) -> Self {
        Self {
            paths,
            cache: Mutex::new(HashMap::new()),
            stats_cache: Mutex::new(None),
        }
    }

    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.stats_cache.lock() {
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
        let bin = self.paths.container_bin()?;
        let mut full_args: Vec<&str> = Vec::with_capacity(args.len() + 2);
        full_args.extend_from_slice(args);
        full_args.extend_from_slice(&["--format", "json"]);
        let mut cmd = Command::new(&bin);
        cmd.args(&full_args)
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

    pub async fn inspect(&self, name: &str) -> Option<Value> {
        self.read_json(&["inspect", name], 10).await
    }

    pub async fn inventory(&self, kind: &str, force: bool) -> Option<Vec<Value>> {
        if !force {
            if let Ok(guard) = self.cache.lock() {
                if let Some(hit) = guard.get(kind) {
                    if hit.at.elapsed() < INVENTORY_TTL {
                        return Some(hit.rows.clone());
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
        let rows = self.read_json(args, 10).await?.as_array()?.clone();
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
                parsed.push(json!({
                    "name": id,
                    "image": image_ref,
                    "state": state,
                    "cpus": resources.and_then(|r| r.get("cpus")).and_then(|v| v.as_u64()),
                    "memory": resources.and_then(|r| r.get("memoryInBytes")).and_then(|v| v.as_u64()),
                    "networks": net_names,
                    "addresses": addrs,
                }));
            } else {
                let name = cfg
                    .and_then(|c| c.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(id);
                let detail = match kind {
                    "image" => cfg
                        .and_then(|c| c.get("descriptor"))
                        .and_then(|d| d.get("digest"))
                        .cloned()
                        .unwrap_or(Value::Null),
                    "volume" => cfg
                        .and_then(|c| c.get("driver"))
                        .cloned()
                        .unwrap_or(Value::Null),
                    "network" => status
                        .and_then(|s| s.get("ipv4Subnet"))
                        .cloned()
                        .unwrap_or(Value::Null),
                    _ => Value::Null,
                };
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
                            obj.insert("cpu_pct".to_string(), json!(format!("{:.1}%", cpu_u * 100.0)));
                        }
                    }
                    if let Some(mem_used) = srow.get("memoryUsageBytes").and_then(|v| v.as_u64()) {
                        obj.insert("memory_used".to_string(), json!(mem_used));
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

    pub async fn container_logs(&self, name: &str, tail: usize) -> Result<String, String> {
        let n = tail.clamp(10, 400).to_string();
        self.run(&["logs", "-n", &n, name], 10).await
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
