mod lifecycle;
mod resources;
pub mod runtime;
mod stacks;

pub(crate) use lifecycle::auto_reconcile_removed_container;
pub use resources::{apple_df_payload, apple_prune};
pub use stacks::StackJobsState;

use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use axum::Router;
use serde_json::{json, Map, Value};

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(lifecycle::router())
        .merge(resources::router())
        .merge(stacks::router())
}

pub(super) fn docker_bin() -> Option<String> {
    crate::native::bins::docker_bin()
}

pub(super) async fn run_docker_json_lines(args: &[&str]) -> Vec<Value> {
    let Some(bin) = docker_bin() else {
        return Vec::new();
    };
    let (rc, out, _) = run_cmd_raw(&bin, args, 10).await;
    if rc != 0 {
        return Vec::new();
    }
    out.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .collect()
}

pub(super) fn safe_ct_name(raw: &str) -> Result<String, ApiError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 128
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ApiError::with_param("containers.bad_name", "name", raw));
    }
    Ok(s.to_string())
}

pub(super) fn map_container_state(raw_state: &str) -> &'static str {
    let low = raw_state.trim().to_ascii_lowercase();
    if low == "running" {
        "ok"
    } else if matches!(low.as_str(), "paused" | "restarting" | "created") {
        "warn"
    } else if matches!(low.as_str(), "exited" | "stopped") {
        "stopped"
    } else {
        "down"
    }
}

pub(super) fn fmt_mib_gib(bytes: f64) -> String {
    if !bytes.is_finite() || bytes < 0.0 {
        return String::new();
    }
    if bytes >= 1073741824.0 {
        format!("{:.2}GiB", bytes / 1073741824.0)
    } else {
        format!("{:.1}MiB", bytes / 1048576.0)
    }
}

pub(super) fn fmt_df_bytes(bytes: f64) -> String {
    if !bytes.is_finite() || bytes <= 0.0 {
        return "0B".to_string();
    }
    for (unit, scale) in [
        ("GB", 1073741824.0),
        ("MB", 1048576.0),
        ("KB", 1024.0),
    ] {
        if bytes >= scale {
            return format!("{:.2}{unit}", bytes / scale);
        }
    }
    format!("{}B", bytes as u64)
}

pub(super) async fn list_apple_containers(state: &AppState) -> Value {
    let Some(inv) = state.workloads.apple.inventory("containers", false).await else {
        return json!({
            "engine_up": false,
            "containers": [],
            "stats": {},
            "projects": [],
            "update_checked_at": Value::Null,
        });
    };
    let scripts = state.config.scripts();
    let mut items = Vec::new();
    let mut running_n = 0usize;
    for row in &inv {
        let Some(cname) = row.get("name").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let ov = state.config.override_for(cname);
        if ov.hide == Some(true) {
            continue;
        }
        let sc = scripts
            .iter()
            .find(|s| s.apple_container.as_deref() == Some(cname));
        let display_name = ov
            .name
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| sc.and_then(|s| s.name.as_deref()).filter(|s| !s.is_empty()))
            .unwrap_or(cname)
            .to_string();
        let url = ov
            .url
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| sc.and_then(|s| s.url.as_deref()).filter(|s| !s.is_empty()))
            .map(|u| json!(state.config.resolve_url(u)))
            .unwrap_or(Value::Null);
        let raw_state = row
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("stopped")
            .to_ascii_lowercase();
        if raw_state == "running" {
            running_n += 1;
        }
        let mapped_state = if raw_state == "running" {
            "ok"
        } else if matches!(raw_state.as_str(), "stopped" | "created") {
            "stopped"
        } else {
            "down"
        };
        let status = if raw_state == "running" {
            "Up".to_string()
        } else {
            let mut chars = raw_state.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => "Stopped".to_string(),
            }
        };
        let network = row
            .get("networks")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let ip = row
            .get("addresses")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let mounts: Vec<Value> = row
            .get("mounts")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| {
                        let src = m.get("source").and_then(|v| v.as_str())?;
                        let dst = m.get("destination").and_then(|v| v.as_str())?;
                        Some(json!({ "src": src, "dst": dst }))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let ports = row
            .get("published_ports")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        items.push(json!({
            "id": cname,
            "name": display_name,
            "raw_name": cname,
            "subtitle": row.get("gateway").and_then(|v| v.as_str()).unwrap_or(""),
            "image": row.get("image").and_then(|v| v.as_str()).unwrap_or(""),
            "state": mapped_state,
            "raw_state": raw_state,
            "status": status,
            "network": network,
            "ip": ip,
            "ports": ports,
            "mounts": mounts,
            "cpus": row.get("cpus").cloned().unwrap_or(Value::Null),
            "memory": row.get("memory").cloned().unwrap_or(Value::Null),
            "started_at": row.get("started_at").cloned().unwrap_or(Value::Null),
            "created_at": row.get("created_at").cloned().unwrap_or(Value::Null),
            "project": "apple",
            "autostart": false,
            "restart_policy": "",
            "update": Value::Null,
            "url": url,
            "system": false,
            "sandbox": false,
        }));
    }
    let mut stats_map = Map::new();
    if running_n > 0 {
        for srow in state.workloads.apple.stats(false).await {
            let Some(sid) = srow.get("id").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let cpu_num = srow
                .get("cpuUtilization")
                .and_then(|v| v.as_f64())
                .filter(|u| u.is_finite())
                .map(|u| (u * 1000.0).round() / 10.0);
            let cpu = match cpu_num {
                Some(pct) => format!("{pct:.1}%"),
                None => "0.0%".to_string(),
            };
            let used = srow.get("memoryUsageBytes").and_then(|v| v.as_f64());
            let limit = srow.get("memoryLimitBytes").and_then(|v| v.as_f64());
            let used_s = used.map(fmt_mib_gib).unwrap_or_default();
            let lim_s = limit.map(fmt_mib_gib).unwrap_or_default();
            let mem = if !used_s.is_empty() && !lim_s.is_empty() {
                format!("{used_s} / {lim_s}")
            } else if !used_s.is_empty() {
                used_s
            } else {
                "—".to_string()
            };
            let mem_pct = match (used, limit) {
                (Some(u), Some(l)) if l > 0.0 && u.is_finite() && l.is_finite() => {
                    format!("{:.1}%", (u / l) * 100.0)
                }
                _ => String::new(),
            };
            let net = match (
                srow.get("networkRxBytes").and_then(|v| v.as_f64()),
                srow.get("networkTxBytes").and_then(|v| v.as_f64()),
            ) {
                (Some(rx), Some(tx)) => format!("{} / {}", fmt_df_bytes(rx), fmt_df_bytes(tx)),
                _ => String::new(),
            };
            let block = match (
                srow.get("blockReadBytes").and_then(|v| v.as_f64()),
                srow.get("blockWriteBytes").and_then(|v| v.as_f64()),
            ) {
                (Some(br), Some(bw)) => format!("{} / {}", fmt_df_bytes(br), fmt_df_bytes(bw)),
                _ => String::new(),
            };
            stats_map.insert(sid.to_string(), json!({
                "cpu": cpu,
                "cpu_num": cpu_num,
                "mem": mem,
                "mem_pct": mem_pct,
                "mem_used_bytes": srow.get("memoryUsageBytes").cloned().unwrap_or(Value::Null),
                "mem_limit_bytes": srow.get("memoryLimitBytes").cloned().unwrap_or(Value::Null),
                "net": net,
                "block": block,
                "pids": srow.get("numProcesses").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    let projects = if items.is_empty() {
        Vec::new()
    } else {
        vec![json!({ "name": "apple", "count": items.len(), "running": running_n })]
    };
    json!({
        "engine_up": true,
        "containers": items,
        "stats": Value::Object(stats_map),
        "projects": projects,
        "update_checked_at": Value::Null,
    })
}

pub(super) fn safe_image_ref(raw: &str) -> Result<String, ApiError> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 256
        || s.starts_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/' | b':' | b'@'))
    {
        return Err(ApiError::with_param("containers.bad_name", "name", raw));
    }
    Ok(s.to_string())
}
