use crate::native::macos::process_task_stats;
use crate::native::ports::ListeningPort;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};

pub(super) const ORPHAN_GROUP_NAME: &str = "自动发现";

pub(super) fn build_orphan_rows(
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

pub(super) fn infer_launchd_group(label: &str) -> &'static str {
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
}
