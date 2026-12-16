use crate::config::ServiceOverride;
use crate::native::launchd::LaunchdJob;
use serde_json::{json, Map, Value};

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

pub(super) fn apply_policy_and_pause(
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
