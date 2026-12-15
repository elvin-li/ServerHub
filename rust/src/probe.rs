use crate::config::{ProbeConfig, ProbeTogglesConfig};
use crate::error::ApiError;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeBadge {
    pub label: String,
    pub value: String,
    pub raw: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeTogglesResult {
    pub values: Map<String, Value>,
    pub writable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeResult {
    pub ok: bool,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
    pub latency_ms: u64,
    pub badges: Vec<ProbeBadge>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub modules: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toggles: Option<ProbeTogglesResult>,
    pub summary: String,
}

pub fn validate_probe_url(raw_url: &str) -> Result<reqwest::Url, String> {
    let url = reqwest::Url::parse(raw_url).map_err(|e| format!("invalid probe URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("probe URL must use http or https".to_string());
    }
    let Some(host) = url.host_str() else {
        return Err("probe URL has no host".to_string());
    };
    if !is_allowed_probe_host(host) {
        return Err(format!("probe host '{host}' rejected by SSRF policy"));
    }
    Ok(url)
}

fn is_allowed_probe_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1" {
        return true;
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
    }
    false
}

pub fn dot_get<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for part in path.split('.') {
        let key = part.trim();
        if key.is_empty() {
            return None;
        }
        cur = cur.get(key)?;
    }
    Some(cur)
}

fn format_badge_value(raw: &Value, unit: Option<&str>) -> String {
    if let Some("kib") = unit {
        if let Some(n) = raw.as_f64().or_else(|| raw.as_u64().map(|u| u as f64)) {
            return format!("{:.1} MiB", n / 1024.0);
        }
    }
    match raw {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            let s = n.to_string();
            if let Some(u) = unit {
                format!("{s} {u}")
            } else {
                s
            }
        }
        Value::Bool(b) => b.to_string(),
        Value::Null => "—".to_string(),
        other => other.to_string(),
    }
}

pub async fn run_probes(
    client: &Client,
    specs: Vec<(String, ProbeConfig)>,
) -> HashMap<String, ProbeResult> {
    if specs.is_empty() {
        return HashMap::new();
    }
    let sem = std::sync::Arc::new(Semaphore::new(8));
    let mut set = JoinSet::new();
    for (id, cfg) in specs {
        let client = client.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let res = probe_one(&client, &cfg).await;
            (id, res)
        });
    }
    let mut out = HashMap::new();
    while let Some(joined) = set.join_next().await {
        if let Ok((id, res)) = joined {
            out.insert(id, res);
        }
    }
    out
}

pub async fn probe_one(client: &Client, cfg: &ProbeConfig) -> ProbeResult {
    let started = Instant::now();
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 3000));
    let url = match validate_probe_url(&cfg.url) {
        Ok(u) => u,
        Err(msg) => {
            return ProbeResult {
                ok: false,
                degraded: true,
                degraded_reason: Some(msg.clone()),
                latency_ms: 0,
                badges: Vec::new(),
                modules: Vec::new(),
                toggles: None,
                summary: msg,
            };
        }
    };

    let resp = client.get(url).timeout(timeout).send().await;
    let latency_ms = started.elapsed().as_millis() as u64;
    let Ok(resp) = resp else {
        return ProbeResult {
            ok: false,
            degraded: true,
            degraded_reason: Some("probe unreachable".to_string()),
            latency_ms,
            badges: Vec::new(),
            modules: Vec::new(),
            toggles: None,
            summary: "probe unreachable".to_string(),
        };
    };
    if !resp.status().is_success() {
        let msg = format!("HTTP {}", resp.status().as_u16());
        return ProbeResult {
            ok: false,
            degraded: true,
            degraded_reason: Some(msg.clone()),
            latency_ms,
            badges: Vec::new(),
            modules: Vec::new(),
            toggles: None,
            summary: msg,
        };
    }

    let Ok(json_body) = resp.json::<Value>().await else {
        return ProbeResult {
            ok: false,
            degraded: true,
            degraded_reason: Some("invalid JSON response".to_string()),
            latency_ms,
            badges: Vec::new(),
            modules: Vec::new(),
            toggles: None,
            summary: "invalid probe JSON".to_string(),
        };
    };

    let mut degraded = false;
    let mut degraded_reason = None;
    for cond in &cfg.degraded_when {
        let actual = dot_get(&json_body, &cond.path).cloned().unwrap_or(Value::Null);
        if let Some(expected) = &cond.equals {
            if &actual == expected {
                degraded = true;
                degraded_reason = Some(format!("{} == {}", cond.path, expected));
                break;
            }
        }
        if let Some(unexpected) = &cond.not_equals {
            if &actual != unexpected {
                degraded = true;
                degraded_reason = Some(format!("{} != {}", cond.path, unexpected));
                break;
            }
        }
    }

    let mut badges = Vec::new();
    let mut summary_bits = Vec::new();
    for b in &cfg.badges {
        if let Some(raw) = dot_get(&json_body, &b.path) {
            let formatted = format_badge_value(raw, b.unit.as_deref());
            summary_bits.push(format!("{}: {}", b.label, formatted));
            badges.push(ProbeBadge {
                label: b.label.clone(),
                value: formatted,
                raw: raw.clone(),
            });
        }
    }

    let modules = cfg
        .modules_path
        .as_deref()
        .and_then(|p| dot_get(&json_body, p))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let toggles = cfg.toggles.as_ref().and_then(|tc: &ProbeTogglesConfig| {
        let rp = tc.read_path.as_deref()?;
        let obj = dot_get(&json_body, rp)?.as_object()?.clone();
        Some(ProbeTogglesResult {
            values: obj,
            writable: tc
                .write_url
                .as_deref()
                .map(|u| validate_probe_url(u).is_ok())
                .unwrap_or(false),
        })
    });

    ProbeResult {
        ok: true,
        degraded,
        degraded_reason,
        latency_ms,
        badges,
        modules,
        toggles,
        summary: summary_bits.join(" · "),
    }
}

pub async fn execute_probe_action(
    client: &Client,
    cfg: &ProbeConfig,
    payload: Value,
) -> Result<Value, ApiError> {
    let Some(toggles) = &cfg.toggles else {
        return Err(ApiError::with_detail(
            "services.probe_action_failed",
            "service has no toggles configured",
        ));
    };
    let Some(write_url_raw) = toggles.write_url.as_deref() else {
        return Err(ApiError::with_detail(
            "services.probe_action_failed",
            "toggles.write_url is not configured",
        ));
    };
    let url = validate_probe_url(write_url_raw)
        .map_err(|e| ApiError::with_detail("services.probe_unavailable", e))?;
    // Loopback-only guard for write targets
    let host = url.host_str().unwrap_or("");
    if !(host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1") {
        return Err(ApiError::with_detail(
            "services.probe_action_failed",
            "write_url must target loopback",
        ));
    }

    let merged_payload = if let Some(patch) = payload.as_object() {
        let mut cur = probe_one(client, cfg)
            .await
            .toggles
            .map(|t| t.values)
            .unwrap_or_default();
        if patch.get("action").and_then(|v| v.as_str()) == Some("toggle") {
            if let Some(k) = patch.get("key").and_then(|v| v.as_str()) {
                let v = patch.get("value").cloned().unwrap_or(Value::Bool(false));
                cur.insert(k.to_string(), v);
            }
        } else if !patch.contains_key("action") {
            for (k, v) in patch {
                cur.insert(k.clone(), v.clone());
            }
        }
        Value::Object(cur)
    } else {
        payload
    };

    let method = toggles.method.as_deref().unwrap_or("POST").to_ascii_uppercase();
    let req = if method == "PUT" {
        client.put(url)
    } else {
        client.post(url)
    };
    let resp = req
        .timeout(Duration::from_millis(3000))
        .json(&merged_payload)
        .send()
        .await
        .map_err(|e| ApiError::with_detail("services.probe_unavailable", e.to_string()))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(ApiError::with_detail(
            "services.probe_action_failed",
            format!("HTTP {}: {}", status.as_u16(), text.chars().take(200).collect::<String>()),
        ));
    }
    Ok(serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text)))
}
