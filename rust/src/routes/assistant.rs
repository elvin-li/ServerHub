use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::read_json_capped;
use crate::native::macos::collect_system_stats;
use crate::routes::ollama::ollama_base_url;
use crate::AppState;
use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Deserialize)]
pub struct CatalogQuery {
    #[serde(default = "default_locale")]
    locale: String,
}
fn default_locale() -> String {
    "zh-CN".to_string()
}

#[derive(Deserialize)]
pub struct HistoryTurn {
    role: String,
    content: String,
}

#[derive(Deserialize)]
pub struct AskBody {
    #[serde(default)]
    query: String,
    #[serde(default = "default_locale")]
    locale: String,
    #[serde(default = "default_action")]
    action: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    history: Vec<HistoryTurn>,
}
fn default_action() -> String {
    "auto".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/assistant/catalog", get(get_catalog))
        .route("/api/assistant/ask", post(ask))
}

const DEFAULT_PANELS_JSON: &str = include_str!("../../assets/assistant_panels.json");
const DEFAULT_BLURBS_JSON: &str = include_str!("../../assets/assistant_blurbs.json");
const DEFAULT_INTENTS_JSON: &str = include_str!("../../assets/assistant_intents.json");

fn load_assistant_json(state: &AppState, name: &str, embedded: &str) -> Value {
    read_json_capped(&state.paths.runtime_root.join("assets").join(name), 256 * 1024)
        .unwrap_or_else(|| serde_json::from_str::<Value>(embedded).unwrap_or(Value::Null))
}

async fn get_catalog(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(q): Query<CatalogQuery>,
) -> Json<Value> {
    let panels = load_assistant_json(&state, "assistant_panels.json", DEFAULT_PANELS_JSON);
    let blurbs = load_assistant_json(&state, "assistant_blurbs.json", DEFAULT_BLURBS_JSON);
    let intents = load_assistant_json(&state, "assistant_intents.json", DEFAULT_INTENTS_JSON);
    Json(json!({
        "locale": q.locale,
        "panels": panels,
        "blurbs": blurbs,
        "intents": intents,
    }))
}

fn localized_title(entry: &Value, locale: &str) -> String {
    if let Some(s) = entry.get("title").and_then(|v| v.as_str()) {
        return s.to_string();
    }
    if let Some(obj) = entry.get("title").and_then(|v| v.as_object()) {
        if let Some(s) = obj.get(locale).and_then(|v| v.as_str()) {
            return s.to_string();
        }
        if let Some(s) = obj.get("zh-CN").or_else(|| obj.get("en")).and_then(|v| v.as_str()) {
            return s.to_string();
        }
    }
    entry.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

fn build_snapshot(st: &Value) -> Value {
    let sys = collect_system_stats();
    let counts = st.get("counts").cloned().unwrap_or(json!({ "ok": 0, "warn": 0, "down": 0 }));
    let problems: Vec<Value> = st
        .get("problems")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .take(8)
                .map(|p| {
                    json!({
                        "name": p.get("name").cloned().unwrap_or(json!("")),
                        "state": p.get("state").cloned().unwrap_or(json!("")),
                        "detail": p.get("detail").cloned().unwrap_or(json!("")),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "load": [sys.load_1, sys.load_5, sys.load_15],
        "cpu_load_pct": sys.load_pct,
        "mem_used_pct": sys.mem_used_pct,
        "disk_root_pct": sys.disk_pct,
        "disk_root": sys.disk_pct,
        "uptime": sys.uptime,
        "counts": counts,
        "engine_up": st.get("engine_up").cloned().unwrap_or(json!(false)),
        "problems": problems,
    })
}

async fn ask(
    State(state): State<AppState>,
    _auth: AuthContext,
    Json(body): Json<AskBody>,
) -> Result<Json<Value>, ApiError> {
    let q = body.query.trim().to_string();
    let act = body.action.as_str();
    if !matches!(act, "brief" | "find" | "page") && q.is_empty() {
        return Err(ApiError::from_code("assistant.query_required"));
    }
    if q.chars().count() > 500 {
        return Err(ApiError::with_param("ollama.prompt_too_long", "max", 500));
    }

    let locale = if body.locale.trim().is_empty() { "zh-CN" } else { body.locale.trim() };
    let all_panels = load_assistant_json(&state, "assistant_panels.json", DEFAULT_PANELS_JSON);
    let blurbs = load_assistant_json(&state, "assistant_blurbs.json", DEFAULT_BLURBS_JSON);

    if act == "page" {
        let req_path = if body.path.trim().is_empty() { "/" } else { body.path.trim() };
        let clean_path = req_path.split('?').next().unwrap_or(req_path);
        let matched = all_panels
            .as_array()
            .and_then(|arr| arr.iter().find(|p| p.get("path").and_then(|v| v.as_str()) == Some(clean_path)));
        let pid = matched.and_then(|p| p.get("id").and_then(|v| v.as_str())).unwrap_or("dashboard");
        let blurb_obj = blurbs.get(pid);
        let page_text = blurb_obj
            .and_then(|b| b.get(locale).or_else(|| b.get("zh-CN")).or_else(|| b.get("en")))
            .and_then(|v| v.as_str())
            .unwrap_or("This panel shows real-time host status and service management controls.");
        let mut related = Vec::new();
        if let Some(m) = matched {
            related.push(json!({ "title": localized_title(m, locale), "path": clean_path }));
        }
        return Ok(Json(json!({
            "ok": true,
            "kind": "page",
            "text": page_text,
            "panels": related,
            "used_llm": false,
        })));
    }

    // Search catalog panels for matching page links
    let mut matched_panels = Vec::new();
    let q_low = q.to_ascii_lowercase();
    if let Some(arr) = all_panels.as_array() {
        for p in arr {
            let txt = serde_json::to_string(p).unwrap_or_default().to_ascii_lowercase();
            if (q_low.is_empty() && act == "find") || (!q_low.is_empty() && txt.contains(&q_low)) {
                let path = p.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                matched_panels.push(json!({
                    "title": localized_title(p, locale),
                    "path": path,
                }));
                if matched_panels.len() >= 8 {
                    break;
                }
            }
        }
    }

    let st = state.workloads.full_status(false).await;
    let snapshot = build_snapshot(&st);
    let counts = snapshot.get("counts").cloned().unwrap_or(json!({}));
    let ok_n = counts.get("ok").and_then(|v| v.as_u64()).unwrap_or(0);
    let warn_n = counts.get("warn").and_then(|v| v.as_u64()).unwrap_or(0);
    let down_n = counts.get("down").and_then(|v| v.as_u64()).unwrap_or(0);
    let deterministic_brief = format!(
        "Host status: {ok_n} running, {warn_n} warning, {down_n} down. Host IP: {}.",
        state.config.host_ip()
    );

    if act == "find" || (act == "auto" && !matched_panels.is_empty()) {
        return Ok(Json(json!({
            "ok": true,
            "kind": "find",
            "text": deterministic_brief,
            "panels": matched_panels,
            "used_llm": false,
            "mode": "find",
            "matches": matched_panels,
            "answer": deterministic_brief,
            "source": "catalog",
        })));
    }

    // Try Ollama if a model is resident
    let base = ollama_base_url(&state);
    if let Ok(ps_resp) = state
        .http_client
        .get(format!("{base}/api/ps"))
        .timeout(Duration::from_secs(1))
        .send()
        .await
    {
        if let Ok(ps_val) = ps_resp.json::<Value>().await {
            if let Some(model) = ps_val
                .get("models")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
            {
                let mut msgs = vec![json!({
                    "role": "system",
                    "content": format!("You are ServerHub assistant. Current host summary: {deterministic_brief}")
                })];
                for t in body.history.into_iter().take(6) {
                    msgs.push(json!({ "role": t.role, "content": t.content }));
                }
                msgs.push(json!({
                    "role": "user",
                    "content": if q.is_empty() { "Briefly summarize host status." } else { q.as_str() }
                }));
                if let Ok(resp) = state
                    .http_client
                    .post(format!("{base}/api/chat"))
                    .timeout(Duration::from_secs(20))
                    .json(&json!({ "model": model, "messages": msgs, "stream": false, "options": { "num_predict": 192 } }))
                    .send()
                    .await
                {
                    if let Ok(v) = resp.json::<Value>().await {
                        if let Some(ans) = v.get("message").and_then(|m| m.get("content")).and_then(|x| x.as_str()) {
                            return Ok(Json(json!({
                                "ok": true,
                                "kind": "answer",
                                "text": ans,
                                "panels": matched_panels,
                                "used_llm": true,
                                "model": model,
                                "snapshot": snapshot,
                                "mode": "ollama",
                                "answer": ans,
                                "matches": matched_panels,
                                "source": "ollama",
                            })));
                        }
                    }
                }
            }
        }
    }

    let kind = if act == "brief" { "brief" } else { "answer" };
    Ok(Json(json!({
        "ok": true,
        "kind": kind,
        "text": deterministic_brief,
        "panels": matched_panels,
        "used_llm": false,
        "snapshot": snapshot,
        "mode": kind,
        "answer": deterministic_brief,
        "matches": matched_panels,
        "source": "deterministic",
    })))
}
