use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{read_json_capped, run_cmd_raw};
use crate::AppState;
use axum::extract::State;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Deserialize)]
pub struct UpsShutdownPatch {
    enabled: Option<bool>,
    trigger_pct: Option<Value>,
    trigger_remaining_min: Option<Value>,
    require_both: Option<bool>,
    stacks: Option<Value>,
    stop_scripts: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct UpsSettingsPatch {
    alerts_enabled: Option<bool>,
    low_battery_pct: Option<u64>,
    shutdown: Option<UpsShutdownPatch>,
}

#[derive(Deserialize)]
pub struct UpsHaltPatch {
    haltlevel: i64,
}


pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/ups", get(ups_status))
        .route("/api/ups/settings", put(ups_settings_put))
        .route("/api/ups/shutdown/plan", get(ups_shutdown_plan))
        .route("/api/ups/shutdown/drill", post(ups_shutdown_drill))
        .route("/api/ups/halt", put(ups_halt))
}

pub async fn ups_snapshot_for_parity() -> Value {
    ups_snapshot().await
}

pub async fn ups_snapshot() -> Value {
    let (batt_res, ups_res) = tokio::join!(
        run_cmd_raw("/usr/bin/pmset", &["-g", "batt"], 5),
        run_cmd_raw("/usr/bin/pmset", &["-g", "ups"], 5),
    );
    let mut source = "unknown";
    let mut present = false;
    let mut device_name: Option<String> = None;
    let mut percent: Option<u64> = None;
    let mut charging = false;
    let mut remaining_min: Option<u64> = None;
    for line in batt_res.1.lines() {
        let s = line.trim();
        let low = s.to_ascii_lowercase();
        if low.contains("now drawing from") {
            if low.contains("ac") {
                source = "ac";
            } else if low.contains("ups") {
                source = "ups";
            } else if low.contains("battery") {
                source = "battery";
            }
            continue;
        }
        if s.starts_with('-') && !low.contains("present: false") {
            present = true;
            let body = &s[1..];
            let name = body.split("(id=").next().unwrap_or("").split('\t').next().unwrap_or("").trim();
            if !name.is_empty() {
                device_name = Some(name.to_string());
            }
            if let Some(pct_idx) = body.find('%') {
                let prefix = &body[..pct_idx];
                let digits: String = prefix.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<String>().chars().rev().collect();
                if let Ok(v) = digits.parse::<u64>() {
                    percent = Some(v.min(100));
                }
            }
            charging = (low.contains("charging") && !low.contains("discharging") && !low.contains("not charging"))
                || low.contains("finishing charge");
            if !charging && !low.contains("charged") && !low.contains("ac attached") {
                if let Some(rem_idx) = low.find(" remaining") {
                    let before = &low[..rem_idx];
                    if let Some(tok) = before.split_whitespace().last() {
                        if let Some((h, m)) = tok.split_once(':') {
                            if let (Ok(hv), Ok(mv)) = (h.parse::<u64>(), m.parse::<u64>()) {
                                remaining_min = Some(hv * 60 + mv);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut halt_level: Option<i64> = None;
    let mut halt_after: Option<i64> = None;
    let mut halt_remain: Option<i64> = None;
    for line in ups_res.1.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("haltlevel") => halt_level = it.next().and_then(|s| s.parse::<i64>().ok()),
            Some("haltafter") => halt_after = it.next().and_then(|s| s.parse::<i64>().ok()),
            Some("haltremain") => halt_remain = it.next().and_then(|s| s.parse::<i64>().ok()),
            _ => {}
        }
    }
    let halt_levels = if halt_level.is_some() || halt_after.is_some() || halt_remain.is_some() {
        json!({
            "haltlevel": halt_level,
            "haltafter": halt_after,
            "haltremain": halt_remain,
        })
    } else {
        Value::Null
    };
    json!({
        "present": present,
        "source": source,
        "on_ac": source == "ac",
        "on_battery": source == "ups" || source == "battery",
        "name": device_name,
        "device_name": device_name,
        "battery_percent": percent,
        "charging": charging,
        "time_remaining_min": remaining_min,
        "haltlevel": halt_level,
        "halt_levels": halt_levels,
        "hint": "",
    })
}

fn ups_cfg_with_defaults(state: &AppState) -> Value {
    let settings = state.config.settings();
    let raw = settings.get("ups").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let sd_raw = raw.get("shutdown").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    json!({
        "alerts_enabled": raw.get("alerts_enabled").and_then(|v| v.as_bool()).unwrap_or(true),
        "low_battery_pct": raw.get("low_battery_pct").and_then(|v| v.as_u64()).unwrap_or(20),
        "shutdown": {
            "enabled": sd_raw.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            "trigger_pct": sd_raw.get("trigger_pct").cloned().unwrap_or(json!(25)),
            "trigger_remaining_min": sd_raw.get("trigger_remaining_min").cloned().unwrap_or(Value::Null),
            "require_both": sd_raw.get("require_both").and_then(|v| v.as_bool()).unwrap_or(false),
            "stacks": sd_raw.get("stacks").cloned().unwrap_or(json!("all")),
            "stop_scripts": sd_raw.get("stop_scripts").cloned().unwrap_or(json!([])),
        }
    })
}

async fn ups_drill_payload(state: &AppState) -> Value {
    let snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(state);
    let sd = cfg.get("shutdown").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let present = snap.get("present").and_then(|v| v.as_bool()).unwrap_or(false);
    let on_batt = snap.get("on_battery").and_then(|v| v.as_bool()).unwrap_or(false);
    let pct = snap.get("battery_percent").and_then(|v| v.as_u64());
    let rem = snap.get("time_remaining_min").and_then(|v| v.as_u64());
    let enabled = sd.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    let trig_pct = sd.get("trigger_pct").and_then(|v| v.as_u64());
    let trig_rem = sd.get("trigger_remaining_min").and_then(|v| v.as_u64());
    let req_both = sd.get("require_both").and_then(|v| v.as_bool()).unwrap_or(false);
    let cond_pct = match (pct, trig_pct) {
        (Some(p), Some(tp)) => Some(p <= tp),
        _ => None,
    };
    let cond_rem = match (rem, trig_rem) {
        (Some(r), Some(tr)) => Some(r <= tr),
        _ => None,
    };
    let would = if present && on_batt {
        if req_both {
            matches!((cond_pct, cond_rem), (Some(true), Some(true)) | (Some(true), None) | (None, Some(true)))
        } else {
            cond_pct == Some(true) || cond_rem == Some(true)
        }
    } else {
        false
    };
    let mut steps = Vec::new();
    let mut scripts_cat = Vec::new();
    for sc in state.config.scripts() {
        if sc.stop.is_some() || sc.apple_container.is_some() {
            steps.push(json!({ "kind": "script", "id": sc.id, "name": sc.name, "running": false }));
            scripts_cat.push(json!({ "id": sc.id, "name": sc.name }));
        }
    }
    let stacks_cat: Vec<Value> = state
        .config
        .load()
        .get("stacks")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let id = s.get("id").and_then(|v| v.as_str())?;
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or(id);
                    Some(json!({ "id": id, "name": name }))
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "enabled": enabled,
        "would_trigger_now": enabled && would,
        "reason": "",
        "sensor_present": present,
        "on_battery": on_batt,
        "battery_percent": pct,
        "time_remaining_min": rem,
        "steps": steps,
        "catalog": { "stacks": stacks_cat, "scripts": scripts_cat },
    })
}

async fn ups_status(State(state): State<AppState>, _auth: AuthContext) -> Json<Value> {
    let mut snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(&state);
    let mut policy_state = read_json_capped(&state.paths.ups_policy_state_file(), 64 * 1024)
        .unwrap_or_else(|| json!({ "phase": "idle", "last_run": Value::Null }));
    if let Some(ps) = policy_state.as_object_mut() {
        if !ps.contains_key("last") {
            let last_val = ps.get("last_run").cloned().unwrap_or(Value::Null);
            ps.insert("last".to_string(), last_val);
        }
    }
    let mut scripts_cat = Vec::new();
    for sc in state.config.scripts() {
        if sc.stop.is_some() || sc.apple_container.is_some() {
            scripts_cat.push(json!({ "id": sc.id, "name": sc.name }));
        }
    }
    let stacks_cat: Vec<Value> = state
        .config
        .load()
        .get("stacks")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let id = s.get("id").and_then(|v| v.as_str())?;
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or(id);
                    Some(json!({ "id": id, "name": name }))
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(m) = snap.as_object_mut() {
        m.insert("settings".to_string(), cfg);
        m.insert("shutdown_state".to_string(), policy_state.clone());
        m.insert("last".to_string(), policy_state.get("last_run").cloned().unwrap_or(Value::Null));
        m.insert("catalog".to_string(), json!({ "stacks": stacks_cat, "scripts": scripts_cat }));
    }
    Json(snap)
}

async fn ups_settings_put(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<UpsSettingsPatch>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if body.alerts_enabled.is_none() && body.low_battery_pct.is_none() && body.shutdown.is_none() {
        return Err(ApiError::from_code("ups.empty_patch"));
    }
    state
        .config
        .mutate(move |doc| {
            let root = doc.as_object_mut().expect("root");
            let settings = root
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            let ups_obj = settings
                .entry("ups")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("ups");
            if let Some(ae) = body.alerts_enabled {
                ups_obj.insert("alerts_enabled".to_string(), json!(ae));
            }
            if let Some(lb) = body.low_battery_pct {
                ups_obj.insert("low_battery_pct".to_string(), json!(lb.clamp(5, 95)));
            }
            if let Some(sd) = body.shutdown {
                let sd_obj = ups_obj
                    .entry("shutdown")
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .expect("shutdown");
                if let Some(en) = sd.enabled {
                    sd_obj.insert("enabled".to_string(), json!(en));
                }
                if let Some(tp) = sd.trigger_pct {
                    sd_obj.insert("trigger_pct".to_string(), tp);
                }
                if let Some(tr) = sd.trigger_remaining_min {
                    sd_obj.insert("trigger_remaining_min".to_string(), tr);
                }
                if let Some(rb) = sd.require_both {
                    sd_obj.insert("require_both".to_string(), json!(rb));
                }
                if let Some(st) = sd.stacks {
                    sd_obj.insert("stacks".to_string(), st);
                }
                if let Some(ss) = sd.stop_scripts {
                    sd_obj.insert("stop_scripts".to_string(), json!(ss));
                }
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    let mut snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(&state);
    if let Some(m) = snap.as_object_mut() {
        m.insert("settings".to_string(), cfg);
        m.insert("shutdown_state".to_string(), json!({ "phase": "idle" }));
    }
    Ok(Json(json!({ "ok": true, "ups": snap })))
}

async fn ups_shutdown_plan(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(ups_drill_payload(&state).await))
}

async fn ups_shutdown_drill(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let payload = ups_drill_payload(&state).await;
    audit::record(
        &state.paths,
        "ups_policy_drill",
        &auth.username,
        &auth.client_id,
        &[("would_trigger_now", payload.get("would_trigger_now").cloned().unwrap_or(json!(false)))],
    );
    Ok(Json(payload))
}

async fn ups_halt(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<UpsHaltPatch>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("auth.admin_required")?;
    let lvl = body.haltlevel;
    if lvl != -1 && !(5..=95).contains(&lvl) {
        return Err(ApiError::from_code("ups.halt_bad_level"));
    }
    let lvl_s = lvl.to_string();
    let (rc, _, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/usr/bin/pmset", "-u", "haltlevel", &lvl_s], 15).await;
    if rc != 0 {
        return Err(ApiError::with_detail("shares.authorization_unavailable", err.trim()));
    }
    audit::record(
        &state.paths,
        "ups_halt_changed",
        &auth.username,
        &auth.client_id,
        &[("haltlevel", json!(lvl))],
    );
    let mut snap = ups_snapshot().await;
    let cfg = ups_cfg_with_defaults(&state);
    if let Some(m) = snap.as_object_mut() {
        m.insert("settings".to_string(), cfg);
    }
    Ok(Json(json!({ "ok": true, "ups": snap })))
}
