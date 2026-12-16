use super::sites::probe_tcp_open;
use crate::audit;
use crate::auth::AuthContext;
use crate::config::default_route_interface;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use axum::extract::State;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Deserialize)]
pub struct PowerBody {
    action: String,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct WolBody {
    #[serde(default = "default_true")]
    enabled: bool,
}
fn default_true() -> bool {
    true
}

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/system/power", get(power_overview))
        .route("/api/system/power/action", post(power_action))
        .route("/api/system/power/wol", put(power_wol))
        .route("/api/system/screensharing", get(screensharing_status))
        .route("/api/system/screensharing/enable", post(screensharing_enable))
        .route("/api/system/screensharing/disable", post(screensharing_disable))
}

async fn screensharing_info(state: &AppState) -> Value {
    let running = probe_tcp_open(5900).await;
    let host = state.config.host_ip();
    let vnc_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    json!({
        "running": running,
        "port": 5900,
        "host": host,
        "vnc_url": format!("vnc://{vnc_host}:5900"),
        "hint": if running {
            "Enabled: click “Remote Connect” to connect with the built-in Screen Sharing app"
        } else {
            "Disabled: click “Enable Screen Sharing”, or turn it on manually in System Settings › General › Sharing › Screen Sharing"
        }
    })
}

pub async fn power_overview_for_parity(state: &AppState) -> Value {
    let dev = default_route_interface().unwrap_or_default();
    let ss = screensharing_info(state).await;
    json!({
        "iface": dev,
        "host_ip": state.config.host_ip(),
        "screen_sharing": ss,
    })
}

pub async fn collect_power_overview(state: &AppState) -> Value {
    let dev = default_route_interface().unwrap_or_default();
    let mac_fut = async {
        if dev.is_empty() {
            return String::new();
        }
        let (rc, out, _) = run_cmd_raw("/sbin/ifconfig", &[&dev], 5).await;
        if rc != 0 {
            return String::new();
        }
        for ln in out.lines() {
            let s = ln.trim();
            if let Some(rest) = s.strip_prefix("ether ") {
                if let Some(tok) = rest.split_whitespace().next() {
                    return tok.to_string();
                }
            }
        }
        String::new()
    };
    let womp_fut = async {
        let (rc, out, _) = run_cmd_raw("/usr/bin/pmset", &["-g"], 5).await;
        if rc != 0 {
            return None;
        }
        for ln in out.lines() {
            let mut it = ln.split_whitespace();
            if it.next() == Some("womp") {
                if let Some(v) = it.next() {
                    return Some(v == "1");
                }
            }
        }
        None
    };
    let (mac, womp, ss) = tokio::join!(mac_fut, womp_fut, screensharing_info(state));
    let host_ip = state.config.host_ip();
    json!({
        "actions": ["shutdown", "restart", "sleep"],
        "wol": {
            "enabled": womp,
            "iface": dev,
            "mac": mac,
            "hint": "Wake-on-LAN can only wake a sleeping machine, and the magic packet must come from another device on the LAN; it cannot power on a Mac that is fully shut down.",
        },
        "screen_sharing": ss,
        "host_ip": host_ip,
        "perf_tips": [
            "In the client's Screen Sharing app, choose View › Adaptive Quality for a more responsive session on weak networks.",
            "On the controlled Mac, lowering the resolution and disabling dynamic wallpaper/transparency noticeably improves VNC smoothness.",
            "Between two Macs, prefer the built-in Screen Sharing over third-party VNC clients — it uses Apple-optimized encoding.",
            "Keep the machine awake while remoting: raise displaysleep in power management or use a caffeinate-style tool."
        ]
    })
}

async fn power_overview(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(collect_power_overview(&state).await))
}

async fn power_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<PowerBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let act = body.action.trim().to_ascii_lowercase();
    if !matches!(act.as_str(), "shutdown" | "restart" | "sleep") {
        return Err(ApiError::with_param("power.unknown_action", "action", act));
    }
    if !body.confirm {
        return Err(ApiError::from_code("power.confirm_required"));
    }
    let act_bg = act.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if act_bg == "sleep" {
            let _ = run_cmd_raw("/usr/bin/pmset", &["sleepnow"], 10).await;
        } else {
            let verb = if act_bg == "shutdown" { "shut down" } else { "restart" };
            let script = format!("tell app \"System Events\" to {verb}");
            let (rc, _, _) = run_cmd_raw("/usr/bin/osascript", &["-e", &script], 15).await;
            if rc != 0 {
                let flag = if act_bg == "shutdown" { "-h" } else { "-r" };
                let _ = run_cmd_raw("/usr/bin/sudo", &["-n", "/sbin/shutdown", flag, "now"], 10).await;
            }
        }
    });
    audit::record(
        &state.paths,
        "power_action",
        &auth.username,
        &auth.client_id,
        &[("action", json!(act))],
    );
    Ok(Json(json!({
        "ok": true,
        "action": act,
        "scheduled_in_sec": 2.0,
        "message": format!("{act} command sent; it will run in about 2 seconds"),
    })))
}

async fn power_wol(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<WolBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let val = if body.enabled { "1" } else { "0" };
    let (mut rc, mut out, mut err) = run_cmd_raw("/usr/bin/pmset", &["-a", "womp", val], 8).await;
    if rc != 0 {
        (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/usr/bin/pmset", "-a", "womp", val], 8).await;
    }
    let ok = rc == 0;
    let msg = if ok {
        format!("Wake-on-LAN {}", if body.enabled { "enabled" } else { "disabled" })
    } else {
        let base = if !err.trim().is_empty() { err } else { out };
        format!("{} · run manually: sudo pmset -a womp {val}", base.trim())
    };
    audit::record(
        &state.paths,
        "power_wol_changed",
        &auth.username,
        &auth.client_id,
        &[
            ("action", json!(if body.enabled { "enable" } else { "disable" })),
            ("outcome", json!(if ok { "success" } else { "failure" })),
        ],
    );
    Ok(Json(json!({ "ok": ok, "enabled": body.enabled, "message": msg })))
}

async fn screensharing_status(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(screensharing_info(&state).await))
}

async fn set_screen_sharing(
    state: &AppState,
    auth: &AuthContext,
    enabled: bool,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    let plist = "/System/Library/LaunchDaemons/com.apple.screensharing.plist";
    let args = if enabled {
        vec!["-n", "/bin/launchctl", "load", "-w", plist]
    } else {
        vec!["-n", "/bin/launchctl", "unload", "-w", plist]
    };
    let (rc, _, err) = run_cmd_raw("/usr/bin/sudo", &args, 15).await;
    let ok = rc == 0;
    audit::record(
        &state.paths,
        "system_sharing_changed",
        &auth.username,
        &auth.client_id,
        &[
            ("action", json!(if enabled { "enable" } else { "disable" })),
            ("service", json!("screen_sharing")),
            ("outcome", json!(if ok { "success" } else { "failure" })),
        ],
    );
    if !ok {
        return Err(ApiError::with_detail("shares.operation_failed", err.trim()));
    }
    Ok(Json(json!({
        "ok": true,
        "service": "screen_sharing",
        "enabled": enabled,
    })))
}

async fn screensharing_enable(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    set_screen_sharing(&state, &auth, true).await
}

async fn screensharing_disable(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    set_screen_sharing(&state, &auth, false).await
}
