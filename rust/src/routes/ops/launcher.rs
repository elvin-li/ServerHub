use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::{
    app_bundle_path, atomic_write_text, resolve_launcher_agent, resolve_legacy_menubar_agent,
    resolve_panel_agent, run_cmd_raw,
};
use crate::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::process::Stdio;

#[derive(Deserialize)]
pub struct LoginItemPatch {
    enabled: bool,
}

pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/launcher", get(launcher_status))
        .route("/api/launcher/open", post(launcher_open))
        .route("/api/launcher/login", put(launcher_login))
        .route("/api/launcher/panel/{action}", post(launcher_panel))
}

async fn launchd_job_state(label: &str) -> Option<String> {
    let uid = unsafe { libc::getuid() };
    let (rc, out, _) = run_cmd_raw("/bin/launchctl", &["print", &format!("gui/{uid}/{label}")], 5).await;
    if rc != 0 {
        return None;
    }
    let mut depth = 0i32;
    for line in out.lines() {
        let s = line.trim();
        if depth == 1 {
            if let Some(rest) = s.strip_prefix("state = ") {
                return Some(rest.trim().to_string());
            }
        }
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
    }
    Some("unknown".to_string())
}

async fn launcher_status(
    State(state): State<AppState>,
    _auth: AuthContext,
) -> Json<Value> {
    let app = app_bundle_path();
    let (panel_plist, panel_label) = resolve_panel_agent(&state.paths);
    let (launcher_plist, launcher_label) = resolve_launcher_agent(&state.paths);
    let (_, legacy_label) = resolve_legacy_menubar_agent(&state.paths);

    let uid_str = unsafe { libc::getuid() }.to_string();
    let app_fut = async {
        let Some(ref p) = app else {
            return false;
        };
        let exe = p.join("Contents").join("MacOS").join("ServerHub");
        let exe_str = exe.to_string_lossy().to_string();
        let (rc, _, _) = run_cmd_raw("/usr/bin/pgrep", &["-u", &uid_str, "-f", "-x", &exe_str], 5).await;
        rc == 0
    };
    let (app_running, panel_state, launcher_state, legacy_state) = tokio::join!(
        app_fut,
        launchd_job_state(&panel_label),
        launchd_job_state(&launcher_label),
        launchd_job_state(&legacy_label),
    );

    Json(json!({
        "app_installed": app.is_some(),
        "app_path": app.as_ref().map(|p| p.to_string_lossy().to_string()),
        "app_running": app_running,
        "panel_running": panel_state.as_deref() == Some("running"),
        "panel_job_state": panel_state,
        "panel_registered": panel_plist.is_file(),
        "login_enabled": launcher_plist.is_file(),
        "launcher_registered": launcher_state.is_some(),
        "legacy_menubar_registered": legacy_state.is_some(),
        "runtime_path": state.paths.runtime_root.to_string_lossy(),
    }))
}

async fn launcher_open(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("launcher.admin_required")?;
    let Some(app) = app_bundle_path() else {
        return Ok(Json(json!({ "ok": false, "code": "launcher.not_installed" })));
    };
    let app_str = app.to_string_lossy().to_string();
    let (rc, out, err) = run_cmd_raw("/usr/bin/open", &["-gj", &app_str], 10).await;
    audit::record(
        &state.paths,
        "launcher_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("open"))],
    );
    Ok(Json(json!({
        "ok": rc == 0,
        "message": if rc == 0 {
            if out.trim().is_empty() { "opened".to_string() } else { out.trim().to_string() }
        } else {
            err.trim().to_string()
        }
    })))
}

async fn launcher_login(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<LoginItemPatch>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("launcher.admin_required")?;
    let (launcher_plist, launcher_label) = resolve_launcher_agent(&state.paths);
    let uid = unsafe { libc::getuid() };
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{launcher_label}");

    let res = if body.enabled {
        let Some(app) = app_bundle_path() else {
            return Ok(Json(json!({ "ok": false, "code": "launcher.not_installed" })));
        };
        let home = crate::paths::user_home()
            .ok_or_else(|| ApiError::with_detail("internal", "home directory unavailable"))?;
        let logs = home.join("Library").join("Logs");
        let _ = std::fs::create_dir_all(&logs);
        let mut dict = plist::Dictionary::new();
        dict.insert("Label".to_string(), plist::Value::String(launcher_label.clone()));
        dict.insert(
            "ProgramArguments".to_string(),
            plist::Value::Array(vec![
                plist::Value::String("/usr/bin/open".to_string()),
                plist::Value::String("-gj".to_string()),
                plist::Value::String(app.to_string_lossy().to_string()),
            ]),
        );
        dict.insert("RunAtLoad".to_string(), plist::Value::Boolean(true));
        dict.insert("ProcessType".to_string(), plist::Value::String("Interactive".to_string()));
        dict.insert("LimitLoadToSessionType".to_string(), plist::Value::String("Aqua".to_string()));
        dict.insert(
            "StandardOutPath".to_string(),
            plist::Value::String(logs.join("serverhub-launcher.out.log").to_string_lossy().to_string()),
        );
        dict.insert(
            "StandardErrorPath".to_string(),
            plist::Value::String(logs.join("serverhub-launcher.err.log").to_string_lossy().to_string()),
        );
        let mut buf = Vec::new();
        plist::Value::Dictionary(dict)
            .to_writer_xml(&mut buf)
            .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
        atomic_write_text(&launcher_plist, &buf, 0o644)
            .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
        let _ = run_cmd_raw("/bin/launchctl", &["bootout", &target], 8).await;
        let _ = run_cmd_raw("/bin/launchctl", &["enable", &target], 5).await;
        let plist_str = launcher_plist.to_string_lossy().to_string();
        let (rc, _, err) = run_cmd_raw("/bin/launchctl", &["bootstrap", &domain, &plist_str], 10).await;
        let ok = rc == 0 || launchd_job_state(&launcher_label).await.is_some();
        json!({ "ok": ok, "message": if ok { "enabled".to_string() } else { err } })
    } else {
        let _ = run_cmd_raw("/bin/launchctl", &["bootout", &target], 8).await;
        let _ = run_cmd_raw("/bin/launchctl", &["disable", &target], 5).await;
        let _ = std::fs::remove_file(&launcher_plist);
        let ok = launchd_job_state(&launcher_label).await.is_none() && !launcher_plist.exists();
        json!({ "ok": ok, "message": if ok { "disabled" } else { "bootout failed" } })
    };

    audit::record(
        &state.paths,
        "launcher_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("login_item")), ("enabled", json!(body.enabled))],
    );
    Ok(Json(res))
}

async fn launcher_panel(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(action): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("launcher.admin_required")?;
    if !matches!(action.as_str(), "restart" | "stop") {
        return Err(ApiError::with_param("launcher.bad_action", "action", action));
    }
    let (_, panel_label) = resolve_panel_agent(&state.paths);
    let uid = unsafe { libc::getuid() };
    let target = format!("gui/{uid}/{panel_label}");
    let script = if action == "restart" {
        format!("sleep 0.6; exec /bin/launchctl kickstart -k '{target}'")
    } else {
        format!("sleep 0.6; exec /bin/launchctl bootout '{target}'")
    };
    let _ = tokio::process::Command::new("/bin/sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    audit::record(
        &state.paths,
        "launcher_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(action))],
    );
    Ok(Json(json!({ "ok": true, "message": format!("panel {action} scheduled") })))
}
