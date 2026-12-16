use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::native::macos::collect_system_stats;
use crate::routes::ops::{power_overview_for_parity, ups_snapshot_for_parity};
use crate::routes::settings::build_public_settings;
use crate::AppState;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use chrono::Local;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashSet;

#[derive(Deserialize)]
pub struct IdentityBody {
    computer_name: Option<String>,
    comment: Option<String>,
    host_ip: Option<String>,
}

#[derive(Deserialize)]
pub struct PowerPrefBody {
    key: String,
    value: i64,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/users", get(api_users))
        .route("/api/health/checks", get(api_health_checks))
        .route("/api/identity", get(api_identity).put(api_identity_put))
        .route("/api/docker/info", get(api_docker_info))
        .route("/api/scheduler", get(api_scheduler))
        .route("/api/settings/system", get(api_settings_system))
        .route("/api/settings/datetime", get(api_settings_datetime))
        .route("/api/settings/power", get(api_settings_power).post(api_settings_power_set))
        .route("/api/settings/disk", get(api_settings_disk))
        .route("/api/settings/other", get(api_settings_other))
        .route("/api/settings/thresholds", get(api_settings_thresholds))
        .route("/api/settings/vms", get(api_settings_vms))
        .route("/api/settings/scheduler", get(api_settings_scheduler))
        .route("/api/diagnostics", get(api_diagnostics))
        .route("/api/diagnostics/download", get(api_diagnostics_download))
}

async fn api_users(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (_, out, _) = run_cmd_raw("/usr/bin/dscl", &[".", "-list", "/Users", "UniqueID"], 8).await;
    let (_, admin_line, _) = run_cmd_raw("/usr/bin/dscl", &[".", "-read", "/Groups/admin", "GroupMembership"], 8).await;
    let admins: HashSet<String> = admin_line
        .strip_prefix("GroupMembership:")
        .unwrap_or(&admin_line)
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let mut users = Vec::new();
    for ln in out.lines() {
        let mut parts = ln.split_whitespace();
        let Some(name) = parts.next() else { continue };
        let Ok(uid) = parts.next().unwrap_or("-1").parse::<i64>() else { continue };
        if (uid < 500 && name != "root") || matches!(name, "nobody" | "daemon" | "null") {
            continue;
        }
        let (_, meta_out, _) = run_cmd_raw(
            "/usr/bin/dscl",
            &[".", "-read", &format!("/Users/{name}"), "NFSHomeDirectory", "UserShell", "RealName"],
            4,
        )
        .await;
        let dscl_field = |key: &str| -> String {
            let prefix = format!("{key}:");
            meta_out
                .lines()
                .find(|l| l.starts_with(&prefix))
                .map(|l| l.trim_start_matches(&prefix).trim().to_string())
                .unwrap_or_default()
        };
        let home = dscl_field("NFSHomeDirectory");
        let shell = dscl_field("UserShell");
        let gecos = dscl_field("RealName");
        let is_adm = uid == 0 || admins.contains(name);
        users.push(json!({
            "name": name,
            "uid": uid,
            "admin": is_adm,
            "home": home,
            "shell": shell,
            "gecos": gecos,
            "groups": if is_adm { json!(["staff", "admin"]) } else { json!(["staff"]) },
        }));
    }
    users.sort_by_key(|u| u.get("uid").and_then(|v| v.as_i64()).unwrap_or(0));
    let mut admin_list: Vec<String> = admins.into_iter().collect();
    admin_list.sort();
    Ok(Json(json!({ "users": users, "admins": admin_list, "count": users.len() })))
}

async fn api_health_checks(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let st = state.workloads.full_status(false).await;
    let counts = st.get("counts").cloned().unwrap_or(json!({}));
    let down = counts.get("down").and_then(|v| v.as_u64()).unwrap_or(0);
    let warn = counts.get("warn").and_then(|v| v.as_u64()).unwrap_or(0);
    let engine_up = st.get("engine_up").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut checks = vec![
        json!({
            "id": "container-engine",
            "name": "Apple Container Engine",
            "level": if engine_up { "ok" } else { "warn" },
            "ok": engine_up,
            "detail": if engine_up { "Running" } else { "Unavailable" },
            "fix": if engine_up { "" } else { "Start Apple Container system service" },
        }),
        json!({
            "id": "workloads-down",
            "name": "Services down",
            "level": if down == 0 { "ok" } else { "error" },
            "ok": down == 0,
            "detail": format!("{down} down, {warn} warning"),
            "fix": if down == 0 { "" } else { "Inspect down services in Workloads" },
        }),
    ];
    let (_, df_out, _) = run_cmd_raw("/bin/df", &["-kP", "/"], 5).await;
    if let Some(line) = df_out.lines().nth(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if let Some(cap) = cols.get(4) {
            let pct = cap.trim_end_matches('%').parse::<u64>().unwrap_or(0);
            let ok = pct < 90;
            checks.push(json!({
                "id": "root-disk",
                "name": "System volume usage",
                "level": if ok { "ok" } else { "warn" },
                "ok": ok,
                "detail": format!("{pct}% used"),
                "fix": if ok { "" } else { "Free disk space on /" },
            }));
        }
    }
    let ok_cnt = checks
        .iter()
        .filter(|c| c.get("level").and_then(|v| v.as_str()) == Some("ok"))
        .count();
    let warn_cnt = checks
        .iter()
        .filter(|c| c.get("level").and_then(|v| v.as_str()) == Some("warn"))
        .count();
    let error_cnt = checks
        .iter()
        .filter(|c| !matches!(c.get("level").and_then(|v| v.as_str()), Some("ok" | "warn")))
        .count();
    Ok(Json(json!({
        "ok": true,
        "healthy": error_cnt == 0 && warn_cnt == 0,
        "level": if error_cnt == 0 { "ok" } else { "error" },
        "total": checks.len(),
        "down": down,
        "warn": warn,
        "summary": {
            "ok": ok_cnt,
            "warn": warn_cnt,
            "error": error_cnt,
            "total": checks.len(),
        },
        "checks": checks,
        "ts": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "ok_count": ok_cnt,
    })))
}

async fn collect_identity(state: &AppState) -> Value {
    let ((_, host, _), (_, comp, _), (_, local, _), (_, model, _)) = tokio::join!(
        run_cmd_raw("/bin/hostname", &[], 3),
        run_cmd_raw("/usr/sbin/scutil", &["--get", "ComputerName"], 3),
        run_cmd_raw("/usr/sbin/scutil", &["--get", "LocalHostName"], 3),
        run_cmd_raw("/usr/sbin/sysctl", &["-n", "hw.model"], 3),
    );
    let comment = state
        .config
        .settings()
        .get("identity_comment")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let cfg_host = state
        .config
        .settings()
        .get("host_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("auto")
        .to_string();
    let sys = collect_system_stats();
    json!({
        "computer_name": comp.trim(),
        "local_hostname": local.trim(),
        "hostname": host.trim(),
        "model": model.trim(),
        "comment": comment,
        "host_ip": state.config.host_ip(),
        "host_ip_config": cfg_host,
        "platform": format!("macOS {} ({})", sys.os_version, sys.arch),
        "timezone": Local::now().format("%Z").to_string(),
    })
}

async fn api_identity(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(collect_identity(&state).await))
}

async fn api_identity_put(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<IdentityBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if let Some(ref cn) = body.computer_name {
        let trimmed = cn.trim();
        if !trimmed.is_empty() {
            let _ = run_cmd_raw("/usr/sbin/scutil", &["--set", "ComputerName", trimmed], 5).await;
        }
    }
    let comment = body.comment.clone();
    let hip = body.host_ip.clone();
    if comment.is_some() || hip.is_some() {
        let _ = state.config.mutate(move |doc| {
            let settings = doc
                .as_object_mut()
                .expect("root")
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            if let Some(c) = comment {
                settings.insert("identity_comment".to_string(), json!(c));
            }
            if let Some(h) = hip {
                settings.insert("host_ip".to_string(), json!(h.trim()));
            }
            Ok(())
        });
        state.workloads.invalidate();
    }
    audit::record(
        &state.paths,
        "identity_changed",
        &auth.username,
        &auth.client_id,
        &[("computer_name", json!(body.computer_name.unwrap_or_default()))],
    );
    Ok(Json(json!({ "ok": true, "identity": collect_identity(&state).await })))
}

async fn api_docker_info(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let inv = state.workloads.apple.inventory("containers", false).await;
    let imgs = state.workloads.apple.inventory("image", false).await;
    let total = inv.as_ref().map(|r| r.len()).unwrap_or(0);
    let running = inv
        .as_ref()
        .map(|r| {
            r.iter()
                .filter(|x| x.get("state").and_then(|v| v.as_str()) == Some("running"))
                .count()
        })
        .unwrap_or(0);
    let sys = collect_system_stats();
    Ok(Json(json!({
        "engine_up": inv.is_some(),
        "docker_cli": crate::native::bins::container_bin().unwrap_or_default(),
        "orb_cli": "",
        "orb_version": "Apple container",
        "info": {
            "ServerVersion": "apple-container",
            "Name": "Apple Container",
            "OperatingSystem": "macOS",
            "Architecture": sys.arch,
            "NCPU": sys.cpus,
            "Containers": total,
            "ContainersRunning": running,
            "ContainersPaused": 0,
            "ContainersStopped": total.saturating_sub(running),
            "Images": imgs.map(|i| i.len()).unwrap_or(0),
            "MemTotal": sys.mem_total_bytes,
            "DockerRootDir": "",
            "Driver": "apple-container",
            "LoggingDriver": "json-file",
            "CgroupDriver": "",
        }
    })))
}

async fn collect_scheduler_timers(state: &AppState) -> Vec<Value> {
    let mut timers = Vec::new();
    let Ok(ents) = std::fs::read_dir(&state.paths.agents_dir) else {
        return timers;
    };
    for ent in ents.flatten() {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("plist") || !p.is_file() {
            continue;
        }
        let Ok(val) = plist::Value::from_file(&p) else { continue };
        let Some(dict) = val.as_dictionary() else { continue };
        let has_interval = dict.contains_key("StartInterval") || dict.contains_key("StartCalendarInterval");
        if !has_interval {
            continue;
        }
        let label = dict
            .get("Label")
            .and_then(|v| v.as_string())
            .unwrap_or("")
            .to_string();
        let interval = dict.get("StartInterval").and_then(|v| v.as_signed_integer());
        let prog = dict
            .get("ProgramArguments")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string())
            .or_else(|| dict.get("Program").and_then(|v| v.as_string()))
            .unwrap_or("")
            .to_string();
        let cal = dict
            .get("StartCalendarInterval")
            .map(|_| "calendar".to_string())
            .unwrap_or_default();
        timers.push(json!({
            "label": label,
            "plist": p.to_string_lossy(),
            "start_interval": interval,
            "interval_sec": interval.unwrap_or(0),
            "interval": interval.map(|s| format!("{s}s")).unwrap_or_else(|| cal.clone()),
            "calendar": cal,
            "program": prog,
            "has_calendar": dict.contains_key("StartCalendarInterval"),
            "run_at_load": dict.get("RunAtLoad").and_then(|v| v.as_boolean()).unwrap_or(false),
        }));
    }
    timers
}

async fn api_scheduler(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let timers = collect_scheduler_timers(&state).await;
    Ok(Json(json!({
        "timers": timers,
        "count": timers.len(),
        "hint": "From StartInterval / Calendar entries in LaunchAgents",
    })))
}

async fn collect_datetime_info() -> Value {
    let ((_, tz, _), (_, ntp, _), (_, nsrv, _)) = tokio::join!(
        run_cmd_raw("/usr/sbin/systemsetup", &["-gettimezone"], 4),
        run_cmd_raw("/usr/sbin/systemsetup", &["-getusingnetworktime"], 4),
        run_cmd_raw("/usr/sbin/systemsetup", &["-getnetworktimeserver"], 4),
    );
    json!({
        "now": Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string(),
        "unix": chrono::Utc::now().timestamp(),
        "timezone": tz.trim().trim_start_matches("Time Zone:").trim(),
        "ntp_enabled": ntp.to_ascii_lowercase().contains("on"),
        "ntp_server": nsrv.trim().trim_start_matches("Network Time Server:").trim(),
        "hint": "",
    })
}

async fn collect_power_info() -> Value {
    let ((_, pm_g, _), ups) = tokio::join!(
        run_cmd_raw("/usr/bin/pmset", &["-g"], 5),
        ups_snapshot_for_parity(),
    );
    let mut prefs = Map::new();
    for ln in pm_g.lines() {
        let mut parts = ln.split_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if let Ok(n) = v.parse::<i64>() {
                prefs.insert(k.to_string(), json!(n));
            }
        }
    }
    let prefs_obj = Value::Object(prefs);
    json!({
        "settings": prefs_obj,
        "prefs": prefs_obj,
        "raw": pm_g,
        "ups": ups,
        "assertions": [],
        "assertion_count": 0,
        "hint": "",
    })
}

async fn api_settings_datetime(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(collect_datetime_info().await))
}

async fn api_settings_power(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(collect_power_info().await))
}

async fn api_settings_power_set(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<PowerPrefBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !matches!(body.key.as_str(), "sleep" | "displaysleep" | "disksleep" | "womp" | "autorestart") {
        return Err(ApiError::with_param("power.bad_pref", "key", body.key));
    }
    let val_s = body.value.to_string();
    let (mut rc, _, mut err) = run_cmd_raw("/usr/bin/pmset", &["-a", &body.key, &val_s], 8).await;
    if rc != 0 {
        (rc, _, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/usr/bin/pmset", "-a", &body.key, &val_s], 8).await;
    }
    audit::record(
        &state.paths,
        "settings_power_changed",
        &auth.username,
        &auth.client_id,
        &[("pref", json!(body.key)), ("value", json!(body.value))],
    );
    Ok(Json(json!({
        "ok": rc == 0,
        "key": body.key,
        "value": body.value,
        "message": if rc == 0 { "Updated".to_string() } else { err },
    })))
}

async fn api_settings_disk(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(json!({ "power": collect_power_info().await })))
}

async fn api_settings_other(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(build_public_settings(&state)))
}

async fn api_settings_thresholds(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let pub_s = build_public_settings(&state);
    Ok(Json(pub_s.get("thresholds").cloned().unwrap_or(json!({}))))
}

async fn api_settings_vms(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let has_utm = std::path::Path::new("/Applications/UTM.app/Contents/MacOS/utmctl").is_file();
    Ok(Json(json!({ "utm_installed": has_utm, "vms": [] })))
}

async fn api_settings_scheduler(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let timers = collect_scheduler_timers(&state).await;
    Ok(Json(json!({ "timers": timers, "count": timers.len() })))
}

async fn api_settings_system(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let (id, dt, pw) = tokio::join!(collect_identity(&state), collect_datetime_info(), collect_power_info());
    let timers = collect_scheduler_timers(&state).await;
    let pub_s = build_public_settings(&state);
    let shares = state.config.settings().get("shares").cloned().unwrap_or_else(|| json!({}));
    let alias_auto = state.config.settings().get("alias_auto").cloned().unwrap_or_else(|| json!({}));
    let has_utm = std::path::Path::new("/Applications/UTM.app/Contents/MacOS/utmctl").is_file();
    Ok(Json(json!({
        "identity": id,
        "datetime": dt,
        "power": pw.clone(),
        "disk": json!({ "power": pw }),
        "alias_auto": alias_auto,
        "shares": shares,
        "management": pub_s,
        "vms": { "utm_installed": has_utm, "vms": [] },
        "other": pub_s,
        "scheduler": { "timers": timers, "count": timers.len() },
    })))
}

async fn collect_diag_bundle(state: &AppState) -> Value {
    let (id, dt, pw, st) = tokio::join!(
        collect_identity(state),
        collect_datetime_info(),
        collect_power_info(),
        state.workloads.full_status(false),
    );
    let pub_s = build_public_settings(state);
    let engine_up = st.get("engine_up").and_then(|v| v.as_bool()).unwrap_or(false);
    let hostname = id.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let platform = id.get("platform").and_then(|v| v.as_str()).unwrap_or("macOS").to_string();
    json!({
        "generated_at": Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string(),
        "version": env!("CARGO_PKG_VERSION"),
        "backend": "serverhub-rs",
        "hostname": hostname,
        "platform": platform,
        "system": collect_system_stats(),
        "identity": id,
        "datetime": dt,
        "power": pw,
        "power_overview": power_overview_for_parity(state).await,
        "counts": st.get("counts").cloned().unwrap_or(json!({})),
        "docker": { "engine_up": engine_up },
        "management": pub_s,
        "other": pub_s,
        "vms": { "vms": [] },
        "metrics_latest": state.store.latest_metric().unwrap_or_else(|| json!({})),
        "health": { "ok": true, "engine_up": engine_up },
        "settings": pub_s,
    })
}

async fn api_diagnostics(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mut bundle = collect_diag_bundle(&state).await;
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let out_path = state.paths.data_dir.join(format!("diagnostics-{stamp}.json"));
    if let Ok(pretty) = serde_json::to_string_pretty(&bundle) {
        if std::fs::write(&out_path, &pretty).is_ok() {
            if let Some(m) = bundle.as_object_mut() {
                m.insert("saved_path".to_string(), json!(out_path.to_string_lossy()));
            }
        }
    }
    Ok(Json(bundle))
}

async fn api_diagnostics_download(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<impl IntoResponse, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let body = serde_json::to_string_pretty(&collect_diag_bundle(&state).await).unwrap_or_else(|_| "{}".to_string());
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let disp = format!("attachment; filename=\"serverhub-diagnostics-{stamp}.json\"");
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
            (axum::http::header::CONTENT_DISPOSITION, disp),
        ],
        body,
    ))
}
