use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
pub struct SMBCreateBody {
    path: String,
    name: String,
    smb_name: String,
    #[serde(default)]
    guest: bool,
    #[serde(default)]
    readonly: bool,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    time_machine: bool,
    #[serde(default)]
    tm_quota_gb: Option<i64>,
}

#[derive(Deserialize)]
pub struct SMBUpdateBody {
    smb_name: String,
    #[serde(default)]
    guest: bool,
    #[serde(default)]
    readonly: bool,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    time_machine: bool,
    #[serde(default)]
    tm_quota_gb: Option<i64>,
}

#[derive(Deserialize)]
pub struct ConfirmQuery {
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
pub struct SystemServicePatch {
    enabled: bool,
}

#[derive(Deserialize)]
pub struct AclQuery {
    path: String,
}

#[derive(Deserialize)]
pub struct AclPutBody {
    path: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    entries: Vec<Value>,
    #[serde(default)]
    posix_mode: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/shares", get(shares_overview))
        .route("/api/shares/smb", post(create_share))
        .route(
            "/api/shares/smb/{record_name}",
            put(update_share).delete(delete_share),
        )
        .route("/api/shares/system/{service_id}", put(set_system_service))
        .route("/api/shares/open-system-settings", post(open_system_settings))
        .route("/api/shares/acl", get(share_acl_get).put(share_acl_put))
}

async fn shares_overview(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let ((_, host, _), (_, smb_out, _), (_, ssh_out, _), (_, smbd_out, _), (_, ss_out, _)) = tokio::join!(
        run_cmd_raw("/bin/hostname", &[], 3),
        run_cmd_raw("/usr/sbin/sharing", &["-l"], 6),
        run_cmd_raw("/usr/sbin/systemsetup", &["-getremotelogin"], 5),
        run_cmd_raw("/bin/launchctl", &["list", "com.apple.smbd"], 4),
        run_cmd_raw("/bin/launchctl", &["list", "com.apple.screensharing"], 4),
    );
    let host_trim = host.trim().to_string();
    let host_ip = state.config.host_ip();
    let mut shares = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_path: Option<String> = None;
    let mut cur_smb = String::new();
    let mut cur_guest = false;
    let mut cur_ro = false;
    let mut cur_enc = false;
    let mut cur_tm = false;
    let mut cur_tm_quota: Option<i64> = None;

    let flush_share = |shares: &mut Vec<Value>,
                       name: Option<String>,
                       path: Option<String>,
                       smb_name: &str,
                       guest: bool,
                       ro: bool,
                       enc: bool,
                       tm: bool,
                       tm_quota: Option<i64>| {
        if let Some(n) = name {
            let sname = if smb_name.is_empty() { n.clone() } else { smb_name.to_string() };
            let p = path.unwrap_or_default();
            let url = format!("smb://{host_ip}/{sname}");
            shares.push(json!({
                "record_name": n,
                "name": n,
                "smb_name": sname,
                "path": p,
                "url": url,
                "guest": guest,
                "readonly": ro,
                "encrypted": enc,
                "time_machine": tm,
                "tm_quota_gb": tm_quota,
            }));
        }
    };

    for ln in smb_out.lines() {
        let s = ln.trim();
        if let Some(rest) = s.strip_prefix("name:") {
            flush_share(&mut shares, cur_name.take(), cur_path.take(), &cur_smb, cur_guest, cur_ro, cur_enc, cur_tm, cur_tm_quota);
            cur_name = Some(rest.trim().to_string());
            cur_smb.clear();
            cur_guest = false;
            cur_ro = false;
            cur_enc = false;
            cur_tm = false;
            cur_tm_quota = None;
        } else if let Some(rest) = s.strip_prefix("path:") {
            cur_path = Some(rest.trim().to_string());
        } else if let Some(rest) = s.strip_prefix("smb name:") {
            cur_smb = rest.trim().to_string();
        } else if let Some(rest) = s.strip_prefix("smb guestaccess:") {
            cur_guest = rest.trim() == "1";
        } else if let Some(rest) = s.strip_prefix("smb readonly:") {
            cur_ro = rest.trim() == "1";
        } else if let Some(rest) = s.strip_prefix("smb sealed:") {
            cur_enc = rest.trim() == "1";
        } else if let Some(rest) = s.strip_prefix("smb timeMachine:") {
            cur_tm = rest.trim() == "1";
        } else if let Some(rest) = s.strip_prefix("smb timeMachineMaxSize:") {
            cur_tm_quota = rest.trim().parse::<i64>().ok();
        }
    }
    flush_share(&mut shares, cur_name.take(), cur_path.take(), &cur_smb, cur_guest, cur_ro, cur_enc, cur_tm, cur_tm_quota);

    let ssh_on = ssh_out.to_ascii_lowercase().contains("on");
    let smb_on = !smbd_out.trim().is_empty() || !shares.is_empty();
    let ss_on = !ss_out.trim().is_empty() && !ss_out.to_ascii_lowercase().contains("could not find");
    let tm_count = shares
        .iter()
        .filter(|s| s.get("time_machine").and_then(|v| v.as_bool()) == Some(true))
        .count();
    let system_services = vec![
        json!({ "id": "remote_login", "name": "Remote Login (SSH)", "controllable": true, "enabled": ssh_on }),
        json!({ "id": "screen_sharing", "name": "Screen Sharing (VNC)", "controllable": true, "enabled": ss_on }),
        json!({ "id": "remote_apple_events", "name": "Remote Apple Events", "controllable": true, "enabled": false }),
        json!({ "id": "content_caching", "name": "Content Caching", "controllable": true, "enabled": false }),
        json!({ "id": "remote_management", "name": "Remote Management (ARD)", "controllable": false, "enabled": false }),
    ];
    let file_services = vec![
        json!({
            "id": "smb",
            "name": "SMB File Sharing",
            "enabled": smb_on,
            "state": if smb_on { "ok" } else { "stopped" },
            "url": format!("smb://{host_ip}"),
        }),
        json!({
            "id": "ssh",
            "name": "Remote Login (SSH)",
            "enabled": ssh_on,
            "state": if ssh_on { "ok" } else { "stopped" },
            "url": format!("ssh://{host_ip}"),
        }),
    ];
    Ok(Json(json!({
        "hostname": host_trim,
        "host_ip": host_ip,
        "host": {
            "name": host_trim,
            "address": host_ip,
            "smb_url": format!("smb://{host_ip}"),
            "vnc_url": format!("vnc://{host_ip}"),
        },
        "smb": shares,
        "shares": shares,
        "system_services": system_services,
        "services": file_services,
        "file_services": file_services,
        "time_machine": {
            "share_count": tm_count,
            "smb_service_running": smb_on,
            "adisk_advertised": tm_count > 0,
        },
    })))
}

async fn create_share(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<SMBCreateBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    let flag_guest = if body.guest { "1" } else { "0" };
    let flag_ro = if body.readonly { "1" } else { "0" };
    let flag_tm = if body.time_machine { "1" } else { "0" };
    let args = vec![
        "-n",
        "/usr/sbin/sharing",
        "-a",
        &body.path,
        "-S",
        &body.smb_name,
        "-s",
        "100",
        "-g",
        flag_guest,
        "-R",
        flag_ro,
        "-t",
        flag_tm,
    ];
    let _ = (body.encrypted, body.tm_quota_gb);
    let (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &args, 12).await;
    audit::record(
        &state.paths,
        "share_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("create")), ("record", json!(body.name))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("shares.authorization_unavailable", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "message": out.trim() })))
}

async fn update_share(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(record_name): Path<String>,
    Json(body): Json<SMBUpdateBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    let flag_guest = if body.guest { "1" } else { "0" };
    let flag_ro = if body.readonly { "1" } else { "0" };
    let flag_tm = if body.time_machine { "1" } else { "0" };
    let _ = (body.encrypted, body.tm_quota_gb);
    let (rc, out, err) = run_cmd_raw(
        "/usr/bin/sudo",
        &[
            "-n",
            "/usr/sbin/sharing",
            "-e",
            &record_name,
            "-S",
            &body.smb_name,
            "-g",
            flag_guest,
            "-R",
            flag_ro,
            "-t",
            flag_tm,
        ],
        12,
    )
    .await;
    audit::record(
        &state.paths,
        "share_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("update")), ("record", json!(record_name))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("shares.authorization_unavailable", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn delete_share(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(record_name): Path<String>,
    Query(q): Query<ConfirmQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    if !q.confirm {
        return Err(ApiError::from_code("shares.confirm_required"));
    }
    let (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &["-n", "/usr/sbin/sharing", "-r", &record_name], 12).await;
    audit::record(
        &state.paths,
        "share_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("delete")), ("record", json!(record_name))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("shares.authorization_unavailable", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn set_system_service(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(service_id): Path<String>,
    Json(body): Json<SystemServicePatch>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    let args: Vec<&str> = match service_id.as_str() {
        "ssh" | "remote_login" => {
            vec!["-n", "/usr/sbin/systemsetup", "-setremotelogin", if body.enabled { "on" } else { "off" }]
        }
        "smb" => vec!["-n", "/bin/launchctl", if body.enabled { "load" } else { "unload" }, "-w", "/System/Library/LaunchDaemons/com.apple.smbd.plist"],
        "screen_sharing" => vec!["-n", "/bin/launchctl", if body.enabled { "load" } else { "unload" }, "-w", "/System/Library/LaunchDaemons/com.apple.screensharing.plist"],
        "remote_apple_events" => {
            vec!["-n", "/usr/sbin/systemsetup", "-setremoteappleevents", if body.enabled { "on" } else { "off" }]
        }
        "content_caching" => {
            vec!["-n", "/usr/bin/AssetCacheManagerUtil", if body.enabled { "activate" } else { "deactivate" }]
        }
        "remote_management" => {
            vec!["-n", "/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart", if body.enabled { "-activate" } else { "-deactivate" }]
        }
        other => return Err(ApiError::with_param("shares.unknown_service", "service", other)),
    };
    let (rc, out, err) = run_cmd_raw("/usr/bin/sudo", &args, 12).await;
    audit::record(
        &state.paths,
        "system_sharing_changed",
        &auth.username,
        &auth.client_id,
        &[("service", json!(service_id)), ("enabled", json!(body.enabled))],
    );
    if rc != 0 {
        return Err(ApiError::with_detail("shares.authorization_unavailable", format!("{out}{err}")));
    }
    Ok(Json(json!({ "ok": true, "service": service_id, "enabled": body.enabled })))
}

async fn open_system_settings(auth: AuthContext) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    let (rc, _, _) = run_cmd_raw("/usr/bin/open", &["x-apple.systempreferences:com.apple.Sharing-Settings.extension"], 5).await;
    Ok(Json(json!({ "ok": rc == 0 })))
}

async fn read_acl_payload(path: &str) -> Value {
    let ls_args = ["-lde", path];
    let stat_args = ["-f", "%Su", path];
    let ((_, ls_out, _), (_, owner_out, _), (_, dscl_out, _)) = tokio::join!(
        run_cmd_raw("/bin/ls", &ls_args, 5),
        run_cmd_raw("/usr/bin/stat", &stat_args, 4),
        run_cmd_raw("/usr/bin/dscl", &[".", "-list", "/Users", "UniqueID"], 5),
    );
    let mut entries = Vec::new();
    for ln in ls_out.lines().skip(1) {
        let t = ln.trim();
        let Some((idx_s, rest)) = t.split_once(':') else { continue };
        let Ok(index) = idx_s.trim().parse::<usize>() else { continue };
        let mut parts = rest.split_whitespace();
        let Some(who) = parts.next() else { continue };
        let (kind, name) = if let Some(u) = who.strip_prefix("user:") {
            ("user", u)
        } else if let Some(g) = who.strip_prefix("group:") {
            ("group", g)
        } else {
            ("user", who)
        };
        let rest_tokens: Vec<&str> = parts.collect();
        let inherited = rest_tokens.contains(&"inherited");
        let effect = if rest_tokens.contains(&"deny") { "deny" } else { "allow" };
        let perms_tok = rest_tokens.last().copied().unwrap_or("");
        let perms: Vec<&str> = perms_tok.split(',').filter(|s| !s.is_empty()).collect();
        let level = if perms.iter().any(|p| p.contains("write") || p.contains("add_") || p.contains("delete")) {
            "readwrite"
        } else {
            "read"
        };
        entries.push(json!({
            "index": index,
            "kind": kind,
            "name": name,
            "inherited": inherited,
            "effect": effect,
            "level": level,
            "perms": perms,
        }));
    }
    let mut users = Vec::new();
    for ln in dscl_out.lines() {
        let mut parts = ln.split_whitespace();
        let Some(uname) = parts.next() else { continue };
        let Ok(uid) = parts.next().unwrap_or("-1").parse::<i64>() else { continue };
        if uid >= 500 && !matches!(uname, "nobody" | "daemon") {
            users.push(json!({ "username": uname, "uid": uid }));
        }
    }
    json!({
        "path": path,
        "owner": owner_out.trim(),
        "raw": ls_out.trim(),
        "entries": entries,
        "users": users,
    })
}

async fn share_acl_get(auth: AuthContext, Query(q): Query<AclQuery>) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("shares.admin_required"));
    }
    Ok(Json(read_acl_payload(&q.path).await))
}

async fn share_acl_put(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<AclPutBody>,
) -> Result<Json<Value>, ApiError> {
    auth.require_admin_browser("shares.admin_required")?;
    let _ = &body.entries;
    if let (Some(ref uname), Some(ref level)) = (&body.username, &body.level) {
        let valid_u = !uname.is_empty() && uname.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if valid_u {
            let (_, cur_out, _) = run_cmd_raw("/bin/ls", &["-lde", &body.path], 5).await;
            let prefix = format!("user:{uname} ");
            for ln in cur_out.lines().skip(1) {
                let t = ln.trim();
                if t.contains(&prefix) && !t.contains("inherited") {
                    if let Some((idx_s, _)) = t.split_once(':') {
                        let _ = run_cmd_raw("/bin/chmod", &["-a#", idx_s.trim(), &body.path], 5).await;
                    }
                }
            }
            if level == "read" {
                let ace = format!("user:{uname} allow list,search,readattr,readextattr,readsecurity,file_inherit,directory_inherit");
                let _ = run_cmd_raw("/bin/chmod", &["+a", &ace, &body.path], 5).await;
            } else if level == "readwrite" {
                let ace = format!("user:{uname} allow list,add_file,search,add_subdirectory,delete_child,readattr,writeattr,readextattr,writeextattr,readsecurity,file_inherit,directory_inherit");
                let _ = run_cmd_raw("/bin/chmod", &["+a", &ace, &body.path], 5).await;
            }
        }
    }
    if let Some(ref mode) = body.posix_mode {
        let m = mode.trim();
        if m.len() <= 4 && m.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            let _ = run_cmd_raw("/bin/chmod", &[m, &body.path], 5).await;
        }
    }
    audit::record(
        &state.paths,
        "share_acl_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("acl_put"))],
    );
    let mut payload = read_acl_payload(&body.path).await;
    if let Some(m) = payload.as_object_mut() {
        m.insert("ok".to_string(), json!(true));
    }
    Ok(Json(payload))
}
