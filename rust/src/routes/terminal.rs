use crate::auth::{extract_cookie, verify_session_token, AuthContext, AuthKind, COOKIE_NAME};
use crate::dto::TerminalHistoryResponse;
use crate::error::ApiError;
use crate::native::bins;
use crate::native::exec::run_cmd_raw;
use crate::native::launchd::redact_secrets;
use crate::AppState;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Query, State, WebSocketUpgrade};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::os::unix::io::{FromRawFd, RawFd};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Deserialize)]
pub struct RunBody {
    command: String,
    #[serde(default = "default_target")]
    target: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default = "default_shell")]
    shell: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default = "default_timeout")]
    timeout: u64,
}
fn default_target() -> String {
    "host".to_string()
}
fn default_shell() -> String {
    "/bin/zsh".to_string()
}
fn default_timeout() -> u64 {
    30
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    #[serde(default = "default_hist_limit")]
    limit: usize,
}
fn default_hist_limit() -> usize {
    100
}

#[derive(Deserialize)]
pub struct WsQuery {
    #[serde(default = "default_target")]
    target: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default = "default_shell")]
    shell: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default = "default_cols")]
    cols: u16,
    #[serde(default = "default_rows")]
    rows: u16,
}
fn default_cols() -> u16 {
    100
}
fn default_rows() -> u16 {
    30
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/terminal", get(terminal_status))
        .route("/api/terminal/run", post(terminal_run))
        .route("/api/terminal/history", get(terminal_history))
        .route("/api/terminal/ws", get(terminal_ws))
}

fn host_terminal_enabled(state: &AppState) -> bool {
    state
        .config
        .settings()
        .get("terminal")
        .and_then(|v| v.get("host_enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn append_terminal_audit(state: &AppState, row: &Value) {
    state.store.record_terminal_audit(row);
}

async fn terminal_status(State(state): State<AppState>, auth: AuthContext) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let home = crate::paths::user_home()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|| "/".to_string());
    Ok(Json(json!({
        "host_enabled": host_terminal_enabled(&state),
        "default_shell": std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".to_string()),
        "default_cwd": home,
        "pty": true,
        "containers": [],
    })))
}

async fn terminal_run(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<RunBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin || auth.kind == AuthKind::LocalClient {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let cmd_str = body.command.trim();
    if cmd_str.is_empty() {
        return Err(ApiError::from_code("terminal.empty_command"));
    }
    if cmd_str.len() > 8000 {
        return Err(ApiError::with_param("terminal.command_too_long", "max", 8000));
    }
    let t_secs = body.timeout.clamp(1, 120);
    let started = std::time::Instant::now();

    let (rc, out, err) = if body.target == "host" {
        if !host_terminal_enabled(&state) {
            return Err(ApiError::from_code("terminal.host_disabled"));
        }
        let sh_bin = if Path::new(&body.shell).is_file() {
            body.shell.as_str()
        } else {
            "/bin/zsh"
        };
        let mut c = tokio::process::Command::new(sh_bin);
        c.args(["-c", cmd_str])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        if let Some(ref cwd) = body.cwd {
            if Path::new(cwd).is_dir() {
                c.current_dir(cwd);
            }
        }
        match tokio::time::timeout(Duration::from_secs(t_secs), c.output()).await {
            Ok(Ok(o)) => (
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stdout).to_string(),
                String::from_utf8_lossy(&o.stderr).to_string(),
            ),
            Ok(Err(e)) => (-1, String::new(), e.to_string()),
            Err(_) => return Err(ApiError::with_param("terminal.timeout", "seconds", t_secs)),
        }
    } else if body.target == "container" {
        let ct = body
            .container
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::from_code("terminal.no_container"))?;
        let bin = bins::docker_bin()
            .ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
        run_cmd_raw(&bin, &["exec", ct, "/bin/sh", "-c", cmd_str], t_secs).await
    } else {
        return Err(ApiError::with_param("terminal.bad_target", "target", body.target));
    };

    let combined: String = redact_secrets(&format!("{out}{err}"))
        .chars()
        .take(200_000)
        .collect();
    append_terminal_audit(
        &state,
        &json!({
            "ts": chrono::Utc::now().timestamp(),
            "event": "run",
            "who": auth.username,
            "target": body.target,
            "container": body.container,
            "command": redact_secrets(cmd_str),
            "rc": rc,
            "duration_ms": started.elapsed().as_millis() as u64,
        }),
    );

    Ok(Json(json!({
        "ok": rc == 0,
        "rc": rc,
        "output": combined,
        "duration_ms": started.elapsed().as_millis() as u64,
    })))
}

async fn terminal_history(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<TerminalHistoryResponse>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let entries = state.store.list_terminal_audit(q.limit.clamp(1, 500));
    let count = entries.len();
    Ok(Json(TerminalHistoryResponse { entries, count }))
}

async fn terminal_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, ApiError> {
    let cookie = extract_cookie(&headers, COOKIE_NAME)
        .ok_or_else(|| ApiError::from_code("auth.login_required"))?;
    let acct = verify_session_token(&state.paths, &state.config, &cookie)
        .ok_or_else(|| ApiError::from_code("auth.login_required"))?;
    if acct.role != "admin" {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if q.target == "host" && !host_terminal_enabled(&state) {
        return Err(ApiError::from_code("terminal.host_disabled"));
    }
    Ok(ws.on_upgrade(move |socket| run_pty_session(state, acct.username, q, socket)))
}

fn open_pty(cols: u16, rows: u16) -> Option<(RawFd, RawFd)> {
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let mut ws = libc::winsize {
        ws_row: rows.clamp(5, 300),
        ws_col: cols.clamp(20, 500),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut ws,
        )
    };
    if rc != 0 || master < 0 || slave < 0 {
        return None;
    }
    Some((master, slave))
}

fn set_pty_winsize(fd: RawFd, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows.clamp(5, 300),
        ws_col: cols.clamp(20, 500),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(fd, libc::TIOCSWINSZ, &ws);
    }
}

async fn run_pty_session(state: AppState, user: String, q: WsQuery, socket: WebSocket) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let Some((master_fd, slave_fd)) = open_pty(q.cols, q.rows) else {
        let _ = ws_tx
            .send(Message::Text(json!({ "type": "error", "code": "terminal.runtime_not_found" }).to_string().into()))
            .await;
        return;
    };

    let shell = if Path::new(&q.shell).is_file() {
        q.shell.clone()
    } else {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".to_string())
    };
    let cwd = q
        .cwd
        .as_deref()
        .filter(|d| Path::new(d).is_dir())
        .map(str::to_string)
        .or_else(|| crate::paths::user_home().map(|h| h.to_string_lossy().to_string()))
        .unwrap_or_else(|| "/".to_string());

    let mut cmd = std::process::Command::new(&shell);
    cmd.arg("-l")
        .current_dir(&cwd)
        .env("TERM", "xterm-256color");
    if q.target == "container" {
        if let Some(ref ct) = q.container {
            let ct_shell = if q.shell.trim().is_empty() { "/bin/sh" } else { q.shell.trim() };
            let is_apple = state
                .workloads
                .apple
                .inventory("containers", false)
                .await
                .is_some_and(|rows| {
                    rows.iter()
                        .any(|r| r.get("name").and_then(|v| v.as_str()) == Some(ct.as_str()))
                });
            if is_apple {
                if let Some(cbin) = bins::container_bin() {
                    cmd = std::process::Command::new(cbin);
                    cmd.args(["exec", "-it", ct, ct_shell]);
                } else {
                    let dbin = bins::docker_bin().unwrap_or_else(|| "docker".to_string());
                    cmd = std::process::Command::new(dbin);
                    cmd.args(["exec", "-it", ct, ct_shell]);
                }
            } else {
                let dbin = bins::docker_bin().unwrap_or_else(|| "docker".to_string());
                cmd = std::process::Command::new(dbin);
                cmd.args(["exec", "-it", ct, ct_shell]);
            }
        }
    }
    unsafe {
        use std::os::unix::process::CommandExt;
        let sfd = slave_fd;
        cmd.stdin(Stdio::from_raw_fd(libc::dup(sfd)))
            .stdout(Stdio::from_raw_fd(libc::dup(sfd)))
            .stderr(Stdio::from_raw_fd(libc::dup(sfd)));
        cmd.pre_exec(move || {
            libc::setsid();
            libc::ioctl(sfd, libc::TIOCSCTTY as libc::c_ulong, 0);
            Ok(())
        });
    }
    let child_res = cmd.spawn();
    unsafe { libc::close(slave_fd) };
    let Ok(mut child) = child_res else {
        unsafe { libc::close(master_fd) };
        let _ = ws_tx
            .send(Message::Text(json!({ "type": "error", "code": "terminal.runtime_not_found" }).to_string().into()))
            .await;
        return;
    };

    let master_std = unsafe { std::fs::File::from_raw_fd(master_fd) };
    let Ok(master_rd_std) = master_std.try_clone() else {
        let _ = child.kill();
        return;
    };
    let mut master_rd = tokio::fs::File::from_std(master_rd_std);
    let mut master_wr = tokio::fs::File::from_std(master_std);

    let session_id = uuid::Uuid::new_v4().simple().to_string();
    let _ = ws_tx
        .send(Message::Text(json!({ "type": "ready", "session": session_id }).to_string().into()))
        .await;

    append_terminal_audit(
        &state,
        &json!({ "ts": chrono::Utc::now().timestamp(), "event": "pty_start", "who": user, "target": q.target }),
    );

    let out_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match master_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    let raw_ctl_fd = master_fd;
    let in_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Text(txt) => {
                    if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                        match val.get("type").and_then(|v| v.as_str()) {
                            Some("input") => {
                                if let Some(data) = val.get("data").and_then(|v| v.as_str()) {
                                    if master_wr.write_all(data.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some("resize") => {
                                let c = val.get("cols").and_then(|v| v.as_u64()).unwrap_or(100) as u16;
                                let r = val.get("rows").and_then(|v| v.as_u64()).unwrap_or(30) as u16;
                                set_pty_winsize(raw_ctl_fd, c, r);
                            }
                            _ => {}
                        }
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = out_task => {}
        _ = in_task => {}
    }
    let _ = child.kill();
    let _ = child.wait();
}
