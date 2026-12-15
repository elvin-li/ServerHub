use crate::paths::ServerHubPaths;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub async fn run_cmd(bin: &str, args: &[&str], timeout_secs: u64) -> Result<String, (i32, String)> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| (-1, format!("command timed out after {timeout_secs}s")))?
        .map_err(|e| (-1, format!("not found: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let code = out.status.code().unwrap_or(-1);
    if out.status.success() {
        Ok(stdout.trim().to_string())
    } else {
        let msg = if stderr.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        Err((code, msg))
    }
}

pub async fn run_cmd_raw(bin: &str, args: &[&str], timeout_secs: u64) -> (i32, String, String) {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .env("LC_ALL", "C")
        .env("LANG", "C.UTF-8")
        .kill_on_drop(true);
    match tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
        Ok(Ok(out)) => (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        ),
        Ok(Err(e)) => (-1, String::new(), format!("not found: {e}")),
        Err(_) => (-1, String::new(), format!("timed out after {timeout_secs}s")),
    }
}

pub fn atomic_write_secret(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    {
        let mut fh = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fh.write_all(content)?;
        fh.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn atomic_write_text(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    {
        let mut fh = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        #[cfg(unix)]
        {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        }
        fh.write_all(content)?;
        fh.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn read_json_capped(path: &Path, cap: usize) -> Option<serde_json::Value> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() as usize > cap {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn tail_lines_file(path: &Path, max_lines: usize, max_bytes: u64) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut fh) = fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = fh.metadata() else {
        return Vec::new();
    };
    if !meta.is_file() {
        return Vec::new();
    }
    let size = meta.len();
    let offset = size.saturating_sub(max_bytes);
    if fh.seek(SeekFrom::Start(offset)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if fh.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    if offset > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    if lines.len() > max_lines {
        let start = lines.len() - max_lines;
        lines = lines.split_off(start);
    }
    lines
}

pub fn app_bundle_path() -> Option<std::path::PathBuf> {
    let mut candidates = vec![std::path::PathBuf::from("/Applications/ServerHub.app")];
    if let Some(home) = crate::paths::user_home() {
        candidates.push(home.join("Applications").join("ServerHub.app"));
    }
    candidates.into_iter().find(|p| p.is_dir())
}

pub fn resolve_panel_agent(paths: &ServerHubPaths) -> (std::path::PathBuf, String) {
    let primary = "local.serverhub.panel";
    let primary_path = paths.agents_dir.join(format!("{primary}.plist"));
    if primary_path.is_file() {
        return (primary_path, primary.to_string());
    }
    for alt in ["local.serverhub", "com.elvin.serverhub"] {
        let p = paths.agents_dir.join(format!("{alt}.plist"));
        if p.is_file() {
            return (p, alt.to_string());
        }
    }
    (primary_path, primary.to_string())
}

pub fn resolve_launcher_agent(paths: &ServerHubPaths) -> (std::path::PathBuf, String) {
    let primary = "local.serverhub.launcher";
    let primary_path = paths.agents_dir.join(format!("{primary}.plist"));
    if primary_path.is_file() {
        return (primary_path, primary.to_string());
    }
    for alt in ["local.serverhub-launcher", "com.elvin.serverhub-launcher"] {
        let p = paths.agents_dir.join(format!("{alt}.plist"));
        if p.is_file() {
            return (p, alt.to_string());
        }
    }
    (primary_path, primary.to_string())
}

pub fn resolve_legacy_menubar_agent(paths: &ServerHubPaths) -> (std::path::PathBuf, String) {
    let primary = "local.serverhub.menubar";
    let primary_path = paths.agents_dir.join(format!("{primary}.plist"));
    if primary_path.is_file() {
        return (primary_path, primary.to_string());
    }
    for alt in ["local.serverhub-menubar", "com.elvin.serverhub-menubar"] {
        let p = paths.agents_dir.join(format!("{alt}.plist"));
        if p.is_file() {
            return (p, alt.to_string());
        }
    }
    (primary_path, primary.to_string())
}
