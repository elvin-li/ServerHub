use crate::paths::ServerHubPaths;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::process::Command;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

const LISTING_TTL: Duration = Duration::from_secs(5);
const DISABLED_TTL: Duration = Duration::from_secs(60);
const PLIST_CAP: u64 = 256 * 1024;
const LOG_READ_CAP: u64 = 256 * 1024;

pub fn is_self_panel_label(label: &str) -> bool {
    matches!(
        label,
        "com.elvin.serverhub" | "local.serverhub" | "local.serverhub.panel"
    )
}

#[derive(Clone, Debug, Serialize)]
pub struct LaunchdJob {
    pub label: String,
    pub pid: Option<i32>,
    pub last_exit: Option<i32>,
    pub running: bool,
    pub program_args: Vec<String>,
    pub working_dir: Option<String>,
    pub stdout_path: Option<String>,
    pub stderr_path: Option<String>,
    pub run_at_load: bool,
    pub keep_alive: bool,
    pub disabled: bool,
    pub start_interval: Option<i64>,
    pub plist_path: Option<String>,
}

struct CachedPlist {
    sig: (u64, i64, u64),
    parsed: ParsedPlist,
}

#[derive(Clone, Debug, Default)]
struct ParsedPlist {
    label: Option<String>,
    program_args: Vec<String>,
    working_dir: Option<String>,
    stdout_path: Option<String>,
    stderr_path: Option<String>,
    run_at_load: bool,
    keep_alive: bool,
    disabled: bool,
    start_interval: Option<i64>,
}

struct CachedListing {
    at: Instant,
    jobs: HashMap<String, LaunchdJob>,
}

pub struct LaunchdManager {
    paths: ServerHubPaths,
    listing_cache: Mutex<Option<CachedListing>>,
    disabled_cache: Mutex<Option<(Instant, HashMap<String, bool>)>>,
    plist_cache: Mutex<HashMap<PathBuf, CachedPlist>>,
}

impl LaunchdManager {
    pub fn new(paths: ServerHubPaths) -> Self {
        Self {
            paths,
            listing_cache: Mutex::new(None),
            disabled_cache: Mutex::new(None),
            plist_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn invalidate(&self) {
        if let Ok(mut g) = self.listing_cache.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.disabled_cache.lock() {
            *g = None;
        }
    }

    pub async fn list_jobs(&self, force: bool) -> HashMap<String, LaunchdJob> {
        if !force {
            if let Ok(g) = self.listing_cache.lock() {
                if let Some(hit) = &*g {
                    if hit.at.elapsed() < LISTING_TTL {
                        return hit.jobs.clone();
                    }
                }
            }
        }

        let mut plists_by_label: HashMap<String, (PathBuf, ParsedPlist)> = HashMap::new();
        if let Ok(entries) = fs::read_dir(&self.paths.agents_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) != Some("plist") {
                    continue;
                }
                if let Some(parsed) = self.read_plist(&p) {
                    let lbl = parsed
                        .label
                        .clone()
                        .filter(|s| !s.is_empty())
                        .or_else(|| p.file_stem().and_then(|s| s.to_str()).map(str::to_string))
                        .unwrap_or_default();
                    if !lbl.is_empty() {
                        plists_by_label.insert(lbl, (p, parsed));
                    }
                }
            }
        }

        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let cached_disabled = if !force {
            self.disabled_cache
                .lock()
                .ok()
                .and_then(|g| g.as_ref().filter(|(at, _)| at.elapsed() < DISABLED_TTL).map(|(_, d)| d.clone()))
        } else {
            None
        };

        let (list_res, disabled_res) = if cached_disabled.is_some() {
            (run_launchctl(&["list"]).await, None)
        } else {
            let pd_args = ["print-disabled", domain.as_str()];
            let (l, d) = tokio::join!(run_launchctl(&["list"]), run_launchctl(&pd_args));
            (l, Some(d))
        };

        let mut runtime_rows: HashMap<String, (Option<i32>, Option<i32>)> = HashMap::new();
        if let Ok(out) = list_res {
            for line in out.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 3 {
                    let pid = if cols[0] == "-" { None } else { cols[0].parse::<i32>().ok() };
                    let last_exit = cols[1].parse::<i32>().ok();
                    let label = cols[2..].join(" ");
                    runtime_rows.insert(label, (pid, last_exit));
                }
            }
        }

        let disabled_db: HashMap<String, bool> = if let Some(d) = cached_disabled {
            d
        } else {
            let mut parsed_disabled = HashMap::new();
            if let Some(Ok(out)) = disabled_res {
                for line in out.lines() {
                    let Some((left, right)) = line.split_once("=>") else {
                        continue;
                    };
                    let lbl = left.trim().trim_matches('"').trim();
                    let st = right.trim().trim_end_matches(',').trim();
                    if !lbl.is_empty() && (st == "disabled" || st == "enabled") {
                        parsed_disabled.insert(lbl.to_string(), st == "disabled");
                    }
                }
            }
            if let Ok(mut g) = self.disabled_cache.lock() {
                *g = Some((Instant::now(), parsed_disabled.clone()));
            }
            parsed_disabled
        };

        let mut jobs = HashMap::new();
        for (lbl, (plist_path, parsed)) in plists_by_label {
            let (pid, last_exit) = runtime_rows.remove(&lbl).unwrap_or((None, None));
            let running = pid.map(|p| p > 0).unwrap_or(false);
            let disabled = disabled_db.get(&lbl).copied().unwrap_or(parsed.disabled);
            jobs.insert(
                lbl.clone(),
                LaunchdJob {
                    label: lbl,
                    pid,
                    last_exit,
                    running,
                    program_args: parsed.program_args,
                    working_dir: parsed.working_dir,
                    stdout_path: parsed.stdout_path,
                    stderr_path: parsed.stderr_path,
                    run_at_load: parsed.run_at_load,
                    keep_alive: parsed.keep_alive,
                    disabled,
                    start_interval: parsed.start_interval,
                    plist_path: Some(plist_path.display().to_string()),
                },
            );
        }

        for (lbl, (pid, last_exit)) in runtime_rows {
            if is_relevant_runtime_label(&lbl) {
                let disabled = disabled_db.get(&lbl).copied().unwrap_or(false);
                jobs.insert(
                    lbl.clone(),
                    LaunchdJob {
                        label: lbl,
                        pid,
                        last_exit,
                        running: pid.map(|p| p > 0).unwrap_or(false),
                        program_args: Vec::new(),
                        working_dir: None,
                        stdout_path: None,
                        stderr_path: None,
                        run_at_load: false,
                        keep_alive: false,
                        disabled,
                        start_interval: None,
                        plist_path: None,
                    },
                );
            }
        }

        if let Ok(mut g) = self.listing_cache.lock() {
            *g = Some(CachedListing {
                at: Instant::now(),
                jobs: jobs.clone(),
            });
        }
        jobs
    }

    pub async fn run_action(&self, label: &str, action: &str) -> Result<String, String> {
        let uid = unsafe { libc::getuid() };
        let target = format!("gui/{uid}/{label}");
        let res = match action {
            "start" => {
                let _ = run_launchctl(&["enable", &target]).await;
                if let Some(plist_path) = self.find_plist_path(label) {
                    let domain = format!("gui/{uid}");
                    let p_str = plist_path.display().to_string();
                    let _ = run_launchctl(&["bootstrap", &domain, &p_str]).await;
                }
                run_launchctl(&["kickstart", "-k", &target]).await
            }
            "restart" => run_launchctl(&["kickstart", "-k", &target]).await,
            "stop" => run_launchctl(&["bootout", &target]).await,
            other => Err(format!("unsupported launchd action: {other}")),
        };
        self.invalidate();
        res
    }

    /// Update KeepAlive / RunAtLoad / Disabled keys on an existing LaunchAgent plist
    /// and sync launchd's enabled/disabled database.
    pub async fn update_policy(
        &self,
        label: &str,
        keep_alive: Option<bool>,
        run_at_load: Option<bool>,
        disabled: Option<bool>,
    ) -> Result<(bool, bool, bool), String> {
        let Some(plist_path) = self.find_plist_path(label) else {
            return Err(format!("LaunchAgent plist not found for {label}"));
        };
        let mut val = plist::Value::from_file(&plist_path)
            .map_err(|e| format!("failed to read {}: {e}", plist_path.display()))?;
        let dict = val
            .as_dictionary_mut()
            .ok_or_else(|| format!("plist root is not a dictionary: {}", plist_path.display()))?;

        if let Some(ka) = keep_alive {
            dict.insert("KeepAlive".to_string(), plist::Value::Boolean(ka));
        }
        if let Some(ral) = run_at_load {
            dict.insert("RunAtLoad".to_string(), plist::Value::Boolean(ral));
        }
        if let Some(dis) = disabled {
            if dis {
                dict.insert("Disabled".to_string(), plist::Value::Boolean(true));
            } else {
                dict.remove("Disabled");
            }
        }

        let ka_now = match dict.get("KeepAlive") {
            Some(plist::Value::Boolean(b)) => *b,
            Some(plist::Value::Dictionary(_)) => true,
            _ => false,
        };
        let ral_now = dict
            .get("RunAtLoad")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        let dis_now = dict
            .get("Disabled")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);

        let tmp = plist_path.with_file_name(format!(
            ".{}.{}.tmp",
            plist_path.file_name().and_then(|n| n.to_str()).unwrap_or("plist"),
            std::process::id()
        ));
        if let Err(e) = plist::to_file_xml(&tmp, &val) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to serialize plist: {e}"));
        }
        if let Err(e) = fs::rename(&tmp, &plist_path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("failed to replace plist: {e}"));
        }

        if let Ok(mut g) = self.plist_cache.lock() {
            g.remove(&plist_path);
        }
        self.invalidate();

        if !is_self_panel_label(label) {
            let uid = unsafe { libc::getuid() };
            let target = format!("gui/{uid}/{label}");
            if disabled == Some(true) {
                let _ = run_launchctl(&["bootout", &target]).await;
                run_launchctl(&["disable", &target]).await?;
            } else if disabled == Some(false) {
                run_launchctl(&["enable", &target]).await?;
            }
        }

        Ok((ka_now, ral_now, dis_now))
    }

    pub fn read_logs(&self, job: &LaunchdJob, extra_paths: &[String], tail_lines: usize) -> String {
        let mut paths = Vec::new();
        for p in extra_paths {
            if !p.trim().is_empty() && !paths.contains(p) {
                paths.push(p.clone());
            }
        }
        if let Some(p) = &job.stdout_path {
            if !p.is_empty() && p != "/dev/null" && !paths.contains(p) {
                paths.push(p.clone());
            }
        }
        if let Some(p) = &job.stderr_path {
            if !p.is_empty() && p != "/dev/null" && !paths.contains(p) {
                paths.push(p.clone());
            }
        }
        let mut sections = Vec::new();
        for raw_p in paths {
            let expanded = expand_tilde(&raw_p);
            if let Some(chunk) = tail_file_lines(&expanded, tail_lines.clamp(10, 1000)) {
                let clean = redact_secrets(&chunk);
                if !clean.trim().is_empty() {
                    sections.push(format!("=== {} ===\n{}", expanded.display(), clean));
                }
            }
        }
        sections.join("\n\n")
    }

    pub fn resolve_log_paths(&self, job: &LaunchdJob, extra_paths: &[String]) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for p in extra_paths
            .iter()
            .chain(job.stdout_path.iter())
            .chain(job.stderr_path.iter())
        {
            if p.trim().is_empty() || p == "/dev/null" {
                continue;
            }
            let pb = expand_tilde(p);
            if !out.contains(&pb) {
                out.push(pb);
            }
        }
        out
    }

    fn find_plist_path(&self, label: &str) -> Option<PathBuf> {
        let direct = self.paths.agents_dir.join(format!("{label}.plist"));
        if direct.is_file() {
            return Some(direct);
        }
        let entries = fs::read_dir(&self.paths.agents_dir).ok()?;
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("plist") {
                if let Some(parsed) = self.read_plist(&p) {
                    if parsed.label.as_deref() == Some(label) {
                        return Some(p);
                    }
                }
            }
        }
        None
    }

    fn read_plist(&self, path: &Path) -> Option<ParsedPlist> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > PLIST_CAP {
            return None;
        }
        #[cfg(unix)]
        let sig = (meta.ino(), meta.mtime_nsec(), meta.len());
        #[cfg(not(unix))]
        let sig = (0, 0, meta.len());

        if let Ok(g) = self.plist_cache.lock() {
            if let Some(hit) = g.get(path) {
                if hit.sig == sig {
                    return Some(hit.parsed.clone());
                }
            }
        }

        let val = plist::Value::from_file(path).ok()?;
        let dict = val.as_dictionary()?;
        let mut program_args = Vec::new();
        if let Some(prog) = dict.get("Program").and_then(|v| v.as_string()) {
            program_args.push(prog.to_string());
        }
        if let Some(arr) = dict.get("ProgramArguments").and_then(|v| v.as_array()) {
            program_args = arr
                .iter()
                .filter_map(|x| x.as_string().map(str::to_string))
                .collect();
        }
        let parsed = ParsedPlist {
            label: dict.get("Label").and_then(|v| v.as_string()).map(str::to_string),
            program_args,
            working_dir: dict
                .get("WorkingDirectory")
                .and_then(|v| v.as_string())
                .map(str::to_string),
            stdout_path: dict
                .get("StandardOutPath")
                .and_then(|v| v.as_string())
                .map(str::to_string),
            stderr_path: dict
                .get("StandardErrorPath")
                .and_then(|v| v.as_string())
                .map(str::to_string),
            run_at_load: dict
                .get("RunAtLoad")
                .and_then(|v| v.as_boolean())
                .unwrap_or(false),
            keep_alive: match dict.get("KeepAlive") {
                Some(plist::Value::Boolean(b)) => *b,
                Some(plist::Value::Dictionary(_)) => true,
                _ => false,
            },
            disabled: dict
                .get("Disabled")
                .and_then(|v| v.as_boolean())
                .unwrap_or(false),
            start_interval: dict
                .get("StartInterval")
                .and_then(|v| v.as_signed_integer()),
        };
        if let Ok(mut g) = self.plist_cache.lock() {
            g.insert(
                path.to_path_buf(),
                CachedPlist {
                    sig,
                    parsed: parsed.clone(),
                },
            );
        }
        Some(parsed)
    }
}

fn is_relevant_runtime_label(label: &str) -> bool {
    !label.starts_with("com.apple.")
        && !label.starts_with("application.com.apple.")
        && (label.starts_with("homebrew.")
            || label.starts_with("local.")
            || label.starts_with("com.elvin.")
            || label.starts_with("com.homeassistant.")
            || label.starts_with("com.gravity.")
            || label.starts_with("com.oneshare.")
            || label.starts_with("com.homeops.")
            || label == "netdisk_service")
}

pub(crate) async fn run_launchctl(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("/bin/launchctl");
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| "launchctl timed out after 10s".to_string())?
        .map_err(|e| format!("failed to spawn launchctl: {e}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(combined)
    } else {
        Err(combined.trim().to_string())
    }
}

pub fn tail_file_lines(path: &Path, lines_cap: usize) -> Option<String> {
    let mut fh = fs::File::open(path).ok()?;
    let len = fh.metadata().ok()?.len();
    let start = len.saturating_sub(LOG_READ_CAP);
    fh.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    fh.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    if lines.len() > lines_cap {
        lines = lines.split_off(lines.len() - lines_cap);
    }
    Some(lines.join("\n"))
}

fn contains_secret_keyword(lower: &str) -> bool {
    const EXACT: [&str; 12] = [
        "token",
        "miot_key",
        "bind_key",
        "hmac_seed",
        "partner_id",
        "password",
        "passwd",
        "secret",
        "authorization",
        "bearer",
        "cookie",
        "credential",
    ];
    if EXACT.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    for prefix in ["api", "access", "private"] {
        let mut search = lower;
        while let Some(pos) = search.find(prefix) {
            let rest = &search[pos + prefix.len()..];
            if rest.starts_with("key") {
                return true;
            }
            if let Some(&sep) = rest.as_bytes().first() {
                if (sep == b'_' || sep == b'-' || sep.is_ascii_whitespace()) && rest[1..].starts_with("key") {
                    return true;
                }
            }
            search = &search[pos + 1..];
        }
    }
    false
}

pub fn redact_secrets(text: &str) -> String {
    let mut kept = Vec::new();
    let mut in_pem = false;
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if in_pem {
            if lower.contains("-----end ") && lower.contains("private key-----") {
                in_pem = false;
            }
            continue;
        }
        if lower.contains("-----begin ") && lower.contains("private key-----") {
            if !lower.contains("-----end ") {
                in_pem = true;
            }
            continue;
        }
        if contains_secret_keyword(&lower) {
            kept.push("[redacted line containing secret key]");
        } else {
            kept.push(line);
        }
    }
    kept.join("\n")
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secrets_filters_keys_and_pem_blocks() {
        let input = "\
PORT=8086
API-KEY=abc
api_key: xyz
API Key = 123
access-key=456
PRIVATE_KEY=foo
apikey=789
-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBAK...
-----END RSA PRIVATE KEY-----
SAFE_LINE=ok";
        let out = redact_secrets(input);
        assert!(out.contains("PORT=8086"));
        assert!(out.contains("SAFE_LINE=ok"));
        assert!(!out.contains("abc"));
        assert!(!out.contains("xyz"));
        assert!(!out.contains("123"));
        assert!(!out.contains("456"));
        assert!(!out.contains("foo"));
        assert!(!out.contains("789"));
        assert!(!out.contains("MIIBOgIBAAJBAK"));
    }
}
