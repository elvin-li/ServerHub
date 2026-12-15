use std::env;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct ServerHubPaths {
    pub runtime_root: PathBuf,
    pub state_root: PathBuf,
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub static_dir: PathBuf,
    pub legacy_index: PathBuf,
    pub agents_dir: PathBuf,
    pub pinned_bin_dir: PathBuf,
}

impl ServerHubPaths {
    pub fn discover() -> Self {
        let runtime_root = env::var("SERVERHUB_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_path(&s))
            .unwrap_or_else(|| {
                let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                if cwd.join("static").is_dir() || cwd.join("hub").is_dir() {
                    cwd
                } else {
                    cwd.parent().map(Path::to_path_buf).unwrap_or(cwd)
                }
            });

        let state_override = env::var("SERVERHUB_STATE_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let state_root = state_override
            .as_deref()
            .map(expand_path)
            .unwrap_or_else(|| runtime_root.clone());

        let data_dir = state_root.join("data");
        let config_file = state_root.join("services.yaml");
        let static_dir = runtime_root.join("static");
        let legacy_index = runtime_root.join("index.html");
        let home = user_home().unwrap_or_else(|| PathBuf::from("/var/empty"));
        let agents_dir = home.join("Library").join("LaunchAgents");
        let pinned_bin_dir = PathBuf::from("/usr/local/libexec/serverhub");

        Self {
            runtime_root,
            state_root,
            data_dir,
            config_file,
            static_dir,
            legacy_index,
            agents_dir,
            pinned_bin_dir,
        }
    }

    pub fn from_root(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        let home = user_home().unwrap_or_else(|| PathBuf::from("/var/empty"));
        Self {
            data_dir: root.join("data"),
            config_file: root.join("services.yaml"),
            static_dir: root.join("static"),
            legacy_index: root.join("index.html"),
            agents_dir: home.join("Library").join("LaunchAgents"),
            pinned_bin_dir: PathBuf::from("/usr/local/libexec/serverhub"),
            runtime_root: root.clone(),
            state_root: root,
        }
    }

    pub fn ensure_state_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.state_root)?;
        std::fs::create_dir_all(&self.data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.data_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    pub fn session_secret_file(&self) -> PathBuf {
        self.data_dir.join(".session-secret")
    }

    pub fn setup_token_file(&self) -> PathBuf {
        self.data_dir.join(".setup-token")
    }

    pub fn local_token_file(&self) -> PathBuf {
        self.data_dir.join(".local-client-token")
    }

    pub fn api_keys_file(&self) -> PathBuf {
        self.data_dir.join("api-keys.json")
    }

    pub fn twofa_file(&self) -> PathBuf {
        self.data_dir.join("twofa.json")
    }

    pub fn audit_log_file(&self) -> PathBuf {
        self.data_dir.join("auth-audit.jsonl")
    }

    pub fn config_lock_file(&self) -> PathBuf {
        self.data_dir.join(".services.yaml.lock")
    }

    pub fn metrics_file(&self) -> PathBuf {
        self.data_dir.join("metrics.jsonl")
    }

    pub fn metrics_5m_file(&self) -> PathBuf {
        self.data_dir.join("metrics-5m.jsonl")
    }

    pub fn metrics_1h_file(&self) -> PathBuf {
        self.data_dir.join("metrics-1h.jsonl")
    }

    pub fn metrics_rollup_state_file(&self) -> PathBuf {
        self.data_dir.join("metrics-rollup-state.json")
    }

    pub fn alerts_file(&self) -> PathBuf {
        self.data_dir.join("alerts.jsonl")
    }

    pub fn alert_state_file(&self) -> PathBuf {
        self.data_dir.join("alert_state.json")
    }

    pub fn notify_secrets_file(&self) -> PathBuf {
        self.data_dir.join("notify-credentials.json")
    }

    pub fn smart_tests_file(&self) -> PathBuf {
        self.data_dir.join("smart-tests.json")
    }

    pub fn wireguard_peers_file(&self) -> PathBuf {
        self.data_dir.join("wireguard-peers.json")
    }

    pub fn service_credentials_file(&self) -> PathBuf {
        self.data_dir.join("service-credentials.json")
    }

    pub fn terminal_audit_file(&self) -> PathBuf {
        self.data_dir.join("terminal-audit.jsonl")
    }

    pub fn scheduler_jobs_file(&self) -> PathBuf {
        self.data_dir.join("scheduler-jobs.json")
    }

    pub fn scheduler_runs_file(&self) -> PathBuf {
        self.data_dir.join("scheduler-runs.jsonl")
    }

    pub fn ups_policy_state_file(&self) -> PathBuf {
        self.data_dir.join("ups-policy-state.json")
    }

    pub fn uninstalled_agents_dir(&self) -> PathBuf {
        self.data_dir.join("uninstalled-agents")
    }

    pub fn container_bin(&self) -> Option<PathBuf> {
        for candidate in ["/opt/homebrew/bin/container", "/usr/local/bin/container"] {
            let p = Path::new(candidate);
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        }
        None
    }
}

pub fn user_home() -> Option<PathBuf> {
    env::var_os("HOME").map(PathBuf::from).filter(|p| !p.as_os_str().is_empty())
}

fn expand_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    let expanded = if trimmed == "~" {
        user_home().unwrap_or_else(|| PathBuf::from(trimmed))
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        user_home()
            .map(|h| h.join(rest))
            .unwrap_or_else(|| PathBuf::from(trimmed))
    } else {
        PathBuf::from(trimmed)
    };
    std::fs::canonicalize(&expanded).unwrap_or(expanded)
}
