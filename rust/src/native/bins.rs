use crate::config::ConfigStore;
use std::path::{Path, PathBuf};

/// Resolve an executable by checking explicit override paths, common macOS
/// Homebrew/system prefixes, and finally `$PATH`.
pub fn resolve_bin(name: &str, extra: &[&str]) -> Option<String> {
    for candidate in extra {
        if Path::new(candidate).is_file() {
            return Some((*candidate).to_string());
        }
    }
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin", "/sbin"] {
        let p = Path::new(prefix).join(name);
        if p.is_file() {
            return Some(p.to_string_lossy().to_string());
        }
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p.to_string_lossy().to_string());
            }
        }
    }
    None
}

pub fn docker_bin() -> Option<String> {
    resolve_bin("docker", &[])
}

pub fn orb_bin() -> Option<String> {
    resolve_bin("orb", &[])
}

pub fn container_bin() -> Option<String> {
    resolve_bin("container", &[])
}

pub fn brew_bin() -> Option<String> {
    resolve_bin("brew", &[])
}

pub fn smartctl_bin() -> Option<String> {
    resolve_bin("smartctl", &[])
}

pub fn ollama_bin() -> Option<String> {
    resolve_bin("ollama", &[])
}

pub fn nginx_bin() -> Option<String> {
    resolve_bin("nginx", &[])
}

pub fn rsync_bin() -> Option<String> {
    resolve_bin("rsync", &[])
}

pub fn wg_bin() -> Option<String> {
    resolve_bin("wg", &[])
}

pub fn cloudflared_bin() -> Option<String> {
    resolve_bin("cloudflared", &[])
}

pub fn utmctl_bin() -> Option<String> {
    resolve_bin("utmctl", &["/Applications/UTM.app/Contents/MacOS/utmctl"])
}

pub fn hf_bin() -> Option<String> {
    resolve_bin(
        "hf",
        &["/Volumes/PhotoVault/onedrive-share/ops/mlx-lm/venv/bin/hf"],
    )
}

pub fn filebrowser_bin() -> Option<String> {
    resolve_bin("filebrowser", &[])
}

pub fn pg_dumpall_bin() -> Option<String> {
    resolve_bin(
        "pg_dumpall",
        &[
            "/opt/homebrew/opt/postgresql@18/bin/pg_dumpall",
            "/opt/homebrew/opt/postgresql@17/bin/pg_dumpall",
            "/usr/local/opt/postgresql@18/bin/pg_dumpall",
            "/usr/local/opt/postgresql@17/bin/pg_dumpall",
        ],
    )
}

fn configured_path(cfg: &ConfigStore, env_key: &str, cfg_key: &str) -> Option<PathBuf> {
    if let Ok(raw) = std::env::var(env_key) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    cfg.settings()
        .get("paths")
        .and_then(|p| p.get(cfg_key))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

pub fn backup_root(cfg: &ConfigStore, data_dir: &Path) -> PathBuf {
    if let Some(p) = configured_path(cfg, "SERVERHUB_BACKUP_ROOT", "backup_root") {
        return p;
    }
    let default_photovault = PathBuf::from("/Volumes/PhotoVault/backups");
    if default_photovault.is_dir() {
        default_photovault
    } else {
        data_dir.join("backups")
    }
}

pub fn immich_root(cfg: &ConfigStore) -> PathBuf {
    configured_path(cfg, "SERVERHUB_IMMICH_ROOT", "immich_root")
        .unwrap_or_else(|| PathBuf::from("/Volumes/PhotoVault/immich"))
}

pub fn local_llm_config_path(cfg: &ConfigStore) -> PathBuf {
    if let Ok(raw) = std::env::var("SERVERHUB_LOCAL_LLM_JSON") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    configured_path(cfg, "SERVERHUB_LOCAL_LLM_CONFIG", "local_llm_config")
        .unwrap_or_else(|| PathBuf::from("/Volumes/PhotoVault/onedrive-share/ops/config/local-llm.json"))
}

pub fn nginx_conf_path() -> String {
    for p in [
        "/opt/homebrew/etc/nginx/nginx.conf",
        "/usr/local/etc/nginx/nginx.conf",
        "/etc/nginx/nginx.conf",
    ] {
        if Path::new(p).is_file() {
            return p.to_string();
        }
    }
    "/opt/homebrew/etc/nginx/nginx.conf".to_string()
}

pub fn nginx_servers_dirs() -> Vec<PathBuf> {
    [
        "/opt/homebrew/etc/nginx/servers",
        "/usr/local/etc/nginx/servers",
        "/etc/nginx/sites-enabled",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

pub fn nginx_config_roots() -> Vec<PathBuf> {
    [
        "/opt/homebrew/etc/nginx",
        "/usr/local/etc/nginx",
        "/etc/nginx",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

pub fn wireguard_conf_path(iface: &str) -> String {
    let hb = format!("/opt/homebrew/etc/wireguard/{iface}.conf");
    if Path::new(&hb).exists() {
        return hb;
    }
    let usr = format!("/usr/local/etc/wireguard/{iface}.conf");
    if Path::new(&usr).exists() {
        return usr;
    }
    let etc = format!("/etc/wireguard/{iface}.conf");
    if Path::new(&etc).exists() {
        return etc;
    }
    hb
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::ServerHubPaths;

    #[test]
    fn resolve_bin_finds_sh_and_backup_root_honors_config() {
        let sh = resolve_bin("sh", &[]).expect("sh should be discoverable");
        assert!(Path::new(&sh).is_file());

        let dir = std::env::temp_dir().join(format!(
            "serverhub-bins-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        std::fs::write(
            dir.join("services.yaml"),
            "settings:\n  paths:\n    backup_root: /tmp/custom-backups\n",
        )
        .unwrap();
        let paths = ServerHubPaths::from_root(&dir);
        let cfg = ConfigStore::new(paths.clone());
        assert_eq!(
            backup_root(&cfg, &paths.data_dir),
            PathBuf::from("/tmp/custom-backups")
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
