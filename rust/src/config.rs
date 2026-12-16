use crate::paths::ServerHubPaths;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::net::UdpSocket;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const MAX_YAML_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ServiceLink {
    pub name: String,
    pub url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeCondition {
    pub path: String,
    #[serde(default)]
    pub equals: Option<Value>,
    #[serde(default)]
    pub not_equals: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeBadgeConfig {
    pub label: String,
    pub path: String,
    #[serde(default)]
    pub unit: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProbeTogglesConfig {
    #[serde(default)]
    pub read_path: Option<String>,
    #[serde(default)]
    pub labels_path: Option<String>,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub write_url: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProbeActionConfig {
    pub id: String,
    pub label: String,
    pub url: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub body: Option<Value>,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProbeConfig {
    pub url: String,
    #[serde(default = "default_probe_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub degraded_when: Vec<ProbeCondition>,
    #[serde(default)]
    pub degraded_reason_path: Option<String>,
    #[serde(default)]
    pub badges: Vec<ProbeBadgeConfig>,
    #[serde(default)]
    pub modules_path: Option<String>,
    #[serde(default)]
    pub toggles: Option<ProbeTogglesConfig>,
    #[serde(default)]
    pub actions: Vec<ProbeActionConfig>,
}

fn default_probe_timeout_ms() -> u64 {
    800
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ServiceOverride {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub hide: Option<bool>,
    #[serde(default)]
    pub links: Vec<ServiceLink>,
    #[serde(default)]
    pub probe: Option<ProbeConfig>,
    #[serde(default)]
    pub log_files: Vec<String>,
    #[serde(default)]
    pub run_policy: Option<String>,
    #[serde(default)]
    pub monitor_paused: Option<bool>,
    #[serde(default)]
    pub monitor_paused_until: Option<i64>,
    #[serde(default)]
    pub monitor_note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ScriptEntry {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub links: Vec<ServiceLink>,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub stop: Option<String>,
    #[serde(default)]
    pub apple_container: Option<String>,
    #[serde(default)]
    pub probe: Option<ProbeConfig>,
    #[serde(default)]
    pub adopted_from: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MaintenanceTask {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub desc: String,
    pub command: String,
    #[serde(default = "default_maint_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub confirm: bool,
}

fn default_maint_timeout() -> u64 {
    300
}

#[derive(Clone, Debug)]
struct CachedConfig {
    sig: (u64, i64, u64),
    doc: Value,
}

#[derive(Clone, Debug)]
struct CachedHostIp {
    at: Instant,
    ip: String,
}

pub struct ConfigStore {
    paths: ServerHubPaths,
    cache: Mutex<Option<CachedConfig>>,
    host_ip_cache: Mutex<Option<CachedHostIp>>,
}

impl ConfigStore {
    pub fn new(paths: ServerHubPaths) -> Self {
        Self {
            paths,
            cache: Mutex::new(None),
            host_ip_cache: Mutex::new(None),
        }
    }

    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = None;
        }
    }

    pub fn load(&self) -> Value {
        let cfg_path = &self.paths.config_file;
        let Ok(meta) = fs::metadata(cfg_path) else {
            return default_root_value();
        };
        if !meta.is_file() {
            return default_root_value();
        }
        let sig = file_sig(&meta);
        if let Ok(guard) = self.cache.lock() {
            if let Some(hit) = &*guard {
                if hit.sig == sig {
                    return hit.doc.clone();
                }
            }
        }
        let doc = read_yaml_capped(cfg_path).unwrap_or_else(default_root_value);
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some(CachedConfig {
                sig,
                doc: doc.clone(),
            });
        }
        doc
    }

    pub fn mutate<R, F>(&self, mutator: F) -> std::io::Result<R>
    where
        F: FnOnce(&mut Value) -> std::io::Result<R>,
    {
        self.paths.ensure_state_dirs()?;
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.paths.config_lock_file())?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

        let mut doc = read_yaml_capped(&self.paths.config_file).unwrap_or_else(default_root_value);
        ensure_object(&mut doc);
        let result = mutator(&mut doc)?;

        let yaml_str = serde_yaml::to_string(&doc)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

        let tmp_path = self.paths.state_root.join(format!(
            ".services.yaml.tmp.{}.{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        {
            let mut tmp = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            use std::io::Write;
            tmp.write_all(yaml_str.as_bytes())?;
            tmp.sync_all()?;
        }
        fs::rename(&tmp_path, &self.paths.config_file)?;
        self.invalidate();

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
        }
        Ok(result)
    }

    pub fn settings(&self) -> Map<String, Value> {
        self.load()
            .get("settings")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default()
    }

    pub fn host_ip(&self) -> String {
        let configured = self
            .settings()
            .get("host_ip")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("auto")
            .to_string();
        if !configured.is_empty() && !configured.eq_ignore_ascii_case("auto") {
            return configured;
        }
        if let Ok(guard) = self.host_ip_cache.lock() {
            if let Some(hit) = &*guard {
                if hit.at.elapsed() < Duration::from_secs(30) {
                    return hit.ip.clone();
                }
            }
        }
        let detected = detect_lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
        if let Ok(mut guard) = self.host_ip_cache.lock() {
            *guard = Some(CachedHostIp {
                at: Instant::now(),
                ip: detected.clone(),
            });
        }
        detected
    }

    pub fn resolve_url(&self, raw: &str) -> String {
        let ip = self.host_ip();
        let host = if ip.contains(':') && !ip.starts_with('[') {
            format!("[{ip}]")
        } else {
            ip
        };
        raw.replace("{host}", &host)
    }

    pub fn groups_order(&self) -> Vec<String> {
        self.load()
            .get("groups_order")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn overrides_map(&self) -> Map<String, Value> {
        self.load()
            .get("overrides")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default()
    }

    pub fn override_for(&self, id: &str) -> ServiceOverride {
        self.overrides_map()
            .get(id)
            .and_then(|v| serde_json::from_value::<ServiceOverride>(v.clone()).ok())
            .unwrap_or_default()
    }

    pub fn scripts(&self) -> Vec<ScriptEntry> {
        self.load()
            .get("scripts")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| serde_json::from_value::<ScriptEntry>(x.clone()).ok())
                    .filter(|s| !s.id.trim().is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn maintenance_tasks(&self) -> Vec<MaintenanceTask> {
        self.load()
            .get("maintenance")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| serde_json::from_value::<MaintenanceTask>(x.clone()).ok())
                    .filter(|t| !t.id.trim().is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn maintenance_env(&self) -> Vec<(String, String)> {
        self.settings()
            .get("maintenance_env")
            .and_then(|v| v.as_object())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| match v {
                        Value::String(s) => Some((k.clone(), s.clone())),
                        Value::Number(n) => Some((k.clone(), n.to_string())),
                        Value::Bool(b) => Some((k.clone(), b.to_string())),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn quick_links(&self) -> Vec<ServiceLink> {
        let doc = self.load();
        let raw = doc
            .get("quick_links")
            .and_then(|v| v.as_array())
            .or_else(|| doc.get("links").and_then(|v| v.as_array()));
        let mut out = Vec::new();
        if let Some(arr) = raw {
            for item in arr {
                if let Some(m) = item.as_object() {
                    let name = m
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let url_raw = m
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if !name.is_empty() && !url_raw.is_empty() {
                        out.push(ServiceLink {
                            name,
                            url: self.resolve_url(url_raw),
                        });
                    }
                }
            }
        }
        out
    }
}

pub fn valid_service_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

fn default_root_value() -> Value {
    let mut map = Map::new();
    map.insert("settings".to_string(), Value::Object(Map::new()));
    map.insert("scripts".to_string(), Value::Array(Vec::new()));
    map.insert("overrides".to_string(), Value::Object(Map::new()));
    Value::Object(map)
}

fn ensure_object(val: &mut Value) {
    if !val.is_object() {
        *val = default_root_value();
    }
}

fn read_yaml_capped(path: &std::path::Path) -> Option<Value> {
    let fh = File::open(path).ok()?;
    let meta = fh.metadata().ok()?;
    if !meta.is_file() || meta.len() as usize > MAX_YAML_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let mut val: Value = serde_yaml::from_str(&text).ok()?;
    ensure_object(&mut val);
    Some(val)
}

#[cfg(unix)]
fn file_sig(meta: &fs::Metadata) -> (u64, i64, u64) {
    (meta.ino(), meta.mtime_nsec(), meta.len())
}

#[cfg(not(unix))]
fn file_sig(meta: &fs::Metadata) -> (u64, i64, u64) {
    (0, 0, meta.len())
}

#[cfg(unix)]
fn is_usable_lan_v4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
        return false;
    }
    // Exclude Clash / proxy TUN benchmark pool (198.18.0.0/15) & CGNAT (100.64.0.0/10)
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 100 && (64..=127).contains(&o[1]))
    {
        return false;
    }
    true
}

#[cfg(unix)]
pub fn default_route_interface() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some(rest) = line.trim().strip_prefix("interface:") {
                        let iface = rest.trim().to_string();
                        if !iface.is_empty() {
                            return Some(iface);
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn detect_lan_ip() -> Option<String> {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.0.2.44:80").is_ok() {
            if let Ok(std::net::SocketAddr::V4(v4)) = sock.local_addr() {
                if is_usable_lan_v4(*v4.ip()) {
                    return Some(v4.ip().to_string());
                }
            }
        }
    }
    if let Some(def_iface) = default_route_interface() {
        if let Ok(out) = std::process::Command::new("/sbin/ifconfig")
            .arg(&def_iface)
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut alias_fallback: Option<String> = None;
                for line in text.lines() {
                    let s = line.trim();
                    if let Some(rest) = s.strip_prefix("inet ") {
                        if let Some(ip_str) = rest.split_whitespace().next() {
                            if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                                if is_usable_lan_v4(ip) {
                                    let is_host_alias = rest.contains("netmask 0xffffffff");
                                    if !is_host_alias {
                                        return Some(ip.to_string());
                                    }
                                    if alias_fallback.is_none() {
                                        alias_fallback = Some(ip.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                if alias_fallback.is_some() {
                    return alias_fallback;
                }
            }
        }
    }
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    let mut preferred_en: Vec<String> = Vec::new();
    let mut other_if: Vec<String> = Vec::new();
    if rc == 0 && !ifap.is_null() {
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }
            let flags = ifa.ifa_flags as i32;
            if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 {
                continue;
            }
            let sa_family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if sa_family != libc::AF_INET {
                continue;
            }
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .to_string();
            if name.starts_with("utun") || name.starts_with("tun") || name.starts_with("awdl") || name.starts_with("llw") {
                continue;
            }
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if !is_usable_lan_v4(ip) {
                continue;
            }
            if name.starts_with("en") || name.starts_with("eth") {
                preferred_en.push(ip.to_string());
            } else {
                other_if.push(ip.to_string());
            }
        }
        unsafe { libc::freeifaddrs(ifap) };
    }
    if let Some(ip) = preferred_en.into_iter().next().or_else(|| other_if.into_iter().next()) {
        return Some(ip);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let addr = sock.local_addr().ok()?;
    let ip = addr.ip().to_string();
    if ip == "0.0.0.0" {
        None
    } else {
        Some(ip)
    }
}

#[cfg(not(unix))]
fn detect_lan_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    let addr = sock.local_addr().ok()?;
    let ip = addr.ip().to_string();
    if ip == "0.0.0.0" {
        None
    } else {
        Some(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_service_id_matches_ascii_rules() {
        assert!(valid_service_id("com.elvin.serverhub"));
        assert!(valid_service_id("app_1:worker@host-01"));
        assert!(!valid_service_id(""));
        assert!(!valid_service_id("-bad"));
        assert!(!valid_service_id("bad/id"));
        assert!(!valid_service_id(&"a".repeat(129)));
    }
}
