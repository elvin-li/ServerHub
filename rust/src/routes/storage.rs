use crate::audit;
use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path as FsPath;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

type DiskCache = Mutex<Option<(Instant, Vec<Value>)>>;
type ApfsParentCache = Mutex<Option<(Instant, HashMap<String, String>)>>;
static DISK_CACHE: OnceLock<DiskCache> = OnceLock::new();
static APFS_PARENT_CACHE: OnceLock<ApfsParentCache> = OnceLock::new();
const DISK_CACHE_TTL: Duration = Duration::from_secs(60);

fn invalidate_disk_cache() {
    if let Some(c) = DISK_CACHE.get() {
        if let Ok(mut g) = c.lock() {
            *g = None;
        }
    }
    if let Some(c) = APFS_PARENT_CACHE.get() {
        if let Ok(mut g) = c.lock() {
            *g = None;
        }
    }
}

pub fn smartctl_bin() -> &'static str {
    for p in ["/opt/homebrew/bin/smartctl", "/usr/local/bin/smartctl", "/usr/sbin/smartctl"] {
        if FsPath::new(p).is_file() {
            return p;
        }
    }
    "/opt/homebrew/bin/smartctl"
}

fn whole_disk_id(raw: &str) -> Option<String> {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let rest = base.strip_prefix("disk")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        Some(format!("disk{digits}"))
    }
}

#[derive(Deserialize)]
pub struct LightQuery {
    #[serde(default)]
    light: bool,
}

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

#[derive(Deserialize)]
pub struct DiskPowerBody {
    action: String,
    #[serde(default)]
    expect: Option<Value>,
}

#[derive(Deserialize)]
pub struct DiskManageBody {
    action: String,
    name: Option<String>,
    fs: Option<String>,
    #[serde(default)]
    confirm: bool,
    confirm_name: Option<String>,
    #[serde(default)]
    expect: Option<Value>,
}

#[derive(Deserialize)]
pub struct PoolPlanBody {
    #[serde(default)]
    mounts: Vec<String>,
    #[serde(default = "default_pool_policy")]
    policy: String,
}
fn default_pool_policy() -> String {
    "most-free".to_string()
}

#[derive(Deserialize)]
pub struct PoolSaveBody {
    #[serde(default)]
    mounts: Vec<String>,
    #[serde(default = "default_pool_policy")]
    policy: String,
    #[serde(default = "default_pool_name")]
    name: String,
    #[serde(default)]
    min_free_gb: f64,
}
fn default_pool_name() -> String {
    "pool".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/storage", get(storage))
        .route("/api/storage/disks", get(storage_disks))
        .route("/api/storage/manage", get(storage_manage))
        .route("/api/storage/disks/{disk_id}/power", post(storage_disk_power))
        .route("/api/storage/manage/{device_id}", post(storage_manage_action))
        .route("/api/storage/pool", get(storage_pool))
        .route("/api/storage/pool/plan", post(storage_pool_plan))
        .route("/api/storage/pool/save", post(storage_pool_save))
        .route("/api/storage/pool/clear", post(storage_pool_clear))
}

pub fn valid_disk_id(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("disk") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b's')
        && rest.as_bytes()[0].is_ascii_digit()
}

pub async fn collect_volumes() -> Vec<Value> {
    let (rc, out, _) = run_cmd_raw("/bin/df", &["-kP"], 8).await;
    if rc != 0 {
        return Vec::new();
    }
    let mut vols = Vec::new();
    for line in out.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let fs = cols[0];
        let Ok(total_kb) = cols[1].parse::<u64>() else { continue };
        let Ok(used_kb) = cols[2].parse::<u64>() else { continue };
        let Ok(avail_kb) = cols[3].parse::<u64>() else { continue };
        let mount = cols[5..].join(" ");
        if matches!(fs, "devfs" | "autofs" | "map") || mount.starts_with("/dev") {
            continue;
        }
        if mount.starts_with("/System/Volumes/") && mount != "/System/Volumes/Data" {
            continue;
        }
        if total_kb == 0 {
            continue;
        }
        let pct = cols[4]
            .trim_end_matches('%')
            .parse::<f64>()
            .unwrap_or_else(|_| (used_kb as f64 / total_kb as f64) * 100.0);
        let pct_round = pct.round() as u64;
        let round1 = |kb: u64| ((kb as f64 / 1048576.0) * 10.0).round() / 10.0;
        let disk_id = whole_disk_id(fs);
        let kind = if mount == "/" || mount == "/System/Volumes/Data" {
            "system"
        } else if mount.starts_with("/Volumes/") {
            "external"
        } else {
            "other"
        };
        vols.push(json!({
            "fs": fs,
            "filesystem": fs,
            "device": fs,
            "mount": mount,
            "disk": disk_id,
            "disk_id": disk_id,
            "kind": kind,
            "shared_pool": false,
            "total_kb": total_kb,
            "used_kb": used_kb,
            "avail_kb": avail_kb,
            "total_gb": round1(total_kb),
            "used_gb": round1(used_kb),
            "avail_gb": round1(avail_kb),
            "pct": pct_round,
            "used_pct": pct_round,
        }));
    }
    vols
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn fmt_written_bytes(bytes: u64) -> String {
    let tib = bytes as f64 / (1024_f64.powi(4));
    if tib >= 1.0 {
        format!("{:.1} TB", (bytes as f64 / 1e12))
    } else {
        format!("{:.1} GB", (bytes as f64 / 1e9))
    }
}

fn parse_smartctl_json(rc: i32, out: &str, err: &str) -> (Option<Value>, Option<String>, Option<bool>) {
    let parsed: Value = match serde_json::from_str::<Value>(out) {
        Ok(v) if v.is_object() => v,
        _ => {
            let msg = format!("{out} {err}").trim().lines().next().unwrap_or("smartctl unreadable").to_string();
            return (None, Some(msg), None);
        }
    };
    let has_status = parsed.get("smart_status").is_some()
        || parsed.get("nvme_smart_health_information_log").is_some()
        || parsed.get("ata_smart_attributes").is_some();
    if !has_status {
        let msg = parsed
            .get("smartctl")
            .and_then(|s| s.get("messages"))
            .and_then(|m| m.as_array())
            .and_then(|arr| arr.first())
            .and_then(|x| x.get("string"))
            .and_then(|s| s.as_str())
            .unwrap_or("SMART data unavailable")
            .to_string();
        return (None, Some(msg), None);
    }
    let smart_ssd = if parsed.get("nvme_smart_health_information_log").is_some()
        || parsed.get("rotation_rate").and_then(|v| v.as_u64()) == Some(0)
    {
        Some(true)
    } else if parsed
        .get("rotation_rate")
        .and_then(|v| v.as_u64())
        .is_some_and(|r| r > 0)
    {
        Some(false)
    } else {
        None
    };

    let mut sm = Map::new();
    let passed = parsed
        .get("smart_status")
        .and_then(|v| v.get("passed"))
        .and_then(|v| v.as_bool());
    let health = match passed {
        Some(true) => "PASSED",
        Some(false) => "FAILED!",
        None if (rc & 0x08) != 0 => "FAILED!",
        None => "PASSED",
    };
    sm.insert("health".to_string(), json!(health));
    if let Some(m) = parsed.get("model_name").and_then(|v| v.as_str()) {
        sm.insert("model".to_string(), json!(m));
    }
    if let Some(s) = parsed.get("serial_number").and_then(|v| v.as_str()) {
        sm.insert("serial".to_string(), json!(s));
    }
    if let Some(t) = parsed.get("temperature").and_then(|v| v.get("current")).and_then(|v| v.as_f64()) {
        sm.insert("temp".to_string(), json!(format!("{} Celsius", t.round() as i64)));
    }
    if let Some(h) = parsed.get("power_on_time").and_then(|v| v.get("hours")).and_then(|v| v.as_u64()) {
        sm.insert("power_on".to_string(), json!(format!("{h} hours")));
    }

    let mut attrs: Vec<Value> = Vec::new();
    if let Some(nvme) = parsed.get("nvme_smart_health_information_log").and_then(|v| v.as_object()) {
        if let Some(w) = nvme.get("percentage_used").and_then(|v| v.as_u64()) {
            sm.insert("wear".to_string(), json!(format!("{w}%")));
        }
        if let Some(sp) = nvme.get("available_spare").and_then(|v| v.as_u64()) {
            sm.insert("available_spare".to_string(), json!(format!("{sp}%")));
        }
        if let Some(duw) = nvme.get("data_units_written").and_then(|v| v.as_u64()) {
            sm.insert("written".to_string(), json!(fmt_written_bytes(duw.saturating_mul(512_000))));
        }
        if let Some(me) = nvme.get("media_errors").and_then(|v| v.as_u64()) {
            sm.insert("media_errors".to_string(), json!(me));
        }
        if let Some(cw) = nvme.get("critical_warning").and_then(|v| v.as_u64()) {
            sm.insert("critical_warning".to_string(), json!(format!("0x{cw:02x}")));
        }
        for (idx, (k, v)) in nvme.iter().enumerate() {
            attrs.push(json!({
                "id": idx + 1,
                "name": k,
                "value": v.to_string(),
            }));
        }
    }
    if let Some(table) = parsed
        .get("ata_smart_attributes")
        .and_then(|v| v.get("table"))
        .and_then(|v| v.as_array())
    {
        for row in table {
            let id = row.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let val = row.get("value").and_then(|v| v.as_u64()).unwrap_or(0);
            let worst = row.get("worst").and_then(|v| v.as_u64()).unwrap_or(0);
            let thresh = row.get("thresh").and_then(|v| v.as_u64()).unwrap_or(0);
            let flags = row
                .get("flags")
                .and_then(|f| f.get("prefailure"))
                .and_then(|b| b.as_bool())
                .map(|b| if b { "Pre-fail" } else { "Old_age" })
                .unwrap_or("Old_age");
            let raw_s = row
                .get("raw")
                .and_then(|r| r.get("string"))
                .and_then(|s| s.as_str())
                .unwrap_or("-")
                .to_string();
            if id == 5 {
                sm.insert("reallocated".to_string(), json!(raw_s));
            } else if id == 197 {
                sm.insert("pending".to_string(), json!(raw_s));
            } else if id == 198 {
                sm.insert("uncorrectable".to_string(), json!(raw_s));
            }
            attrs.push(json!({
                "id": id,
                "name": name,
                "value": val.to_string(),
                "worst": worst.to_string(),
                "thresh": thresh.to_string(),
                "type": flags,
                "raw": raw_s,
            }));
        }
    }
    if !attrs.is_empty() {
        sm.insert("attrs".to_string(), json!(attrs));
    }
    (Some(Value::Object(sm)), None, smart_ssd)
}

async fn probe_one_disk(id: String) -> Option<Value> {
    let dev = format!("/dev/{id}");
    let bin = smartctl_bin();
    let disk_args = ["info", "-plist", &id];
    let smart_args = ["-a", "-j", &dev];
    let ((rc_i, info_xml, _), (mut rc_s, mut out_s, mut err_s)) = tokio::join!(
        run_cmd_raw("/usr/sbin/diskutil", &disk_args, 6),
        run_cmd_raw(bin, &smart_args, 8),
    );
    if rc_i != 0 {
        return None;
    }
    let ival = plist::from_bytes::<plist::Value>(info_xml.as_bytes()).ok()?;
    let d = ival.as_dictionary()?;
    let name = d
        .get("MediaName")
        .and_then(|v| v.as_string())
        .unwrap_or(&id)
        .to_string();
    let size = d
        .get("TotalSize")
        .or_else(|| d.get("Size"))
        .and_then(|v| v.as_unsigned_integer())
        .unwrap_or(0);
    let internal = d.get("Internal").and_then(|v| v.as_boolean()).unwrap_or(false);
    let removable_media = d
        .get("RemovableMedia")
        .or_else(|| d.get("Removable"))
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    let external = !internal
        || d.get("RemovableMediaOrExternalDevice")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
    let bus = d
        .get("BusProtocol")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    let mut smart_res = parse_smartctl_json(rc_s, &out_s, &err_s);
    if smart_res.0.is_none() {
        let low = format!("{out_s} {err_s}").to_ascii_lowercase();
        if low.contains("permission") || low.contains("operation not permitted") || low.contains("access denied") {
            let (s_rc, s_out, s_err) = run_cmd_raw("/usr/bin/sudo", &["-n", bin, "-a", "-j", &dev], 8).await;
            rc_s = s_rc;
            out_s = s_out;
            err_s = s_err;
            smart_res = parse_smartctl_json(rc_s, &out_s, &err_s);
        }
    }
    let ssd = d
        .get("SolidState")
        .and_then(|v| v.as_boolean())
        .or(smart_res.2)
        .unwrap_or(false);
    let size_gb = round1(size as f64 / 1e9);
    let size_str = if size_gb >= 1000.0 {
        format!("{:.2} TB", size as f64 / 1e12)
    } else {
        format!("{size_gb} GB")
    };
    let system = internal && !removable_media;
    let kind = if system {
        "system"
    } else if removable_media {
        "removable"
    } else if ssd {
        "external_ssd"
    } else {
        "external_hdd"
    };
    Some(json!({
        "id": id,
        "device": dev,
        "name": name,
        "size_bytes": size,
        "size_gb": size_gb,
        "size": size_str,
        "internal": internal,
        "external": external,
        "system": system,
        "ssd": ssd,
        "rotational": !ssd && !internal && !removable_media,
        "kind": kind,
        "bus": bus,
        "protocol": bus,
        "smart": smart_res.0,
        "error": smart_res.1,
    }))
}

pub async fn collect_physical_disks() -> Vec<Value> {
    let cache = DISK_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, cached)) = guard.as_ref() {
            if ts.elapsed() < DISK_CACHE_TTL {
                return cached.clone();
            }
        }
    }
    let (rc, xml, _) = run_cmd_raw("/usr/sbin/diskutil", &["list", "-plist", "physical"], 8).await;
    if rc != 0 || xml.trim().is_empty() {
        return Vec::new();
    }
    let Ok(val) = plist::from_bytes::<plist::Value>(xml.as_bytes()) else {
        return Vec::new();
    };
    let Some(whole) = val
        .as_dictionary()
        .and_then(|d| d.get("WholeDisks"))
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for item in whole {
        if let Some(s) = item.as_string() {
            if valid_disk_id(s) {
                ids.push(s.to_string());
            }
        }
    }
    let futs = ids.into_iter().map(probe_one_disk);
    let disks: Vec<Value> = futures_util::future::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect();
    if !disks.is_empty() {
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), disks.clone()));
        }
    }
    disks
}

/// Maps synthesized APFS container ids (e.g. `disk6`) to their physical whole-disk id (e.g. `disk5`).
async fn collect_apfs_parent_map() -> HashMap<String, String> {
    let cache = APFS_PARENT_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, cached)) = guard.as_ref() {
            if ts.elapsed() < DISK_CACHE_TTL {
                return cached.clone();
            }
        }
    }
    let mut map = HashMap::new();
    let (rc, xml, _) = run_cmd_raw("/usr/sbin/diskutil", &["list", "-plist"], 8).await;
    if rc == 0 && !xml.trim().is_empty() {
        if let Ok(val) = plist::from_bytes::<plist::Value>(xml.as_bytes()) {
            if let Some(entries) = val
                .as_dictionary()
                .and_then(|d| d.get("AllDisksAndPartitions"))
                .and_then(|v| v.as_array())
            {
                for entry in entries {
                    let Some(ed) = entry.as_dictionary() else {
                        continue;
                    };
                    let Some(cid) = ed.get("DeviceIdentifier").and_then(|v| v.as_string()) else {
                        continue;
                    };
                    let Some(stores) = ed.get("APFSPhysicalStores").and_then(|v| v.as_array()) else {
                        continue;
                    };
                    for st in stores {
                        if let Some(sid) = st
                            .as_dictionary()
                            .and_then(|d| d.get("DeviceIdentifier"))
                            .and_then(|v| v.as_string())
                        {
                            if let Some(parent) = whole_disk_id(sid) {
                                map.insert(cid.to_string(), parent);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    if !map.is_empty() {
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), map.clone()));
        }
    }
    map
}

fn aggregate_capacity(vols: &[Value], include_other: bool) -> (f64, f64, f64, Vec<Value>, HashSet<String>) {
    let mut groups: HashMap<String, Vec<&Value>> = HashMap::new();
    for v in vols {
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("other");
        if !include_other && kind == "other" {
            continue;
        }
        let key = v
            .get("disk_id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                format!(
                    "fs:{}:{}",
                    v.get("filesystem").and_then(|x| x.as_str()).unwrap_or(""),
                    v.get("mount").and_then(|x| x.as_str()).unwrap_or("")
                )
            });
        groups.entry(key).or_default().push(v);
    }
    let mut total_gb = 0.0f64;
    let mut used_gb = 0.0f64;
    let mut free_gb = 0.0f64;
    let mut cap_groups = Vec::new();
    let mut shared_ids = HashSet::new();
    for (key, group) in groups {
        let mut min_t = f64::MAX;
        let mut max_t = 0.0f64;
        for v in &group {
            let t = v.get("total_gb").and_then(|x| x.as_f64()).unwrap_or(0.0);
            if t < min_t {
                min_t = t;
            }
            if t > max_t {
                max_t = t;
            }
        }
        let is_shared = group.len() > 1 && (max_t - min_t).abs() <= (max_t * 0.02).max(1.0);
        let (t, u, a) = if is_shared {
            if !key.starts_with("fs:") {
                shared_ids.insert(key.clone());
            }
            let data_vol = group
                .iter()
                .find(|v| v.get("mount").and_then(|x| x.as_str()) == Some("/System/Volumes/Data"));
            let u = data_vol
                .and_then(|v| v.get("used_gb").and_then(|x| x.as_f64()))
                .unwrap_or_else(|| {
                    group
                        .iter()
                        .filter_map(|v| v.get("used_gb").and_then(|x| x.as_f64()))
                        .fold(0.0, f64::max)
                });
            let a = data_vol
                .and_then(|v| v.get("avail_gb").and_then(|x| x.as_f64()))
                .unwrap_or_else(|| {
                    group
                        .iter()
                        .filter_map(|v| v.get("avail_gb").and_then(|x| x.as_f64()))
                        .fold(0.0, f64::max)
                });
            (max_t, u, a)
        } else {
            let t: f64 = group.iter().filter_map(|v| v.get("total_gb").and_then(|x| x.as_f64())).sum();
            let u: f64 = group.iter().filter_map(|v| v.get("used_gb").and_then(|x| x.as_f64())).sum();
            let a: f64 = group.iter().filter_map(|v| v.get("avail_gb").and_then(|x| x.as_f64())).sum();
            (t, u, a)
        };
        total_gb += t;
        used_gb += u;
        free_gb += a;
        let mounts: Vec<String> = group
            .iter()
            .filter_map(|v| v.get("mount").and_then(|x| x.as_str()).map(str::to_string))
            .collect();
        cap_groups.push(json!({
            "disk_id": if key.starts_with("fs:") { Value::Null } else { json!(key) },
            "mode": if is_shared { "shared_pool" } else { "sum_partitions" },
            "mounts": mounts,
            "total_gb": round1(t),
            "used_gb": round1(u),
            "avail_gb": round1(a),
        }));
    }
    (round1(total_gb), round1(used_gb), round1(free_gb), cap_groups, shared_ids)
}

fn build_array_and_totals(vols: &[Value], disks: &[Value]) -> (Value, Value) {
    let (total_gb, used_gb, free_gb, cap_groups, shared_ids) = aggregate_capacity(vols, false);
    let (all_total_gb, _, _, _, _) = aggregate_capacity(vols, true);
    let system_vols: Vec<&Value> = vols
        .iter()
        .filter(|v| v.get("kind").and_then(|x| x.as_str()) == Some("system"))
        .collect();
    let external_vols: Vec<&Value> = vols
        .iter()
        .filter(|v| v.get("kind").and_then(|x| x.as_str()) == Some("external"))
        .collect();
    let other_count = vols
        .iter()
        .filter(|v| !matches!(v.get("kind").and_then(|x| x.as_str()), Some("system" | "external")))
        .count();
    let mut devices = Vec::new();
    for v in system_vols.iter().chain(external_vols.iter()) {
        let did = v.get("disk_id").and_then(|x| x.as_str()).unwrap_or("");
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("other");
        devices.push(json!({
            "role": if kind == "system" { "cache" } else { "data" },
            "mount": v.get("mount").cloned().unwrap_or(Value::Null),
            "kind": kind,
            "disk_id": v.get("disk_id").cloned().unwrap_or(Value::Null),
            "device": v.get("device").cloned().unwrap_or(Value::Null),
            "total_gb": v.get("total_gb").cloned().unwrap_or(json!(0)),
            "used_gb": v.get("used_gb").cloned().unwrap_or(json!(0)),
            "avail_gb": v.get("avail_gb").cloned().unwrap_or(json!(0)),
            "pct": v.get("pct").cloned().unwrap_or(json!(0)),
            "filesystem": v.get("filesystem").cloned().unwrap_or(Value::Null),
            "shared_pool": shared_ids.contains(did),
        }));
    }
    let arr = json!({
        "devices": devices,
        "system_count": system_vols.len(),
        "data_count": external_vols.len(),
        "other_count": other_count,
        "disk_count": disks.len(),
        "total_tb": ((total_gb / 1024.0) * 100.0).round() / 100.0,
        "used_tb": ((used_gb / 1024.0) * 100.0).round() / 100.0,
        "free_tb": ((free_gb / 1024.0) * 100.0).round() / 100.0,
        "total_gb": total_gb,
        "used_gb": used_gb,
        "free_gb": free_gb,
        "capacity_groups": cap_groups,
        "status": "started",
    });
    let totals = json!({
        "volume_count": vols.len(),
        "used_gb": used_gb,
        "total_gb": total_gb,
        "free_gb": free_gb,
        "all_including_virtual_gb": all_total_gb,
    });
    (arr, totals)
}

fn build_power_disks(
    vols: &[Value],
    disks: &[Value],
    apfs_parents: &HashMap<String, String>,
) -> Vec<Value> {
    disks
        .iter()
        .map(|d| {
            let mut row = d.as_object().cloned().unwrap_or_default();
            let system = row.get("system").and_then(|v| v.as_bool()).unwrap_or(false);
            let did = row.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mounted: Vec<Value> = vols
                .iter()
                .filter(|v| {
                    let vdisk = v.get("disk_id").and_then(|x| x.as_str()).unwrap_or("");
                    let vkind = v.get("kind").and_then(|x| x.as_str()).unwrap_or("");
                    (vdisk == did)
                        || apfs_parents.get(vdisk).map(String::as_str) == Some(did)
                        || (system && vkind == "system")
                })
                .cloned()
                .collect();
            row.insert("volumes".to_string(), Value::Array(mounted));
            row.insert("power_state".to_string(), json!("active"));
            row.insert(
                "actions".to_string(),
                if system { json!([]) } else { json!(["sleep", "eject"]) },
            );
            row.insert("hint".to_string(), json!(""));
            Value::Object(row)
        })
        .collect()
}

async fn collect_managed_volumes() -> Value {
    let vols = collect_volumes().await;
    let managed: Vec<Value> = vols
        .iter()
        .filter(|v| matches!(v.get("kind").and_then(|x| x.as_str()), Some("system" | "external")))
        .filter_map(|v| {
            let fs = v.get("fs").and_then(|x| x.as_str())?;
            let id = fs.rsplit('/').next().unwrap_or(fs);
            if !valid_disk_id(id) {
                return None;
            }
            let whole = whole_disk_id(id).unwrap_or_default();
            let mount = v.get("mount").and_then(|x| x.as_str()).unwrap_or("");
            let system = v.get("kind").and_then(|x| x.as_str()) == Some("system");
            let total_kb = v.get("total_kb").and_then(|x| x.as_u64()).unwrap_or(0);
            let vol_name = mount.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("Macintosh HD");
            Some(json!({
                "id": id,
                "is_whole": id == whole,
                "whole_disk": whole,
                "volume_name": vol_name,
                "name": vol_name,
                "system": system,
                "fs": if system { "APFS" } else { "" },
                "size_gb": v.get("total_gb").cloned().unwrap_or(json!(0)),
                "size_bytes": total_kb.saturating_mul(1024),
                "mount": mount,
                "actions": if system { json!([]) } else { json!(["unmount", "eject", "rename"]) },
            }))
        })
        .collect();
    json!({
        "volumes": managed,
        "count": managed.len(),
        "hint": "",
        "fs_types": ["APFS", "ExFAT", "JHFS+", "MS-DOS"],
    })
}

async fn storage(
    _auth: AuthContext,
    Query(q): Query<LightQuery>,
) -> Json<Value> {
    if q.light {
        let (vols, disks) = tokio::join!(collect_volumes(), collect_physical_disks());
        let (arr, totals) = build_array_and_totals(&vols, &disks);
        return Json(json!({
            "volumes": vols,
            "disks": disks,
            "array": arr,
            "totals": totals,
        }));
    }
    let (vols, disks, managed, apfs_parents) = tokio::join!(
        collect_volumes(),
        collect_physical_disks(),
        collect_managed_volumes(),
        collect_apfs_parent_map(),
    );
    let (arr, totals) = build_array_and_totals(&vols, &disks);
    let power_disks = build_power_disks(&vols, &disks, &apfs_parents);
    Json(json!({
        "volumes": vols,
        "disks": disks,
        "array": arr,
        "totals": totals,
        "power_disks": power_disks,
        "managed": managed,
    }))
}

async fn storage_disks(_auth: AuthContext) -> Json<Value> {
    Json(json!({ "disks": collect_physical_disks().await }))
}

async fn storage_manage(_auth: AuthContext) -> Json<Value> {
    Json(collect_managed_volumes().await)
}

async fn storage_disk_power(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(disk_id): Path<String>,
    Json(body): Json<DiskPowerBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_disk_id(&disk_id) {
        return Err(ApiError::with_param("storage.bad_disk", "disk", disk_id));
    }
    let _ = &body.expect;
    let act = body.action.as_str();
    let (rc, out, err) = match act {
        "eject" => run_cmd_raw("/usr/sbin/diskutil", &["eject", &disk_id], 30).await,
        "wake" | "sleep" => run_cmd_raw("/usr/sbin/diskutil", &["info", &disk_id], 8).await,
        other => return Err(ApiError::with_param("storage.bad_action", "action", other)),
    };
    invalidate_disk_cache();
    audit::record(
        &state.paths,
        "disk_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(body.action)), ("disk", json!(disk_id))],
    );
    Ok(Json(json!({
        "ok": rc == 0,
        "disk": disk_id,
        "action": body.action,
        "message": if rc == 0 { out.trim() } else { err.trim() },
    })))
}

async fn storage_manage_action(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(device_id): Path<String>,
    Json(body): Json<DiskManageBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    if !valid_disk_id(&device_id) {
        return Err(ApiError::with_param("storage.bad_disk", "disk", device_id));
    }
    let _ = &body.expect;
    let act = body.action.as_str();
    if matches!(act, "eraseVolume" | "eraseDisk") && !body.confirm {
        return Err(ApiError::from_code("storage.confirm_required"));
    }
    let (rc, out, err) = match act {
        "mount" | "unmount" | "mountDisk" | "unmountDisk" | "eject" => {
            run_cmd_raw("/usr/sbin/diskutil", &[act, &device_id], 30).await
        }
        "rename" => {
            let new_name = body
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::from_code("storage.name_required"))?;
            run_cmd_raw("/usr/sbin/diskutil", &["rename", &device_id, new_name], 30).await
        }
        "eraseVolume" | "eraseDisk" => {
            let target_name = body
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiError::from_code("storage.name_required"))?;
            let fs = body.fs.as_deref().unwrap_or("APFS");
            if !matches!(fs, "APFS" | "ExFAT" | "JHFS+" | "MS-DOS") {
                return Err(ApiError::with_param("storage.bad_fs", "fs", fs));
            }
            if let Some(ref cn) = body.confirm_name {
                if cn.trim().is_empty() {
                    return Err(ApiError::from_code("storage.confirm_required"));
                }
            }
            run_cmd_raw("/usr/sbin/diskutil", &[act, fs, target_name, &device_id], 60).await
        }
        other => return Err(ApiError::with_param("storage.bad_action", "action", other)),
    };
    invalidate_disk_cache();
    audit::record(
        &state.paths,
        "disk_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!(body.action)), ("disk", json!(device_id))],
    );
    Ok(Json(json!({
        "ok": rc == 0,
        "device": device_id,
        "action": body.action,
        "message": if rc == 0 { out.trim() } else { err.trim() },
    })))
}

async fn pool_state(state: &AppState) -> Value {
    let vols = collect_volumes().await;
    let saved = state
        .config
        .settings()
        .get("storage_pool")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let saved_mounts: HashSet<String> = saved
        .get("mounts")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut unassigned = Vec::new();
    let mut members = Vec::new();
    let mut found_mounts: HashSet<String> = HashSet::new();
    for v in &vols {
        let mount = v.get("mount").and_then(|x| x.as_str()).unwrap_or("");
        if mount.starts_with("/Volumes/") {
            if saved_mounts.contains(mount) {
                found_mounts.insert(mount.to_string());
                members.push(v.clone());
            } else {
                unassigned.push(v.clone());
            }
        }
    }
    let missing_members: Vec<String> = saved_mounts
        .iter()
        .filter(|m| !found_mounts.contains(*m))
        .cloned()
        .collect();
    let policy = saved
        .get("policy")
        .and_then(|v| v.as_str())
        .unwrap_or("most-free");
    let summary = summarise_pool(&members);
    let faults = build_fault_model(&members);
    let next_target = pick_write_target(&members, policy);
    json!({
        "configured": !saved_mounts.is_empty(),
        "name": saved.get("name").and_then(|v| v.as_str()).unwrap_or("pool"),
        "policy": policy,
        "min_free_gb": saved.get("min_free_gb").and_then(|v| v.as_f64()).unwrap_or(0.0),
        "members": members,
        "unassigned": unassigned,
        "candidates": unassigned,
        "missing_members": missing_members,
        "fault_model": faults,
        "summary": summary,
        "next_write_target": next_target,
        "union": { "single_mount_supported": false },
        "note": "Logical view only — macOS panel configuration without FUSE union mount",
    })
}

fn pick_write_target(members: &[Value], policy: &str) -> Value {
    let picked = match policy {
        "least-used-pct" => members.iter().min_by(|a, b| {
            let pa = a.get("pct").and_then(|v| v.as_f64()).unwrap_or(100.0);
            let pb = b.get("pct").and_then(|v| v.as_f64()).unwrap_or(100.0);
            pa.partial_cmp(&pb).unwrap_or(std::cmp::Ordering::Equal)
        }),
        "round-robin" => members.first(),
        _ => members.iter().max_by(|a, b| {
            let aa = a.get("avail_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let ab = b.get("avail_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            aa.partial_cmp(&ab).unwrap_or(std::cmp::Ordering::Equal)
        }),
    };
    picked
        .and_then(|m| m.get("mount").cloned())
        .unwrap_or(Value::Null)
}

fn build_fault_model(members: &[Value]) -> Vec<Value> {
    let total_used: f64 = members
        .iter()
        .filter_map(|m| m.get("used_gb").and_then(|v| v.as_f64()))
        .sum();
    members
        .iter()
        .map(|m| {
            let m_used = m.get("used_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
            json!({
                "mount": m.get("mount").cloned().unwrap_or(Value::Null),
                "disk_id": m.get("disk_id").cloned().unwrap_or(Value::Null),
                "at_risk_gb": round1(m_used),
                "survives_gb": round1((total_used - m_used).max(0.0)),
                "total_gb": m.get("total_gb").cloned().unwrap_or(json!(0)),
                "avail_gb": m.get("avail_gb").cloned().unwrap_or(json!(0)),
                "impact": "Mounted volume files on this member become inaccessible if detached",
            })
        })
        .collect()
}

fn summarise_pool(members: &[Value]) -> Value {
    let mut total_gb = 0.0f64;
    let mut used_gb = 0.0f64;
    let mut avail_gb = 0.0f64;
    let mut max_avail = 0.0f64;
    for m in members {
        total_gb += m.get("total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        used_gb += m.get("used_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let av = m.get("avail_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        avail_gb += av;
        if av > max_avail {
            max_avail = av;
        }
    }
    let pct = if total_gb > 0.0 {
        ((used_gb / total_gb) * 100.0).round() as u64
    } else {
        0
    };
    json!({
        "count": members.len(),
        "member_count": members.len(),
        "total_gb": round1(total_gb),
        "used_gb": round1(used_gb),
        "avail_gb": round1(avail_gb),
        "pct": pct,
        "largest_single_file_gb": round1(max_avail),
    })
}

async fn storage_pool(
    State(state): State<AppState>,
    _auth: AuthContext,
    Query(_q): Query<ForceQuery>,
) -> Json<Value> {
    Json(pool_state(&state).await)
}

async fn storage_pool_plan(
    _auth: AuthContext,
    Json(body): Json<PoolPlanBody>,
) -> Json<Value> {
    let vols = collect_volumes().await;
    let wanted: HashSet<&str> = body.mounts.iter().map(String::as_str).collect();
    let members: Vec<Value> = vols
        .into_iter()
        .filter(|v| {
            v.get("mount")
                .and_then(|m| m.as_str())
                .map(|m| wanted.contains(m))
                .unwrap_or(false)
        })
        .collect();
    let next_target = pick_write_target(&members, &body.policy);
    Json(json!({
        "policy": body.policy,
        "members": members,
        "summary": summarise_pool(&members),
        "fault_model": build_fault_model(&members),
        "next_write_target": next_target,
    }))
}

async fn storage_pool_save(
    State(state): State<AppState>,
    auth: AuthContext,
    Json(body): Json<PoolSaveBody>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let mounts = body.mounts.clone();
    let policy = body.policy.clone();
    let name = body.name.clone();
    let min_free = body.min_free_gb.max(0.0);
    state
        .config
        .mutate(move |doc| {
            let settings = doc
                .as_object_mut()
                .expect("root")
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("settings");
            settings.insert(
                "storage_pool".to_string(),
                json!({
                    "name": name,
                    "policy": policy,
                    "mounts": mounts,
                    "min_free_gb": min_free,
                }),
            );
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;

    audit::record(
        &state.paths,
        "pool_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("save")), ("policy", json!(body.policy))],
    );
    let mut res = pool_state(&state).await;
    if let Some(m) = res.as_object_mut() {
        m.insert("ok".to_string(), json!(true));
    }
    Ok(Json(res))
}

async fn storage_pool_clear(
    State(state): State<AppState>,
    auth: AuthContext,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    state
        .config
        .mutate(|doc| {
            if let Some(settings) = doc.get_mut("settings").and_then(|v| v.as_object_mut()) {
                settings.remove("storage_pool");
            }
            Ok(())
        })
        .map_err(|e| ApiError::with_detail("internal", e.to_string()))?;
    audit::record(
        &state.paths,
        "pool_changed",
        &auth.username,
        &auth.client_id,
        &[("action", json!("clear"))],
    );
    let mut res = pool_state(&state).await;
    if let Some(m) = res.as_object_mut() {
        m.insert("ok".to_string(), json!(true));
    }
    Ok(Json(res))
}
