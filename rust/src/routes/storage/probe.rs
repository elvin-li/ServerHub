use crate::native::exec::run_cmd_raw;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

type DiskCache = Mutex<Option<(Instant, Vec<Value>)>>;
type ApfsParentCache = Mutex<Option<(Instant, HashMap<String, String>)>>;
static DISK_CACHE: OnceLock<DiskCache> = OnceLock::new();
static APFS_PARENT_CACHE: OnceLock<ApfsParentCache> = OnceLock::new();
const DISK_CACHE_TTL: Duration = Duration::from_secs(60);

pub(super) fn invalidate_disk_cache() {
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

pub fn smartctl_bin() -> String {
    crate::native::bins::smartctl_bin().unwrap_or_else(|| "smartctl".to_string())
}

pub(super) fn whole_disk_id(raw: &str) -> Option<String> {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let rest = base.strip_prefix("disk")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        Some(format!("disk{digits}"))
    }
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

pub(super) fn round1(v: f64) -> f64 {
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
        run_cmd_raw(&bin, &smart_args, 8),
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
            let (s_rc, s_out, s_err) = run_cmd_raw("/usr/bin/sudo", &["-n", &bin, "-a", "-j", &dev], 8).await;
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
pub(super) async fn collect_apfs_parent_map() -> HashMap<String, String> {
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

pub(super) fn aggregate_capacity(vols: &[Value], include_other: bool) -> (f64, f64, f64, Vec<Value>, HashSet<String>) {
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

pub(super) fn build_array_and_totals(vols: &[Value], disks: &[Value]) -> (Value, Value) {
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

pub(super) fn build_power_disks(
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

pub(super) async fn collect_managed_volumes() -> Value {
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
