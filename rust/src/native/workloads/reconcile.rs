use crate::config::ScriptEntry;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

fn strip_runtime_affixes(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in [
        "apple-",
        "apple.",
        "docker-",
        "docker.",
        "homebrew.mxcl.",
        "local.",
        "com.",
        "org.",
        "io.",
        "net.",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if !rest.is_empty() {
                s = rest.to_string();
                break;
            }
        }
    }
    loop {
        let mut stripped = false;
        for suffix in [
            ".rs", "-rs", ".go", "-go", ".py", "-py", ".native", "-native", ".core", "-core",
            ".server", "-server", ".service", "-service", ".daemon", "-daemon", ".app", "-app",
        ] {
            if let Some(head) = s.strip_suffix(suffix) {
                if head.len() >= 4 {
                    s = head.to_string();
                    stripped = true;
                    break;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

pub fn canonical_workload_key(
    id: &str,
    name: Option<&str>,
    apple_container: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_slug = |raw: &str| {
        let slug = strip_runtime_affixes(raw);
        if slug.len() >= 4 && !out.contains(&slug) {
            out.push(slug);
        }
    };
    if let Some(ct) = apple_container {
        push_slug(ct);
    }
    push_slug(id);
    if let Some(nm) = name {
        // Strip parenthetical annotations such as "（原生）" or "(Native)" before extracting ASCII slug
        let head = nm.split(['(', '（', '·']).next().unwrap_or(nm).trim();
        let ascii_slug: String = head
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if ascii_slug.len() >= 4 && !out.contains(&ascii_slug) {
            out.push(ascii_slug);
        }
    }
    out
}

fn kind_zh(kind: &str) -> &'static str {
    match kind {
        "container" => "容器",
        "launchd" => " LaunchAgent",
        "script" => "脚本",
        "auto" => "自动发现",
        _ => "工作负载",
    }
}

pub fn reconcile_workloads_rows(
    flat: &mut [Map<String, Value>],
    overrides: &Map<String, Value>,
    scripts: &[ScriptEntry],
    apple_map: &HashMap<String, Value>,
    engine_up: bool,
) -> Vec<Value> {
    let active_rows: Vec<(usize, String, String, Vec<String>)> = flat
        .iter()
        .enumerate()
        .filter(|(_, r)| r.get("state").and_then(|v| v.as_str()) == Some("ok"))
        .map(|(idx, r)| {
            let id = r.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let kind = r.get("kind").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = r.get("name").and_then(|v| v.as_str());
            let ct = r.get("apple_container").and_then(|v| v.as_str());
            let keys = canonical_workload_key(&id, name, ct);
            (idx, id, kind, keys)
        })
        .collect();

    let scripts_by_id: HashMap<&str, &ScriptEntry> = scripts
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();

    let mut items = Vec::new();

    for old_idx in 0..flat.len() {
        let old_state = flat[old_idx]
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("stopped")
            .to_string();
        if old_state == "ok" {
            continue;
        }
        let old_id = flat[old_idx]
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let old_kind = flat[old_idx]
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let old_name = flat[old_idx]
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&old_id)
            .to_string();
        let old_group = flat[old_idx]
            .get("group")
            .and_then(|v| v.as_str())
            .unwrap_or("家庭应用")
            .to_string();
        let old_ct = flat[old_idx]
            .get("apple_container")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let missing_script_path = scripts_by_id
            .get(old_id.as_str())
            .and_then(|sc| sc.apple_container.is_none().then_some(sc.start.as_deref()).flatten())
            .and_then(|cmd| cmd.split_whitespace().next())
            .filter(|tok| tok.starts_with('/'))
            .filter(|tok| !std::path::Path::new(tok).exists())
            .map(str::to_string);

        if old_kind != "container" && missing_script_path.is_none() {
            continue;
        }

        let old_keys = canonical_workload_key(&old_id, Some(&old_name), old_ct.as_deref());
        let matched = active_rows.iter().find(|(_, nid, nkind, nkeys)| {
            nid != &old_id
                && nkind != &old_kind
                && nkeys.iter().any(|nk| old_keys.contains(nk))
        });

        if let Some((new_idx, new_id, new_kind, _)) = matched {
            let new_idx = *new_idx;
            let new_id = new_id.clone();
            let new_kind = new_kind.clone();
            let new_ov = overrides.get(&new_id).and_then(|v| v.as_object());
            let has_custom_name = new_ov
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let has_custom_group = new_ov
                .and_then(|m| m.get("group"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);

            let new_cur_name = flat[new_idx]
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&new_id)
                .to_string();
            let resolved_new_name = if !has_custom_name && (new_cur_name == new_id || new_cur_name.is_empty()) {
                flat[new_idx].insert("name".to_string(), Value::String(old_name.clone()));
                old_name.clone()
            } else {
                new_cur_name
            };
            if !has_custom_group && scripts_by_id.contains_key(old_id.as_str()) {
                flat[new_idx].insert("group".to_string(), Value::String(old_group.clone()));
            }
            let old_url = flat[old_idx]
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let target_missing_url = flat[new_idx]
                .get("url")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().is_empty())
                .unwrap_or(true);
            if target_missing_url {
                if let Some(u) = old_url {
                    flat[new_idx].insert("url".to_string(), Value::String(u));
                }
            }
            flat[new_idx].insert("migrated_from".to_string(), Value::String(old_id.clone()));

            let ct_exists = engine_up
                && old_ct
                    .as_deref()
                    .map(|c| apple_map.contains_key(c))
                    .unwrap_or(false);
            let auto_prunable = engine_up && old_ct.is_some() && !ct_exists;
            let reason = if new_kind == "container" {
                "migrated_to_container"
            } else {
                "migrated_to_native"
            };
            flat[old_idx].insert("superseded_by".to_string(), Value::String(new_id.clone()));
            flat[old_idx].insert("stale_reason".to_string(), Value::String(reason.to_string()));
            flat[old_idx].insert("state".to_string(), Value::String("stopped".to_string()));
            flat[old_idx].insert(
                "detail".to_string(),
                Value::String(format!("已迁移至 {new_id}（旧配置可清理）")),
            );
            if let Some(arr) = flat[old_idx].get("actions").and_then(|v| v.as_array()) {
                let filtered: Vec<Value> = arr
                    .iter()
                    .filter(|a| a.as_str() != Some("start"))
                    .cloned()
                    .collect();
                flat[old_idx].insert("actions".to_string(), Value::Array(filtered));
            }

            items.push(json!({
                "id": format!("migrate:{old_id}->{new_id}"),
                "kind": "runtime_migrated",
                "old_id": old_id,
                "old_name": old_name,
                "old_kind": old_kind,
                "old_container": old_ct,
                "new_id": new_id,
                "new_name": resolved_new_name,
                "new_kind": new_kind,
                "container_exists": ct_exists,
                "engine_up": engine_up,
                "auto_prunable": auto_prunable,
                "summary": format!(
                    "{old_name} 已从{} ({old_id}) 迁移至{} ({new_id})",
                    kind_zh(&old_kind),
                    kind_zh(&new_kind)
                ),
            }));
        } else if engine_up && old_kind == "container" {
            if let Some(ref ct) = old_ct {
                if !apple_map.contains_key(ct) && scripts_by_id.contains_key(old_id.as_str()) {
                    flat[old_idx].insert(
                        "stale_reason".to_string(),
                        Value::String("container_missing".to_string()),
                    );
                    flat[old_idx].insert("state".to_string(), Value::String("stopped".to_string()));
                    flat[old_idx].insert(
                        "detail".to_string(),
                        Value::String("容器已删除（残留配置可清理）".to_string()),
                    );
                    if let Some(arr) = flat[old_idx].get("actions").and_then(|v| v.as_array()) {
                        let filtered: Vec<Value> = arr
                            .iter()
                            .filter(|a| a.as_str() != Some("start"))
                            .cloned()
                            .collect();
                        flat[old_idx].insert("actions".to_string(), Value::Array(filtered));
                    }
                    items.push(json!({
                        "id": format!("orphan:{old_id}"),
                        "kind": "orphan_container_config",
                        "old_id": old_id,
                        "old_name": old_name,
                        "old_kind": old_kind,
                        "old_container": old_ct,
                        "new_id": Value::Null,
                        "new_name": Value::Null,
                        "new_kind": Value::Null,
                        "container_exists": false,
                        "engine_up": true,
                        "auto_prunable": true,
                        "summary": format!("容器 {ct} 已删除，旧配置 {old_id} 可清理"),
                    }));
                }
            }
        } else if let Some(missing_path) = missing_script_path {
            flat[old_idx].insert(
                "stale_reason".to_string(),
                Value::String("script_missing".to_string()),
            );
            flat[old_idx].insert("state".to_string(), Value::String("stopped".to_string()));
            items.push(json!({
                "id": format!("orphan:{old_id}"),
                "kind": "orphan_script_config",
                "old_id": old_id,
                "old_name": old_name,
                "old_kind": old_kind,
                "old_container": Value::Null,
                "new_id": Value::Null,
                "new_name": Value::Null,
                "new_kind": Value::Null,
                "container_exists": false,
                "engine_up": engine_up,
                "auto_prunable": false,
                "summary": format!("启动脚本不存在 ({missing_path})，配置 {old_id} 可清理"),
            }));
        }
    }

    items
}
