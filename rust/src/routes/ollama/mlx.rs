use crate::native::launchd::run_launchctl;
use crate::paths::user_home;
use crate::AppState;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub(super) const MLX_BACKEND_LABEL: &str = "local.mlx-lm";
pub(super) const MLX_API_LABEL: &str = "local.mlx-lm-api";

pub fn models_root_dir() -> PathBuf {
    if let Ok(raw) = std::env::var("MLX_MODELS_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    user_home()
        .map(|h| h.join("models"))
        .unwrap_or_else(|| PathBuf::from("models"))
}

pub(super) fn hf_cli_bin() -> Option<String> {
    for env_key in ["SERVERHUB_HF_BIN", "HF_CLI_BIN"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && Path::new(trimmed).is_file() {
                return Some(trimmed.to_string());
            }
        }
    }
    crate::native::bins::hf_bin()
}

pub(super) fn read_mlx_plist_model(plist_path: &Path) -> (Option<String>, Option<String>) {
    let Ok(val) = plist::Value::from_file(plist_path) else {
        return (None, None);
    };
    let env = val
        .as_dictionary()
        .and_then(|d| d.get("EnvironmentVariables"))
        .and_then(|v| v.as_dictionary());
    let name = env
        .and_then(|e| e.get("MLX_LM_MODEL_NAME"))
        .and_then(|v| v.as_string())
        .map(str::to_string);
    let dir = env
        .and_then(|e| e.get("MLX_LM_MODEL_DIR"))
        .and_then(|v| v.as_string())
        .map(str::to_string);
    (name, dir)
}

fn write_plist_atomic(plist_path: &Path, val: &plist::Value) -> Result<(), String> {
    let tmp = plist_path.with_file_name(format!(
        ".{}.{}.tmp",
        plist_path.file_name().and_then(|n| n.to_str()).unwrap_or("plist"),
        std::process::id()
    ));
    val.to_file_xml(&tmp)
        .map_err(|e| format!("failed to write plist temp file: {e}"))?;
    fs::rename(&tmp, plist_path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to replace plist: {e}")
    })
}

pub(super) fn set_plist_disabled(plist_path: &Path, disabled: bool) -> Result<(), String> {
    if !plist_path.is_file() {
        return Ok(());
    }
    let mut val = plist::Value::from_file(plist_path)
        .map_err(|e| format!("failed to read plist {}: {e}", plist_path.display()))?;
    let Some(dict) = val.as_dictionary_mut() else {
        return Err("plist root is not a dictionary".to_string());
    };
    if disabled {
        dict.insert("Disabled".to_string(), plist::Value::Boolean(true));
    } else {
        dict.remove("Disabled");
    }
    write_plist_atomic(plist_path, &val)
}

pub fn update_mlx_plist_model(
    plist_path: &Path,
    model_name: &str,
    model_dir: &Path,
    clear_disabled: bool,
) -> Result<(), String> {
    let mut val = plist::Value::from_file(plist_path)
        .map_err(|e| format!("failed to read plist {}: {e}", plist_path.display()))?;
    let Some(dict) = val.as_dictionary_mut() else {
        return Err("plist root is not a dictionary".to_string());
    };
    if clear_disabled {
        dict.remove("Disabled");
    }
    if !dict.contains_key("EnvironmentVariables") {
        dict.insert(
            "EnvironmentVariables".to_string(),
            plist::Value::Dictionary(plist::Dictionary::new()),
        );
    }
    if let Some(env) = dict
        .get_mut("EnvironmentVariables")
        .and_then(|v| v.as_dictionary_mut())
    {
        env.insert(
            "MLX_LM_MODEL_NAME".to_string(),
            plist::Value::String(model_name.to_string()),
        );
        env.insert(
            "MLX_LM_MODEL_DIR".to_string(),
            plist::Value::String(model_dir.to_string_lossy().into_owned()),
        );
    }
    write_plist_atomic(plist_path, &val)
}

fn infer_param_size(name: &str) -> Option<String> {
    let low = name.to_ascii_lowercase();
    for tok in low.split(|c: char| !c.is_ascii_alphanumeric() && c != '.') {
        if let Some(num_s) = tok.strip_suffix('b') {
            if !num_s.is_empty() && num_s.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return Some(format!("{num_s}B"));
            }
        }
    }
    None
}

fn dir_stats_shallow(root: &Path, depth: usize) -> (u64, SystemTime, bool, bool, bool) {
    let mut total_bytes = 0u64;
    let mut latest = SystemTime::UNIX_EPOCH;
    let mut has_safetensors = false;
    let mut has_gturbo = false;
    let mut has_gguf = false;
    let Ok(entries) = fs::read_dir(root) else {
        return (0, latest, false, false, false);
    };
    for ent in entries.flatten() {
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = ent.path();
        if ft.is_file() {
            if let Ok(meta) = ent.metadata() {
                total_bytes = total_bytes.saturating_add(meta.len());
                if let Ok(mt) = meta.modified() {
                    if mt > latest {
                        latest = mt;
                    }
                }
            }
            if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                if ext.eq_ignore_ascii_case("safetensors") {
                    has_safetensors = true;
                } else if ext.eq_ignore_ascii_case("gguf") {
                    has_gguf = true;
                }
            }
        } else if ft.is_dir() && depth < 3 {
            if path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.ends_with(".gturbo"))
            {
                has_gturbo = true;
            }
            let (sub_b, sub_mt, sub_st, sub_gt, sub_gguf) = dir_stats_shallow(&path, depth + 1);
            total_bytes = total_bytes.saturating_add(sub_b);
            if sub_mt > latest {
                latest = sub_mt;
            }
            has_safetensors |= sub_st;
            has_gturbo |= sub_gt;
            has_gguf |= sub_gguf;
        }
    }
    (total_bytes, latest, has_safetensors, has_gturbo, has_gguf)
}

pub fn scan_local_models(root: &Path, active_name: &str) -> (Vec<Value>, u64) {
    let Ok(entries) = fs::read_dir(root) else {
        return (Vec::new(), 0);
    };
    let mut models = Vec::new();
    let mut total_disk = 0u64;
    for ent in entries.flatten() {
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = ent.path();
        let (size_bytes, latest_mt, has_safetensors, has_gturbo, has_gguf) =
            dir_stats_shallow(&path, 0);
        if size_bytes == 0 {
            continue;
        }

        let cfg_path = path.join("config.json");
        let mut family: Value = Value::Null;
        let mut quant: Value = Value::Null;
        let mut ctx_len: Value = Value::Null;
        let mut caps: Vec<&'static str> = Vec::new();
        let format: &'static str;
        let switchable: bool;

        if cfg_path.is_file() {
            let cfg: Value = fs::read_to_string(&cfg_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(Value::Null);
            let mtype = cfg
                .get("model_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !mtype.is_empty() {
                family = json!(mtype);
            }
            if let Some(bits) = cfg
                .pointer("/quantization/bits")
                .or_else(|| cfg.pointer("/quantization_config/bits"))
                .and_then(|v| v.as_u64())
            {
                quant = json!(format!("{bits}bit"));
            }
            if let Some(ctx) = cfg
                .pointer("/text_config/max_position_embeddings")
                .or_else(|| cfg.get("max_position_embeddings"))
                .and_then(|v| v.as_u64())
            {
                ctx_len = json!(ctx);
            }
            caps.push("completion");
            if cfg.get("vision_config").is_some() || cfg.get("image_token_id").is_some() {
                caps.push("vision");
            }
            if mtype.contains("qwen3") {
                caps.push("thinking");
            }
            format = "mlx";
            switchable = has_safetensors;
        } else if has_gturbo {
            format = "gturbo";
            family = json!("gemma4");
            caps.push("completion");
            switchable = false;
        } else if has_gguf {
            format = "gguf";
            caps.push("completion");
            switchable = false;
        } else {
            continue;
        }

        total_disk = total_disk.saturating_add(size_bytes);
        let modified: Value = if latest_mt > SystemTime::UNIX_EPOCH {
            let dt: chrono::DateTime<chrono::Local> = latest_mt.into();
            json!(dt.to_rfc3339())
        } else {
            Value::Null
        };
        let param_size = infer_param_size(&name).map(Value::String).unwrap_or(Value::Null);
        let active = !active_name.is_empty() && active_name == name;

        models.push(json!({
            "name": name,
            "size": size_bytes,
            "family": family,
            "parameter_size": param_size,
            "quantization": quant,
            "context_length": ctx_len,
            "capabilities": caps,
            "modified": modified,
            "format": format,
            "source": "local_disk",
            "path": path.display().to_string(),
            "active": active,
            "loaded": false,
            "switchable": switchable,
        }));
    }

    models.sort_by(|a, b| {
        let aa = a.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
        let ab = b.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
        ab.cmp(&aa).then_with(|| {
            let sa = a.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            let sb = b.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            sb.cmp(&sa)
        })
    });

    (models, total_disk)
}

pub(super) async fn mlx_pair_control(state: &AppState, action: &str) -> Result<String, String> {
    let uid = unsafe { libc::getuid() };
    let domain = format!("gui/{uid}");
    let stop_pair = || async {
        let mut errs = Vec::new();
        for lbl in [MLX_API_LABEL, MLX_BACKEND_LABEL] {
            let target = format!("{domain}/{lbl}");
            if let Err(e) = run_launchctl(&["bootout", &target]).await {
                if !e.contains("Could not find service") && !e.contains("No such process") {
                    errs.push(format!("{lbl}: {e}"));
                }
            }
        }
        if errs.is_empty() {
            Ok("stopped mlx-lm pair".to_string())
        } else {
            Err(errs.join("; "))
        }
    };
    let start_pair = || async {
        for lbl in [MLX_BACKEND_LABEL, MLX_API_LABEL] {
            let plist_path = state.paths.agents_dir.join(format!("{lbl}.plist"));
            if !plist_path.is_file() {
                return Err(format!("missing plist: {}", plist_path.display()));
            }
            set_plist_disabled(&plist_path, false)?;
            let target = format!("{domain}/{lbl}");
            let _ = run_launchctl(&["enable", &target]).await;
            let plist_str = plist_path.to_string_lossy().into_owned();
            let _ = run_launchctl(&["bootstrap", &domain, &plist_str]).await;
            run_launchctl(&["kickstart", "-k", &target]).await?;
        }
        Ok("started mlx-lm pair".to_string())
    };
    match action {
        "start" => start_pair().await,
        "stop" => stop_pair().await,
        "restart" => {
            let _ = stop_pair().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            start_pair().await
        }
        _ => Err(format!("unsupported action: {action}")),
    }
}
