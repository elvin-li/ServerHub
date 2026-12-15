use crate::paths::ServerHubPaths;
use chrono::Utc;
use serde_json::{Map, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;

static AUDIT_LOCK: Mutex<()> = Mutex::new(());

pub fn is_secret_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("key")
        || lower.contains("cookie")
        || lower.contains("credential")
        || lower.contains("authorization")
}

pub fn record(paths: &ServerHubPaths, event: &str, username: &str, client: &str, extra: &[(&str, Value)]) {
    let mut row = Map::new();
    row.insert(
        "ts".to_string(),
        Value::String(Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()),
    );
    row.insert("event".to_string(), Value::String(event.to_string()));
    row.insert(
        "username".to_string(),
        Value::String(username.chars().take(64).collect()),
    );
    row.insert(
        "client".to_string(),
        Value::String(client.chars().take(64).collect()),
    );
    row.insert("outcome".to_string(), Value::String("success".to_string()));
    for (k, v) in extra {
        if is_secret_key(k) {
            continue;
        }
        row.insert((*k).to_string(), v.clone());
    }

    let Ok(line) = serde_json::to_string(&Value::Object(row)) else {
        return;
    };

    let _guard = AUDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = paths.ensure_state_dirs();
    let log_path = paths.audit_log_file();
    if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(&log_path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600));
        }
        let _ = writeln!(fh, "{line}");
    }
}
