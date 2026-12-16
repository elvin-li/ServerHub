use crate::paths::ServerHubPaths;
use crate::store::StateStore;
use chrono::Utc;
use serde_json::{Map, Value};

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
    let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let user_clean: String = username.chars().take(64).collect();
    let client_clean: String = client.chars().take(64).collect();

    let mut row = Map::new();
    row.insert("ts".to_string(), Value::String(ts.clone()));
    row.insert("event".to_string(), Value::String(event.to_string()));
    row.insert("username".to_string(), Value::String(user_clean.clone()));
    row.insert("client".to_string(), Value::String(client_clean.clone()));
    row.insert("outcome".to_string(), Value::String("success".to_string()));
    for (k, v) in extra {
        if is_secret_key(k) {
            continue;
        }
        row.insert((*k).to_string(), v.clone());
    }

    StateStore::for_paths(paths).record_auth_audit(
        &ts,
        event,
        &user_clean,
        &client_clean,
        &Value::Object(row),
    );
}
