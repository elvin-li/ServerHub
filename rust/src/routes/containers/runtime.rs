use super::{
    apple_df_payload, apple_prune, docker_bin, list_apple_containers, map_container_state,
    run_docker_json_lines,
};
use crate::error::ApiError;
use crate::native::apple_container::is_apple_engine;
use crate::native::exec::run_cmd_raw;
use crate::AppState;
use serde_json::{json, Map, Value};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ContainerRuntime: Send + Sync {
    fn engine_name(&self) -> &'static str;
    fn list_containers<'a>(&'a self, state: &'a AppState) -> BoxFuture<'a, Value>;
    fn container_action<'a>(
        &'a self,
        state: &'a AppState,
        clean_name: &'a str,
        act: &'a str,
    ) -> BoxFuture<'a, Result<(bool, String), ApiError>>;
    fn inspect<'a>(
        &'a self,
        state: &'a AppState,
        clean_name: &'a str,
    ) -> BoxFuture<'a, Result<Value, ApiError>>;
    fn disk_usage<'a>(&'a self, state: &'a AppState) -> BoxFuture<'a, Value>;
    fn prune<'a>(
        &'a self,
        state: &'a AppState,
        kind: &'a str,
    ) -> BoxFuture<'a, Result<(bool, String), ApiError>>;
}

pub struct AppleContainerRuntime;
pub struct DockerContainerRuntime;

impl ContainerRuntime for AppleContainerRuntime {
    fn engine_name(&self) -> &'static str {
        "apple"
    }

    fn list_containers<'a>(
        &'a self,
        state: &'a AppState,
    ) -> Pin<Box<dyn Future<Output = Value> + Send + 'a>> {
        Box::pin(async move { list_apple_containers(state).await })
    }

    fn container_action<'a>(
        &'a self,
        state: &'a AppState,
        clean_name: &'a str,
        act: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(bool, String), ApiError>> + Send + 'a>> {
        Box::pin(async move {
            if !matches!(act, "start" | "stop" | "restart" | "rm") {
                return Err(ApiError::with_param("containers.bad_action", "action", act));
            }
            match state.workloads.apple.container_action(clean_name, act).await {
                Ok(out) => Ok((true, out.trim().to_string())),
                Err(err) => Ok((false, err)),
            }
        })
    }

    fn inspect<'a>(
        &'a self,
        state: &'a AppState,
        clean_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, ApiError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(val) = state.workloads.apple.inspect(clean_name).await else {
                return Err(ApiError::with_param("containers.not_found", "name", clean_name));
            };
            let item = val
                .as_array()
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or(val);
            Ok(item)
        })
    }

    fn disk_usage<'a>(
        &'a self,
        state: &'a AppState,
    ) -> Pin<Box<dyn Future<Output = Value> + Send + 'a>> {
        Box::pin(async move { apple_df_payload(state).await })
    }

    fn prune<'a>(
        &'a self,
        state: &'a AppState,
        kind: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(bool, String), ApiError>> + Send + 'a>> {
        Box::pin(async move { Ok(apple_prune(state, kind).await) })
    }
}

impl ContainerRuntime for DockerContainerRuntime {
    fn engine_name(&self) -> &'static str {
        "docker"
    }

    fn list_containers<'a>(
        &'a self,
        _state: &'a AppState,
    ) -> Pin<Box<dyn Future<Output = Value> + Send + 'a>> {
        Box::pin(async move {
            let bin = docker_bin();
            let (info_ok, raw_items, raw_stats) = if let Some(b) = bin {
                let ((rc, _, _), ps, st) = tokio::join!(
                    run_cmd_raw(&b, &["info", "--format", "{{.ServerVersion}}"], 4),
                    run_docker_json_lines(&["ps", "-a", "--format", "{{json .}}"]),
                    run_docker_json_lines(&["stats", "--no-stream", "--format", "{{json .}}"]),
                );
                (rc == 0, ps, st)
            } else {
                (false, Vec::new(), Vec::new())
            };
            let mut stats_map = Map::new();
            for s in raw_stats {
                if let Some(id) = s.get("ID").or_else(|| s.get("Container")).and_then(|v| v.as_str()) {
                    stats_map.insert(
                        id.to_string(),
                        json!({
                            "cpu": s.get("CPUPerc").and_then(|v| v.as_str()).unwrap_or("0%"),
                            "mem_pct": s.get("MemPerc").and_then(|v| v.as_str()).unwrap_or("0%"),
                            "mem": s.get("MemUsage").and_then(|v| v.as_str()).unwrap_or(""),
                            "net": s.get("NetIO").and_then(|v| v.as_str()).unwrap_or(""),
                        }),
                    );
                }
            }
            let containers: Vec<Value> = raw_items
                .into_iter()
                .map(|row| {
                    let id = row.get("ID").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let raw_name = row.get("Names").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let name = raw_name.trim_start_matches('/').to_string();
                    let raw_state = row.get("State").and_then(|v| v.as_str()).unwrap_or("exited");
                    let state = map_container_state(raw_state);
                    let mounts_raw = row.get("Mounts").and_then(|v| v.as_str()).unwrap_or("");
                    let mounts: Vec<Value> = mounts_raw
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|m| json!({ "src": m, "dst": m }))
                        .collect();
                    json!({
                        "id": id,
                        "name": name,
                        "raw_name": raw_name,
                        "subtitle": row.get("Labels").and_then(|v| v.as_str()).unwrap_or(""),
                        "image": row.get("Image").and_then(|v| v.as_str()).unwrap_or(""),
                        "state": state,
                        "raw_state": raw_state,
                        "status": row.get("Status").and_then(|v| v.as_str()).unwrap_or(""),
                        "network": row.get("Networks").and_then(|v| v.as_str()).unwrap_or(""),
                        "ip": "",
                        "ports": row.get("Ports").and_then(|v| v.as_str()).unwrap_or(""),
                        "mounts": mounts,
                        "project": "",
                        "autostart": false,
                        "restart_policy": "",
                        "update": Value::Null,
                        "url": Value::Null,
                        "system": false,
                        "sandbox": false,
                    })
                })
                .collect();
            json!({
                "engine_up": info_ok,
                "containers": containers,
                "stats": Value::Object(stats_map),
                "update_checked_at": Value::Null,
            })
        })
    }

    fn container_action<'a>(
        &'a self,
        _state: &'a AppState,
        clean_name: &'a str,
        act: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(bool, String), ApiError>> + Send + 'a>> {
        Box::pin(async move {
            let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
            if !matches!(act, "start" | "stop" | "restart" | "pause" | "unpause" | "rm") {
                return Err(ApiError::with_param("containers.bad_action", "action", act));
            }
            let (rc, out, err) = run_cmd_raw(&bin, &[act, clean_name], 30).await;
            Ok((rc == 0, format!("{out}{err}").trim().to_string()))
        })
    }

    fn inspect<'a>(
        &'a self,
        _state: &'a AppState,
        clean_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, ApiError>> + Send + 'a>> {
        Box::pin(async move {
            let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
            let (rc, out, _) = run_cmd_raw(&bin, &["inspect", clean_name], 10).await;
            if rc != 0 {
                return Err(ApiError::with_param("containers.not_found", "name", clean_name));
            }
            let val: Value = serde_json::from_str(&out).unwrap_or(json!([]));
            let mut item = val
                .as_array()
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or_else(|| json!({}));
            let nets: Vec<String> = item
                .pointer("/NetworkSettings/Networks")
                .and_then(|v| v.as_object())
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default();
            if let Some(m) = item.as_object_mut() {
                m.insert("Networks".to_string(), json!(nets));
            }
            Ok(item)
        })
    }

    fn disk_usage<'a>(
        &'a self,
        _state: &'a AppState,
    ) -> Pin<Box<dyn Future<Output = Value> + Send + 'a>> {
        Box::pin(async move {
            let engine_up = docker_bin().is_some();
            let rows = run_docker_json_lines(&["system", "df", "--format", "{{json .}}"]).await;
            let lines: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    json!({
                        "type": r.get("Type").and_then(|v| v.as_str()).unwrap_or(""),
                        "total": r.get("TotalCount").and_then(|v| v.as_str()).unwrap_or("0"),
                        "active": r.get("Active").and_then(|v| v.as_str()).unwrap_or("0"),
                        "size": r.get("Size").and_then(|v| v.as_str()).unwrap_or("0B"),
                        "reclaimable": r.get("Reclaimable").and_then(|v| v.as_str()).unwrap_or("0B"),
                    })
                })
                .collect();
            json!({ "engine_up": engine_up, "lines": lines })
        })
    }

    fn prune<'a>(
        &'a self,
        _state: &'a AppState,
        kind: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(bool, String), ApiError>> + Send + 'a>> {
        Box::pin(async move {
            let bin = docker_bin().ok_or_else(|| ApiError::from_code("docker.unavailable"))?;
            let sub = match kind {
                "containers" => vec!["container", "prune", "-f"],
                "images" => vec!["image", "prune", "-f"],
                "volumes" => vec!["volume", "prune", "-f"],
                "networks" => vec!["network", "prune", "-f"],
                _ => vec!["system", "prune", "-f"],
            };
            let (rc, out, err) = run_cmd_raw(&bin, &sub, 60).await;
            Ok((rc == 0, format!("{out}{err}").trim().to_string()))
        })
    }
}

pub fn active_runtime(state: &AppState) -> Box<dyn ContainerRuntime> {
    if is_apple_engine(state) {
        Box::new(AppleContainerRuntime)
    } else {
        Box::new(DockerContainerRuntime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::ServerHubPaths;

    #[test]
    fn active_runtime_honors_configured_container_engine() {
        let dir = std::env::temp_dir().join(format!(
            "serverhub-ct-runtime-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        std::fs::write(
            dir.join("services.yaml"),
            "settings:
  container_engine: docker
",
        )
        .unwrap();
        let state = AppState::new(ServerHubPaths::from_root(&dir));
        assert_eq!(active_runtime(&state).engine_name(), "docker");

        state
            .config
            .mutate(|doc| {
                doc["settings"]["container_engine"] = json!("apple");
                Ok(())
            })
            .unwrap();
        assert_eq!(active_runtime(&state).engine_name(), "apple");
        let _ = std::fs::remove_dir_all(dir);
    }
}
