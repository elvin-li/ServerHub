use crate::auth::AuthContext;
use crate::error::ApiError;
use crate::native::launchd::redact_secrets;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Deserialize)]
pub struct ForceQuery {
    #[serde(default)]
    force: bool,
}


pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/sites", get(sites_list))
        .route("/api/sites/{site_id}/config", get(sites_config))
}

pub(super) async fn probe_tcp_open(port: u16) -> bool {
    tokio::time::timeout(
        Duration::from_millis(500),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false)
}

async fn discover_sites(state: &AppState, force: bool) -> Value {
    let mut sites = Vec::new();
    let mut seen_urls = HashSet::new();
    let nginx_roots = crate::native::bins::nginx_config_roots();
    for root in nginx_roots {
        for sub in ["servers", "sites-enabled", "conf.d"] {
            let dir = root.join(sub);
            if let Ok(ents) = std::fs::read_dir(&dir) {
                for ent in ents.flatten() {
                    let p = ent.path();
                    if !p.is_file() {
                        continue;
                    }
                    let Ok(text) = std::fs::read_to_string(&p) else { continue };
                    let mut ports = Vec::new();
                    let mut hosts = Vec::new();
                    let mut tls = false;
                    for ln in text.lines() {
                        let t = ln.trim();
                        if t.starts_with('#') {
                            continue;
                        }
                        if t.starts_with("listen ") {
                            if t.contains("ssl") {
                                tls = true;
                            }
                            for tok in t.split_whitespace().skip(1) {
                                let clean = tok.trim_end_matches(';');
                                let port_part = clean.rsplit(':').next().unwrap_or(clean);
                                if let Ok(port) = port_part.parse::<u16>() {
                                    ports.push(port);
                                }
                            }
                        } else if t.starts_with("server_name ") {
                            for tok in t.trim_end_matches(';').split_whitespace().skip(1) {
                                if tok != "_" && !tok.contains('*') && !tok.starts_with('~') {
                                    hosts.push(tok.to_string());
                                }
                            }
                        }
                    }
                    let port = ports.first().copied().unwrap_or(if tls { 443 } else { 80 });
                    let scheme = if tls || port == 443 || port == 8443 { "https" } else { "http" };
                    let host = hosts.first().cloned().unwrap_or_else(|| "localhost".to_string());
                    let url = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                        format!("{scheme}://{host}")
                    } else {
                        format!("{scheme}://{host}:{port}")
                    };
                    if !seen_urls.insert(url.clone()) {
                        continue;
                    }
                    let up = probe_tcp_open(port).await;
                    let sid = hex::encode(Sha256::digest(p.to_string_lossy().as_bytes()))[..12].to_string();
                    sites.push(json!({
                        "id": sid,
                        "name": host,
                        "source": "nginx",
                        "url": url,
                        "host": host,
                        "port": port,
                        "scheme": scheme,
                        "up": up,
                        "status": if up { "ok" } else { "down" },
                        "actions": ["open", "view_config", "test", "reload"],
                        "config_path": p.to_string_lossy(),
                    }));
                }
            }
        }
    }

    // Add panel service URLs with ports
    let st = state.workloads.full_status(force).await;
    if let Some(groups) = st.get("groups").and_then(|v| v.as_array()) {
        for g in groups {
            if let Some(svcs) = g.get("services").and_then(|v| v.as_array()) {
                for s in svcs {
                    if s.get("state").and_then(|v| v.as_str()) != Some("ok") {
                        continue;
                    }
                    let Some(url) = s.get("url").and_then(|v| v.as_str()) else { continue };
                    if url.is_empty() || !seen_urls.insert(url.to_string()) {
                        continue;
                    }
                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let port = s.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
                    sites.push(json!({
                        "id": s.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                        "name": name,
                        "source": s.get("kind").and_then(|v| v.as_str()).unwrap_or("service"),
                        "url": url,
                        "port": port,
                        "scheme": if url.starts_with("https://") { "https" } else { "http" },
                        "up": true,
                        "status": "ok",
                        "actions": ["open"],
                    }));
                }
            }
        }
    }

    let mut source_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for site in &sites {
        if let Some(src) = site.get("source").and_then(|v| v.as_str()) {
            if !src.is_empty() {
                source_set.insert(src.to_string());
            }
        }
    }
    let sources_list: Vec<String> = source_set.into_iter().collect();
    json!({
        "sites": sites,
        "sources": sources_list,
        "notes": {},
    })
}

async fn sites_list(
    State(state): State<AppState>,
    auth: AuthContext,
    Query(q): Query<ForceQuery>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    Ok(Json(discover_sites(&state, q.force).await))
}

async fn sites_config(
    State(state): State<AppState>,
    auth: AuthContext,
    Path(site_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if !auth.is_admin {
        return Err(ApiError::from_code("auth.admin_required"));
    }
    let data = discover_sites(&state, false).await;
    let sites = data.get("sites").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let Some(hit) = sites
        .into_iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&site_id))
    else {
        return Err(ApiError::with_param("sites.not_found", "id", site_id));
    };
    let path = hit.get("config_path").and_then(|v| v.as_str()).unwrap_or("");
    let content = if !path.is_empty() {
        std::fs::read_to_string(path).unwrap_or_default()
    } else {
        String::new()
    };
    Ok(Json(json!({
        "id": site_id,
        "path": path,
        "content": redact_secrets(&content),
    })))
}
