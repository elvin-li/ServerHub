use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use serverhub_core::auth::{create_session_token, hash_password, COOKIE_NAME};
use serverhub_core::config::{ProbeCondition, ProbeConfig, ProbeTogglesConfig};
use serverhub_core::paths::ServerHubPaths;
use serverhub_core::probe::execute_probe_action;
use serverhub_core::{build_router, AppState};
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn temp_state(name: &str) -> (std::path::PathBuf, AppState) {
    let dir = std::env::temp_dir().join(format!(
        "serverhub-rs-contract-{name}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(dir.join("data")).unwrap();
    fs::create_dir_all(dir.join("static")).unwrap();
    let paths = ServerHubPaths::from_root(&dir);
    let state = AppState::new(paths);
    (dir, state)
}

fn setup_admin_and_member(state: &AppState) -> (String, String) {
    state
        .config
        .mutate(|doc| {
            doc["settings"]["auth"] = json!({
                "enabled": true,
                "username": "admin",
                "password_hash": hash_password("TestPass123!"),
                "accounts": [
                    {
                        "username": "admin",
                        "role": "admin",
                        "password_hash": hash_password("TestPass123!")
                    },
                    {
                        "username": "viewer",
                        "role": "member",
                        "password_hash": hash_password("MemberPass123!"),
                        "resources": ["custom.demo"]
                    }
                ]
            });
            doc["scripts"] = json!([
                {
                    "id": "custom.demo",
                    "name": "Demo Service",
                    "group": "应用",
                    "url": "http://127.0.0.1:9999",
                    "ports": [9999]
                }
            ]);
            Ok(())
        })
        .unwrap();
    let admin_tok = create_session_token(&state.paths, &state.config, "admin");
    let member_tok = create_session_token(&state.paths, &state.config, "viewer");
    (
        format!("{COOKIE_NAME}={admin_tok}"),
        format!("{COOKIE_NAME}={member_tok}"),
    )
}

fn with_loopback(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
    req
}

async fn get_json(app: &Router, uri: &str, cookie: &str) -> (StatusCode, Value, String) {
    let resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("cookie", cookie)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(&bytes).to_string();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val, raw)
}

async fn post_json(app: &Router, uri: &str, cookie: &str, body: Value) -> (StatusCode, Value, String) {
    let resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("cookie", cookie)
                .header("host", "127.0.0.1:8086")
                .header("origin", "http://127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        ))
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let raw = String::from_utf8_lossy(&bytes).to_string();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val, raw)
}

#[tokio::test]
async fn core_dashboard_storage_sensors_and_status_contracts() {
    let (dir, state) = temp_state("core");
    let (admin_cookie, member_cookie) = setup_admin_and_member(&state);
    let app = build_router(state.clone());

    let (st_code, st, _) = get_json(&app, "/api/status", &admin_cookie).await;
    assert_eq!(st_code, StatusCode::OK);
    assert!(st["system"]["load1"].is_number());
    assert!(st["system"]["ncpu"].is_number());
    assert!(st["system"].get("disk_pct").is_some());
    assert!(st["links"].is_array());
    assert!(st["container_engine"].is_string());

    let (m_code, m_st, _) = get_json(&app, "/api/status", &member_cookie).await;
    assert_eq!(m_code, StatusCode::OK);
    assert!(m_st.get("system").is_none());
    assert!(m_st["service_total"].is_number());

    let (stor_code, stor, _) = get_json(&app, "/api/storage?light=true", &admin_cookie).await;
    assert_eq!(stor_code, StatusCode::OK);
    assert!(stor["volumes"].is_array());
    assert!(stor["disks"].is_array());
    assert!(stor["array"]["total_gb"].is_number());
    assert!(stor["array"]["used_gb"].is_number());
    assert!(stor["totals"]["total_gb"].is_number());

    let (stor_full_code, stor_full, _) = get_json(&app, "/api/storage", &admin_cookie).await;
    assert_eq!(stor_full_code, StatusCode::OK);
    assert!(stor_full["power_disks"].is_array());
    assert!(stor_full["managed"]["volumes"].is_array());

    let (ct_code, ct, _) = get_json(&app, "/api/containers", &admin_cookie).await;
    assert_eq!(ct_code, StatusCode::OK);
    assert!(ct["engine_up"].is_boolean());
    assert!(ct["containers"].is_array());
    assert!(ct["stats"].is_object());
    assert!(ct["projects"].is_array());

    let (df_code, df, _) = get_json(&app, "/api/docker/df", &admin_cookie).await;
    assert_eq!(df_code, StatusCode::OK);
    assert!(df["engine_up"].is_boolean());
    assert!(df["lines"].is_array());

    let (sz_code, sz, _) = get_json(&app, "/api/docker/sizes", &admin_cookie).await;
    assert_eq!(sz_code, StatusCode::OK);
    assert!(sz["containers"].is_array());

    let (im_code, im, _) = get_json(&app, "/api/images", &admin_cookie).await;
    assert_eq!(im_code, StatusCode::OK);
    assert!(im["images"].is_array());

    let (vl_code, vl, _) = get_json(&app, "/api/volumes", &admin_cookie).await;
    assert_eq!(vl_code, StatusCode::OK);
    assert!(vl["volumes"].is_array());

    let (nw_code, nw, _) = get_json(&app, "/api/networks", &admin_cookie).await;
    assert_eq!(nw_code, StatusCode::OK);
    assert!(nw["networks"].is_array());

    let (pool_code, pool, _) = get_json(&app, "/api/storage/pool", &admin_cookie).await;
    assert_eq!(pool_code, StatusCode::OK);
    assert!(pool["unassigned"].is_array());
    assert!(pool["summary"]["member_count"].is_number());
    assert_eq!(pool["union"]["single_mount_supported"], json!(false));

    let (smart_code, smart, _) = get_json(&app, "/api/smart", &admin_cookie).await;
    assert_eq!(smart_code, StatusCode::OK);
    assert!(smart["passwordless_sudo"].is_boolean());
    assert!(smart["smartctl_installed"].is_boolean());
    assert!(smart["history"].is_array());

    let (sen_code, sen, _) = get_json(&app, "/api/system/sensors", &admin_cookie).await;
    assert_eq!(sen_code, StatusCode::OK);
    assert!(sen["cpu"].is_object());
    assert!(sen["memory"]["total_gb"].is_number());
    assert!(sen["disk"].is_object());
    assert!(sen["network"].is_object());
    assert!(sen["uptime"]["uptime_text"].is_string());
    assert!(sen["top_processes"].is_array());

    let (host_code, host, _) = get_json(&app, "/api/system/host", &admin_cookie).await;
    assert_eq!(host_code, StatusCode::OK);
    assert!(host["platform"].is_string());
    assert!(host["ncpu"].is_number());
    assert!(host["mem_total_gb"].is_number());

    let (upd_code, upd, _) = get_json(&app, "/api/tools/updates", &admin_cookie).await;
    assert_eq!(upd_code, StatusCode::OK);
    assert!(upd["github"]["current"].is_string());
    assert!(upd["github"]["ok"].is_boolean());
    assert!(upd["github"]["update_available"].is_boolean());
    assert!(upd["github"]["git"].is_boolean());
    assert!(upd["github"]["dirty"].is_boolean());
    assert!(upd["brew"]["count"].is_number());
    assert!(upd["brew"]["outdated"]
        .as_array()
        .is_some_and(|arr| arr.iter().all(|v| v.is_string())));
    assert!(upd["macos"]["checking"].is_boolean());
    assert!(upd["macos"]["lines"].is_array());
    assert!(upd["macos"]["raw"].is_string());

    let (apply_code, apply_val, _) = post_json(
        &app,
        "/api/tools/updates/apply",
        &admin_cookie,
        json!({ "confirm": false }),
    )
    .await;
    assert_eq!(apply_code, StatusCode::BAD_REQUEST);
    assert_eq!(apply_val["detail"]["code"], json!("tools.confirm_required"));

    let (mlog_code, mlog, _) = get_json(&app, "/api/maintenance/panel-update/log", &admin_cookie).await;
    assert_eq!(mlog_code, StatusCode::OK);
    assert_eq!(mlog["id"], json!("panel-update"));
    assert!(mlog["status"].is_string());
    assert!(mlog["running"].is_boolean());
    assert!(mlog["log"].is_string());

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn parity_alerts_channels_modules_scheduler_assistant_contracts() {
    let (dir, state) = temp_state("parity");
    fs::create_dir_all(dir.join("assets")).unwrap();
    fs::write(
        dir.join("assets").join("assistant_panels.json"),
        r#"[{"id":"dashboard","path":"/","title":{"zh-CN":"仪表盘","en":"Dashboard"}}]"#,
    )
    .unwrap();
    fs::write(
        dir.join("assets").join("assistant_blurbs.json"),
        r#"{"dashboard":{"zh-CN":"整机总览","en":"Host overview"}}"#,
    )
    .unwrap();
    let (admin_cookie, member_cookie) = setup_admin_and_member(&state);
    let app = build_router(state.clone());

    let (hc_code, hc, _) = get_json(&app, "/api/health/checks", &admin_cookie).await;
    assert_eq!(hc_code, StatusCode::OK);
    assert!(hc["healthy"].is_boolean());
    assert!(hc["summary"]["total"].is_number());

    let (sys_code, sys, _) = get_json(&app, "/api/settings/system", &admin_cookie).await;
    assert_eq!(sys_code, StatusCode::OK);
    for key in [
        "identity",
        "datetime",
        "power",
        "disk",
        "alias_auto",
        "shares",
        "scheduler",
        "management",
        "vms",
        "other",
    ] {
        assert!(sys.get(key).is_some(), "missing /api/settings/system key {key}");
    }

    let (usr_code, usr, _) = get_json(&app, "/api/users", &admin_cookie).await;
    assert_eq!(usr_code, StatusCode::OK);
    assert!(usr["admins"].is_array());

    // Member rejected on /api/alerts; admin test alert does not pollute alerts.jsonl
    let (m_al_code, _, _) = get_json(&app, "/api/alerts", &member_cookie).await;
    assert_eq!(m_al_code, StatusCode::FORBIDDEN);
    let (t_code, t_val, _) = post_json(&app, "/api/alerts/test", &admin_cookie, json!({})).await;
    assert_eq!(t_code, StatusCode::OK);
    assert!(t_val["message"].is_string());
    let (a_code, a_val, _) = get_json(&app, "/api/alerts", &admin_cookie).await;
    assert_eq!(a_code, StatusCode::OK);
    assert_eq!(a_val["alerts"].as_array().unwrap().len(), 0);
    let (c_code, c_val, _) = post_json(&app, "/api/alerts/check", &admin_cookie, json!({})).await;
    assert_eq!(c_code, StatusCode::OK);
    assert!(c_val["emitted"].is_array());

    // Notify channel keeps nested config
    let (ch_create_code, ch_create, _) = post_json(
        &app,
        "/api/alerts/channels",
        &admin_cookie,
        json!({
            "type": "webhook",
            "name": "Ops Webhook",
            "enabled": true,
            "min_level": "warn",
            "notify_resolve": true,
            "config": { "method": "POST" },
            "secrets": {}
        }),
    )
    .await;
    assert_eq!(ch_create_code, StatusCode::OK);
    assert_eq!(ch_create["channel"]["config"]["method"], json!("POST"));

    let (mod_code, mods, _) = get_json(&app, "/api/modules", &admin_cookie).await;
    assert_eq!(mod_code, StatusCode::OK);
    assert!(!mods["by_category"].as_object().unwrap().is_empty());

    let (tc_code, tc, _) = get_json(&app, "/api/tools/catalog", &admin_cookie).await;
    assert_eq!(tc_code, StatusCode::OK);
    assert!(!tc["tiles"].as_array().unwrap().is_empty());

    // Scheduler accepts timeout: null
    let (j_code, j_val, _) = post_json(
        &app,
        "/api/scheduler/jobs",
        &admin_cookie,
        json!({
            "name": "Echo Test",
            "type": "command",
            "cron": "0 * * * *",
            "enabled": false,
            "timeout": null,
            "params": { "command": "echo hi" }
        }),
    )
    .await;
    assert_eq!(j_code, StatusCode::OK);
    assert_eq!(j_val["job"]["timeout"], json!(300));
    let (jl_code, jl_val, _) = get_json(&app, "/api/scheduler/jobs", &admin_cookie).await;
    assert_eq!(jl_code, StatusCode::OK);
    assert!(jl_val["types"].is_array());
    assert_eq!(jl_val["jobs"][0]["running"], json!(false));

    // Assistant handles empty query for find & page plus brief snapshot
    let (af_code, af_val, _) = post_json(
        &app,
        "/api/assistant/ask",
        &admin_cookie,
        json!({ "action": "find", "query": "", "locale": "zh-CN" }),
    )
    .await;
    assert_eq!(af_code, StatusCode::OK);
    assert_eq!(af_val["kind"], json!("find"));
    assert!(af_val["panels"][0]["title"].is_string());

    let (ap_code, ap_val, _) = post_json(
        &app,
        "/api/assistant/ask",
        &admin_cookie,
        json!({ "action": "page", "query": "", "path": "/", "locale": "zh-CN" }),
    )
    .await;
    assert_eq!(ap_code, StatusCode::OK);
    assert_eq!(ap_val["kind"], json!("page"));
    assert_eq!(ap_val["text"], json!("整机总览"));

    let (ab_code, ab_val, _) = post_json(
        &app,
        "/api/assistant/ask",
        &admin_cookie,
        json!({ "action": "brief", "query": "" }),
    )
    .await;
    assert_eq!(ab_code, StatusCode::OK);
    assert_eq!(ab_val["kind"], json!("brief"));
    assert_eq!(ab_val["used_llm"], json!(false));
    assert!(ab_val["snapshot"]["counts"].is_object());

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn security_no_secret_leaks_and_wireguard_psk_fix() {
    let (dir, state) = temp_state("sec");
    let (admin_cookie, _) = setup_admin_and_member(&state);

    fs::write(
        state.paths.wireguard_peers_file(),
        serde_json::to_vec_pretty(&json!({
            "peers": [{
                "name": "laptop",
                "pubkey": "PUB_DEMO_KEY",
                "public_key": "PUB_DEMO_KEY",
                "private_key": "SUPER_SECRET_WG_PRIV",
                "ip": "10.10.0.2/32",
                "mode": "full",
                "psk": "SUPER_SECRET_PSK"
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    fs::write(
        state.paths.service_credentials_file(),
        serde_json::to_vec_pretty(&json!({
            "custom.demo": {
                "service_id": "custom.demo",
                "display_name": "Demo",
                "username": "alice",
                "password": "SUPER_SECRET_APP_PW",
                "url": "http://127.0.0.1:9999",
                "notes": "demo note"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let app = build_router(state.clone());

    // 1. GET /api/wireguard must never leak private_key or psk string
    let (wg_code, wg_val, wg_raw) = get_json(&app, "/api/wireguard", &admin_cookie).await;
    assert_eq!(wg_code, StatusCode::OK);
    assert!(!wg_raw.contains("SUPER_SECRET_WG_PRIV"));
    assert!(!wg_raw.contains("SUPER_SECRET_PSK"));
    assert!(!wg_raw.contains("private_key"));
    assert_eq!(wg_val["peers"][0]["reissuable"], json!(true));
    assert_eq!(wg_val["peers"][0]["psk"], json!(true));
    assert_eq!(wg_val["peers"][0]["allowed_ips"], json!("10.10.0.2/32"));

    // Verify PSK op="remove" actually removes PSK instead of generating a new one
    let (psk_code, _, _) = post_json(
        &app,
        "/api/wireguard/peers/psk",
        &admin_cookie,
        json!({ "pub": "PUB_DEMO_KEY", "op": "remove" }),
    )
    .await;
    assert_eq!(psk_code, StatusCode::OK);
    let (_, wg_after, _) = get_json(&app, "/api/wireguard", &admin_cookie).await;
    assert_eq!(wg_after["peers"][0]["psk"], json!(false));

    // 2. GET /api/apps/credentials must never leak password
    let (cred_code, cred_val, cred_raw) =
        get_json(&app, "/api/apps/credentials?id=custom.demo", &admin_cookie).await;
    assert_eq!(cred_code, StatusCode::OK);
    assert!(!cred_raw.contains("SUPER_SECRET_APP_PW"));
    assert!(cred_val.get("password").is_none());
    assert_eq!(cred_val["has_password"], json!(true));
    assert_eq!(cred_val["username"], json!("alice"));

    // 3. GET /api/photoshub/status must never expose raw api_key
    let (ph_code, ph_val, ph_raw) = get_json(&app, "/api/photoshub/status", &admin_cookie).await;
    assert_eq!(ph_code, StatusCode::OK);
    assert!(ph_val["photoshub_ok"].is_boolean());
    assert!(ph_val["gates"].is_object());
    assert!(!ph_raw.contains("\"api_key\""));

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn probe_action_maps_toggle_key_value_envelope() {
    let features = Arc::new(Mutex::new(json!({ "ble_gateway": true, "ha_mqtt": false })));
    let f_get = Arc::clone(&features);
    let f_post = Arc::clone(&features);
    let mock = Router::new()
        .route(
            "/health",
            get(move || {
                let f = f_get.lock().unwrap().clone();
                async move { Json(json!({ "features": f })) }
            }),
        )
        .route(
            "/toggle",
            post(move |Json(body): Json<Value>| {
                let f = Arc::clone(&f_post);
                async move {
                    let mut guard = f.lock().unwrap();
                    if let (Some(dst), Some(src)) = (guard.as_object_mut(), body.as_object()) {
                        for (k, v) in src {
                            dst.insert(k.clone(), v.clone());
                        }
                    }
                    Json(json!({ "ok": true, "features": *guard }))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

    let cfg = ProbeConfig {
        url: format!("http://{addr}/health"),
        timeout_ms: 1500,
        degraded_when: Vec::<ProbeCondition>::new(),
        badges: Vec::new(),
        modules_path: None,
        toggles: Some(ProbeTogglesConfig {
            read_path: Some("features".to_string()),
            write_url: Some(format!("http://{addr}/toggle")),
            method: Some("POST".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let client = reqwest::Client::new();
    let out = execute_probe_action(
        &client,
        &cfg,
        json!({ "action": "toggle", "key": "ha_mqtt", "value": true }),
    )
    .await
    .unwrap();
    assert_eq!(out["features"]["ha_mqtt"], json!(true));
    assert_eq!(out["features"]["ble_gateway"], json!(true));
}
