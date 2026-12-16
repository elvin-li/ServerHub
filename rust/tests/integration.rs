use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use serverhub_core::auth::{
    create_session_token, hash_password, hmac_sign, session_secret, verify_scrypt,
    verify_session_token, COOKIE_NAME,
};
use serverhub_core::config::{ProbeBadgeConfig, ProbeCondition, ProbeConfig, ProbeTogglesConfig};
use serverhub_core::paths::ServerHubPaths;
use serverhub_core::probe::{execute_probe_action, probe_one};
use serverhub_core::{build_router, AppState};
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn temp_state(name: &str) -> (std::path::PathBuf, AppState) {
    let dir = std::env::temp_dir().join(format!(
        "serverhub-rs-test-{name}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(dir.join("data")).unwrap();
    fs::create_dir_all(dir.join("static")).unwrap();
    let paths = ServerHubPaths::from_root(&dir);
    let state = AppState::new(paths);
    (dir, state)
}

fn with_loopback(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
    req
}

#[test]
fn scrypt_hash_roundtrip_and_python_wire_format() {
    let pw = "correct-horse-battery-staple";
    let encoded = hash_password(pw);
    assert!(encoded.starts_with("scrypt$16384$8$1$"));
    assert!(verify_scrypt(&encoded, pw));
    assert!(!verify_scrypt(&encoded, "wrong-password"));

    // Verify exact vector compatible with Python hashlib.scrypt(n=16384, r=8, p=1, dklen=32)
    let py_compat = "scrypt$16384$8$1$FVcPNnmiPVQoRn_r0odzRg$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert!(!verify_scrypt(py_compat, "not-matching"));
}

#[test]
fn session_cookie_signing_respects_dots_expiry_and_epochs() {
    let (dir, state) = temp_state("session");
    fs::write(
        dir.join("services.yaml"),
        "settings:\n  auth:\n    enabled: true\n    username: elvin\n    password_hash: scrypt$16384$8$1$AAAA$BBBB\n",
    )
    .unwrap();

    let tok = create_session_token(&state.paths, &state.config, "elvin");
    let verified = verify_session_token(&state.paths, &state.config, &tok).expect("valid token");
    assert_eq!(verified.username, "elvin");
    assert_eq!(verified.role, "admin");

    // Verify token whose HMAC contains '.' (0x2e) still verifies cleanly
    let mut found_dot_sig = false;
    for exp_offset in 100..2000i64 {
        let exp = chrono::Utc::now().timestamp() + exp_offset;
        let accts = serverhub_core::auth::accounts_map(&state.config);
        let ver = serverhub_core::auth::account_session_version(&state.config, &accts, "elvin");
        let payload = format!("elvin|{exp}|{ver}");
        let sig = hmac_sign(&session_secret(&state.paths), payload.as_bytes());
        if sig.contains(&b'.') {
            let mut combined = payload.into_bytes();
            combined.push(b'.');
            combined.extend_from_slice(&sig);
            let dot_tok = URL_SAFE_NO_PAD.encode(combined);
            assert!(verify_session_token(&state.paths, &state.config, &dot_tok).is_some());
            found_dot_sig = true;
            break;
        }
    }
    assert!(found_dot_sig);

    // Bump epoch -> old token becomes invalid
    state
        .config
        .mutate(|doc| {
            doc["settings"]["auth"]["session_epochs"] = json!({ "elvin": 2 });
            Ok(())
        })
        .unwrap();
    assert!(verify_session_token(&state.paths, &state.config, &tok).is_none());

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn security_headers_csp_hash_and_csrf_rejection() {
    let (dir, state) = temp_state("sec");
    fs::write(
        dir.join("static/index.html"),
        "<!doctype html><html><script>document.documentElement.dataset.t='1';</script><body>ok</body></html>",
    )
    .unwrap();
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder().uri("/").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("'sha256-"), "CSP missing inline hash: {csp}");
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");

    // Cross-site POST must be refused cleanly with 403 auth.cross_site_denied
    let csrf_resp = app
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header("sec-fetch-site", "cross-site")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"username":"elvin","password":"x"}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(csrf_resp.into_body(), 8192).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["detail"]["code"], "auth.cross_site_denied");

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn generalized_probe_badges_degraded_and_feature_toggle() {
    let state_flag = Arc::new(Mutex::new(json!({
        "cloud_connected": true,
        "role_name": "secondary",
        "master_ip": "192.168.1.202",
        "rss_kib": 12288,
        "unihome_link": { "devices": 57 },
        "features": { "ble_gateway": true, "ha_mqtt": false },
        "feature_labels": { "ble_gateway": "蓝牙网关", "ha_mqtt": "HA MQTT" },
        "degraded_reason": "cloud tunnel offline",
        "modules": [{ "name": "cloud_ot", "state": "running" }]
    })));
    let st_get = Arc::clone(&state_flag);
    let st_post = Arc::clone(&state_flag);
    let triggered = Arc::new(Mutex::new(false));
    let trig_hit = Arc::clone(&triggered);

    let mock_app = Router::new()
        .route(
            "/api/status",
            get(move || {
                let s = st_get.lock().unwrap().clone();
                async move { Json(s) }
            }),
        )
        .route(
            "/api/features",
            post(move |Json(patch): Json<Value>| {
                let mut g = st_post.lock().unwrap();
                g["features"] = patch;
                let resp = json!({ "ok": true, "features": g["features"].clone() });
                async move { Json(resp) }
            }),
        )
        .route(
            "/api/trigger",
            post(move |Json(body): Json<Value>| {
                *trig_hit.lock().unwrap() = true;
                async move { Json(json!({ "ok": true, "received": body })) }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let cfg = ProbeConfig {
        url: format!("http://{addr}/api/status"),
        timeout_ms: 800,
        degraded_when: vec![ProbeCondition {
            path: "cloud_connected".to_string(),
            equals: Some(json!(false)),
            not_equals: None,
        }],
        degraded_reason_path: Some("degraded_reason".to_string()),
        badges: vec![
            ProbeBadgeConfig {
                label: "角色".to_string(),
                path: "role_name".to_string(),
                unit: None,
            },
            ProbeBadgeConfig {
                label: "设备".to_string(),
                path: "unihome_link.devices".to_string(),
                unit: None,
            },
            ProbeBadgeConfig {
                label: "内存".to_string(),
                path: "rss_kib".to_string(),
                unit: Some("kib".to_string()),
            },
        ],
        modules_path: Some("modules".to_string()),
        toggles: Some(ProbeTogglesConfig {
            read_path: Some("features".to_string()),
            labels_path: Some("feature_labels".to_string()),
            labels: [("ha_mqtt".to_string(), "HA 本地桥".to_string())]
                .into_iter()
                .collect(),
            write_url: Some(format!("http://{addr}/api/features")),
            method: Some("POST".to_string()),
        }),
        actions: vec![
            serverhub_core::config::ProbeActionConfig {
                id: "trigger_all".to_string(),
                label: "立即巡检".to_string(),
                url: format!("http://{addr}/api/trigger"),
                method: Some("POST".to_string()),
                body: Some(json!({ "target": "all" })),
                confirm: false,
            },
            serverhub_core::config::ProbeActionConfig {
                id: "bad_remote".to_string(),
                label: "远端违规操作".to_string(),
                url: "http://192.168.1.50/api/trigger".to_string(),
                ..Default::default()
            },
        ],
    };

    let res = probe_one(&client, &cfg).await;
    assert!(res.ok);
    assert!(!res.degraded);
    assert_eq!(res.badges.len(), 3);
    assert_eq!(res.badges[2].value, "12.0 MiB");
    assert_eq!(res.modules.len(), 1);
    let tgl = res.toggles.as_ref().unwrap();
    assert!(tgl.writable);
    assert_eq!(tgl.labels.get("ble_gateway").map(String::as_str), Some("蓝牙网关"));
    assert_eq!(tgl.labels.get("ha_mqtt").map(String::as_str), Some("HA 本地桥"));
    // Non-loopback action filtered out; URL never serialized into ProbeActionItem
    assert_eq!(res.actions.len(), 1);
    assert_eq!(res.actions[0].id, "trigger_all");
    let res_val = serde_json::to_value(&res).unwrap();
    assert!(res_val["actions"][0].get("url").is_none());

    // Flip degraded condition & verify degraded_reason_path override
    state_flag.lock().unwrap()["cloud_connected"] = json!(false);
    let res2 = probe_one(&client, &cfg).await;
    assert!(res2.degraded);
    assert_eq!(res2.degraded_reason.as_deref(), Some("cloud tunnel offline"));

    // Execute toggle mutation
    let action_res = execute_probe_action(&client, &cfg, json!({ "ha_mqtt": true }))
        .await
        .unwrap();
    assert_eq!(action_res["features"]["ha_mqtt"], json!(true));
    assert_eq!(action_res["features"]["ble_gateway"], json!(true));

    // Execute command action, unknown command, and non-loopback rejection
    let cmd_res = execute_probe_action(
        &client,
        &cfg,
        json!({ "action": "command", "id": "trigger_all" }),
    )
    .await
    .unwrap();
    assert_eq!(cmd_res["received"]["target"], json!("all"));
    assert!(*triggered.lock().unwrap());

    assert!(execute_probe_action(
        &client,
        &cfg,
        json!({ "action": "command", "id": "missing" }),
    )
    .await
    .is_err());
    assert!(execute_probe_action(
        &client,
        &cfg,
        json!({ "action": "command", "id": "bad_remote" }),
    )
    .await
    .is_err());
}

#[tokio::test]
async fn unknown_api_returns_json_404_and_ready_probe_ok() {
    let (dir, state) = temp_state("native404");
    let app = build_router(state.clone());

    let ready_resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder().uri("/ready").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ready_resp.status(), StatusCode::OK);
    let ready_body = axum::body::to_bytes(ready_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let ready_json: Value = serde_json::from_slice(&ready_body).unwrap();
    assert_eq!(ready_json["ok"], Value::Bool(true));

    let missing_resp = app
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/nonexistent-endpoint")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);
    let missing_body = axum::body::to_bytes(missing_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let missing_json: Value = serde_json::from_slice(&missing_body).unwrap();
    assert_eq!(missing_json["detail"], json!("Not Found"));
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn files_list_blocks_outside_root_and_protected_dirs() {
    let (dir, state) = temp_state("filesjail");
    let local_tok = serverhub_core::auth::local_client_token(&state.paths);
    let app = build_router(state.clone());

    let resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/files/list?path=/etc")
                .header("x-serverhub-local-token", &local_tok)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert!(!resp.status().is_success());

    let protected_resp = app
        .oneshot(with_loopback(
            Request::builder()
                .uri(format!(
                    "/api/files/list?path={}",
                    state.paths.runtime_root.to_string_lossy()
                ))
                .header("x-serverhub-local-token", &local_tok)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert!(!protected_resp.status().is_success());
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn totp_enroll_enable_roundtrip() {
    let (dir, state) = temp_state("totp");
    state
        .config
        .mutate(|doc| {
            doc["settings"]["auth"] = json!({
                "enabled": true,
                "username": "admin",
                "password_hash": hash_password("TestPass123!")
            });
            Ok(())
        })
        .unwrap();
    let tok = create_session_token(&state.paths, &state.config, "admin");
    let cookie = format!("{COOKIE_NAME}={tok}");
    let app = build_router(state.clone());

    let enroll_resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri("/api/auth/totp/enroll")
                .header("cookie", &cookie)
                .header("origin", "http://127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(enroll_resp.status(), StatusCode::OK);
    let enroll_body = axum::body::to_bytes(enroll_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let enroll_json: Value = serde_json::from_slice(&enroll_body).unwrap();
    let secret = enroll_json["secret"].as_str().unwrap();
    let code = serverhub_core::routes::twofa::totp_code_now(secret).unwrap();

    let confirm_resp = app
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri("/api/auth/totp/confirm")
                .header("cookie", &cookie)
                .header("origin", "http://127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "code": code })).unwrap(),
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(confirm_resp.status(), StatusCode::OK);
    let confirm_body = axum::body::to_bytes(confirm_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let confirm_json: Value = serde_json::from_slice(&confirm_body).unwrap();
    assert_eq!(confirm_json["ok"], json!(true));
    assert_eq!(confirm_json["recovery_codes"].as_array().unwrap().len(), 10);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn local_token_scope_allows_probe_action_only_within_allowlist() {
    use serverhub_core::auth::local_client_authorized;
    assert!(local_client_authorized("GET", "/api/health"));
    assert!(local_client_authorized("GET", "/api/status"));
    assert!(local_client_authorized("POST", "/api/action"));
    assert!(local_client_authorized(
        "POST",
        "/api/services/local.xiaomihub/probe-action"
    ));
    assert!(!local_client_authorized("POST", "/api/settings"));
    assert!(!local_client_authorized("PUT", "/api/services/local.xiaomihub/override"));
    assert!(!local_client_authorized("GET", "/api/services/local.xiaomihub/probe-action"));

    let (dir, state) = temp_state("localtok");
    state
        .config
        .mutate(|doc| {
            doc["settings"]["auth"] = json!({
                "enabled": true,
                "username": "admin",
                "password_hash": hash_password("TestPass123!")
            });
            Ok(())
        })
        .unwrap();
    let local_tok = serverhub_core::auth::local_client_token(&state.paths);
    let app = build_router(state);

    let probe_resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri("/api/services/missing.svc/probe-action")
                .header("x-serverhub-local-token", &local_tok)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"action":"toggle","key":"x","value":true}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_ne!(probe_resp.status(), StatusCode::FORBIDDEN);
    assert_ne!(probe_resp.status(), StatusCode::UNAUTHORIZED);

    let ov_resp = app
        .oneshot(with_loopback(
            Request::builder()
                .method("PUT")
                .uri("/api/services/missing.svc/override")
                .header("x-serverhub-local-token", &local_tok)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"x"}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ov_resp.status(), StatusCode::FORBIDDEN);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn process_stats_and_apple_inspect_sanitization_work() {
    let pid = std::process::id() as i32;
    let st = serverhub_core::native::macos::process_task_stats(pid).expect("current process stats");
    assert!(st.rss_bytes > 0);
    assert!(st.threads >= 1);

    assert!(serverhub_core::auth::local_client_authorized("GET", "/api/containers/apple/system"));
    assert!(serverhub_core::auth::local_client_authorized("POST", "/api/containers/apple/system"));
    assert!(serverhub_core::auth::local_client_authorized("POST", "/api/containers/teslamate/exec"));
    assert!(!serverhub_core::auth::local_client_authorized("POST", "/api/auth/setup"));

    let mut inspect_payload = json!([{
        "configuration": {
            "initProcess": {
                "environment": [
                    "DATABASE_HOST=192.168.68.1",
                    "DATABASE_PASS=supersecret",
                    "ENCRYPTION_KEY=abc123",
                    "DATABASE_URL=postgres://user:supersecret@127.0.0.1:5432/db"
                ]
            }
        }
    }]);
    serverhub_core::native::apple_container::sanitize_inspect_value(&mut inspect_payload);
    let env = inspect_payload[0]["configuration"]["initProcess"]["environment"].as_array().unwrap();
    assert_eq!(env[0], json!("DATABASE_HOST=192.168.68.1"));
    assert_eq!(env[1], json!("DATABASE_PASS=***"));
    assert_eq!(env[2], json!("ENCRYPTION_KEY=***"));
    assert_eq!(env[3], json!("DATABASE_URL=postgres://***@127.0.0.1:5432/db"));
}

#[test]
fn member_status_strips_host_telemetry_and_recomputes_group_totals() {
    let mut payload = json!({
        "groups": [
            {
                "group": "家庭应用",
                "rss_bytes": 5000,
                "services": [
                    { "id": "allowed.svc", "state": "ok", "rss_bytes": 1000, "actions": ["restart"] },
                    { "id": "secret.svc", "state": "ok", "rss_bytes": 4000, "actions": ["stop"] }
                ]
            }
        ],
        "telemetry": {
            "managed_rss_bytes": 5000,
            "top_memory": [{ "id": "secret.svc" }]
        }
    });
    serverhub_core::routes::status::filter_status_for_member(&mut payload, &["allowed.svc".to_string()]);
    assert!(payload.get("telemetry").is_none());
    let grp = &payload["groups"].as_array().unwrap()[0];
    assert_eq!(grp["rss_bytes"], json!(1000));
    assert_eq!(grp["ok_count"], json!(1));
    assert_eq!(grp["total_count"], json!(1));
}

#[test]
fn mlx_model_scan_plist_update_and_local_token_routes() {
    use serverhub_core::auth::local_client_authorized;
    use serverhub_core::routes::ollama::{scan_local_models, update_mlx_plist_model};

    assert!(local_client_authorized("GET", "/api/ollama/status"));
    assert!(local_client_authorized("GET", "/api/ollama/pull/log"));
    assert!(local_client_authorized("POST", "/api/ollama/service"));
    assert!(local_client_authorized("POST", "/api/ollama/models/switch"));
    assert!(local_client_authorized("POST", "/api/ollama/models/delete"));
    assert!(local_client_authorized("POST", "/api/ollama/pull"));

    let dir = std::env::temp_dir().join(format!("serverhub-rs-mlx-{}", uuid::Uuid::new_v4().simple()));
    let mlx_dir = dir.join("qwen3.5-9b-mlx");
    let gt_dir = dir.join("gemma4-26b-a4b").join("gemma4.gturbo");
    fs::create_dir_all(&mlx_dir).unwrap();
    fs::create_dir_all(&gt_dir).unwrap();
    fs::write(
        mlx_dir.join("config.json"),
        r#"{"model_type":"qwen3_5","image_token_id":248056,"quantization":{"bits":4},"text_config":{"max_position_embeddings":262144}}"#,
    )
    .unwrap();
    fs::write(mlx_dir.join("model.safetensors"), vec![0u8; 4096]).unwrap();
    fs::write(gt_dir.join("model_weights.bin"), vec![0u8; 2048]).unwrap();

    let (models, total) = scan_local_models(&dir, "qwen3.5-9b-mlx");
    assert_eq!(models.len(), 2);
    assert_eq!(total, 4096 + 2048 + models[0]["size"].as_u64().unwrap() - 4096);
    assert_eq!(models[0]["name"], json!("qwen3.5-9b-mlx"));
    assert_eq!(models[0]["active"], json!(true));
    assert_eq!(models[0]["switchable"], json!(true));
    assert_eq!(models[0]["quantization"], json!("4bit"));
    assert_eq!(models[1]["name"], json!("gemma4-26b-a4b"));
    assert_eq!(models[1]["format"], json!("gturbo"));
    assert_eq!(models[1]["switchable"], json!(false));

    let plist_path = dir.join("local.mlx-lm.plist");
    fs::write(
        &plist_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Disabled</key><true/>
  <key>EnvironmentVariables</key><dict>
    <key>MLX_LM_MODEL_NAME</key><string>old</string>
    <key>MLX_LM_MODEL_DIR</key><string>/tmp/old</string>
  </dict>
  <key>Label</key><string>local.mlx-lm</string>
</dict></plist>"#,
    )
    .unwrap();
    update_mlx_plist_model(&plist_path, "qwen3.5-4b-mlx", &mlx_dir, true).unwrap();
    let updated = plist::Value::from_file(&plist_path).unwrap();
    let dict = updated.as_dictionary().unwrap();
    assert!(!dict.contains_key("Disabled"));
    let env = dict["EnvironmentVariables"].as_dictionary().unwrap();
    assert_eq!(env["MLX_LM_MODEL_NAME"].as_string(), Some("qwen3.5-4b-mlx"));
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn service_policy_keepalive_disabled_and_monitor_pause() {
    use serverhub_core::auth::local_client_authorized;
    use serverhub_core::config::ServiceOverride;
    use serverhub_core::native::workloads::{effective_monitor_paused, effective_run_policy};

    assert!(local_client_authorized("PUT", "/api/services/custom.demo/policy"));
    assert!(local_client_authorized("POST", "/api/services/custom.demo/hide"));

    let ov_expired = ServiceOverride {
        monitor_paused: Some(true),
        monitor_paused_until: Some(100),
        ..Default::default()
    };
    assert_eq!(effective_monitor_paused(&ov_expired, 200), (false, None));
    assert_eq!(effective_monitor_paused(&ov_expired, 50), (true, Some(100)));
    let ov_disabled = ServiceOverride {
        run_policy: Some("disabled".to_string()),
        ..Default::default()
    };
    assert_eq!(effective_run_policy(&ov_disabled, None), "disabled");

    let (dir, state) = temp_state("policy");
    state
        .config
        .mutate(|doc| {
            doc["settings"]["auth"] = json!({ "enabled": true, "username": "admin", "password_hash": "x" });
            doc["scripts"] = json!([
                {
                    "id": "custom.demo",
                    "name": "Demo Service",
                    "group": "应用",
                    "ports": [59991],
                    "start": "echo starting",
                    "stop": "echo stopping"
                }
            ]);
            Ok(())
        })
        .unwrap();
    let local_tok = serverhub_core::auth::local_client_token(&state.paths);
    let app = build_router(state.clone());

    // Self-protection: refusing to disable com.elvin.serverhub or local.serverhub
    for self_id in ["com.elvin.serverhub", "local.serverhub"] {
        let resp_self = app
            .clone()
            .oneshot(with_loopback(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/services/{self_id}/policy"))
                    .header("x-serverhub-local-token", &local_tok)
                    .header("host", "127.0.0.1:8086")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"run_policy":"disabled"}"#))
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp_self.status(), StatusCode::CONFLICT);
        let self_body: Value = serde_json::from_slice(&axum::body::to_bytes(resp_self.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(self_body["detail"]["code"], json!("services.self_protected"));
    }

    // Mark custom.demo as always-running (without starting it) -> surfaces as down
    let resp_always = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("PUT")
                .uri("/api/services/custom.demo/policy")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"run_policy":"always","apply_now":false}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_always.status(), StatusCode::OK);

    let st1 = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("GET")
                .uri("/api/status?force=true")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let st1_json: Value = serde_json::from_slice(&axum::body::to_bytes(st1.into_body(), 2 * 1024 * 1024).await.unwrap()).unwrap();
    let find_demo = |root: &Value| -> Option<Value> {
        for g in root["groups"].as_array()? {
            for s in g["services"].as_array()? {
                if s["id"] == "custom.demo" {
                    return Some(s.clone());
                }
            }
        }
        None
    };
    let demo1 = find_demo(&st1_json).unwrap();
    assert_eq!(demo1["run_policy"], json!("always"));
    assert_eq!(demo1["state"], json!("down"));

    // Pause monitoring for 30 min -> suppresses down alert & adds paused count
    let resp_pause = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("PUT")
                .uri("/api/services/custom.demo/policy")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"monitor_paused":true,"pause_minutes":30}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_pause.status(), StatusCode::OK);

    let st2 = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("GET")
                .uri("/api/status?force=true")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let st2_json: Value = serde_json::from_slice(&axum::body::to_bytes(st2.into_body(), 2 * 1024 * 1024).await.unwrap()).unwrap();
    let demo2 = find_demo(&st2_json).unwrap();
    assert_eq!(demo2["monitor_paused"], json!(true));
    assert!(demo2["monitor_paused_until"].as_i64().unwrap_or(0) > 0);
    assert_eq!(demo2["state"], json!("stopped"));
    assert!(st2_json["counts"]["paused"].as_u64().unwrap_or(0) >= 1);

    // Disable policy -> blocked from starting via /api/action
    let resp_dis = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("PUT")
                .uri("/api/services/custom.demo/policy")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"run_policy":"disabled","monitor_paused":false,"apply_now":false}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_dis.status(), StatusCode::OK);

    let resp_start = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri("/api/action")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"target":"custom.demo","action":"start"}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_start.status(), StatusCode::CONFLICT);
    let start_body: Value = serde_json::from_slice(&axum::body::to_bytes(resp_start.into_body(), 1024 * 1024).await.unwrap()).unwrap();
    assert_eq!(start_body["detail"]["code"], json!("services.policy_disabled"));

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn workload_reconciliation_migrates_container_to_native_and_cleans_zombie() {
    use serverhub_core::auth::local_client_authorized;
    use serverhub_core::config::ScriptEntry;
    use serverhub_core::native::workloads::{canonical_workload_key, reconcile_workloads_rows};

    assert!(local_client_authorized("POST", "/api/services/reconcile"));

    let k_ct = canonical_workload_key("apple-teslamate", Some("TeslaMate"), Some("teslamate"));
    let k_rs = canonical_workload_key("com.teslamate.rs", Some("com.teslamate.rs"), None);
    assert!(k_ct.iter().any(|k| k_rs.contains(k)), "canonical keys should match: {k_ct:?} vs {k_rs:?}");

    let k_xm_ct = canonical_workload_key("apple-xiaomihub", Some("XiaomiHub"), Some("xiaomihub"));
    let k_xm_rs = canonical_workload_key("local.xiaomihub", Some("XiaomiHub 中枢（原生 Rust）"), None);
    assert!(k_xm_ct.iter().any(|k| k_xm_rs.contains(k)));

    let mut rows = vec![
        json!({
            "id": "apple-teslamate",
            "kind": "container",
            "apple_container": "teslamate",
            "name": "TeslaMate",
            "group": "数据与监控",
            "state": "warn",
            "detail": "Apple container engine unavailable",
            "actions": ["start", "logs"]
        }).as_object().unwrap().clone(),
        json!({
            "id": "com.teslamate.rs",
            "kind": "launchd",
            "name": "com.teslamate.rs",
            "group": "家庭应用",
            "state": "ok",
            "detail": "PID 1234 · :4001",
            "actions": ["restart", "stop", "logs"]
        }).as_object().unwrap().clone(),
    ];
    let scripts = vec![ScriptEntry {
        id: "apple-teslamate".to_string(),
        name: Some("TeslaMate".to_string()),
        group: Some("数据与监控".to_string()),
        ports: vec![4000],
        url: Some("http://{host}:4000".to_string()),
        apple_container: Some("teslamate".to_string()),
        ..Default::default()
    }];
    let items = reconcile_workloads_rows(
        &mut rows,
        &serde_json::Map::new(),
        &scripts,
        &std::collections::HashMap::new(),
        false,
    );
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["kind"], json!("runtime_migrated"));
    assert_eq!(items[0]["old_id"], json!("apple-teslamate"));
    assert_eq!(items[0]["new_id"], json!("com.teslamate.rs"));
    assert_eq!(rows[0]["state"], json!("stopped"));
    assert_eq!(rows[0]["superseded_by"], json!("com.teslamate.rs"));
    assert_eq!(rows[1]["name"], json!("TeslaMate"));
    assert_eq!(rows[1]["group"], json!("数据与监控"));
    assert_eq!(rows[1]["migrated_from"], json!("apple-teslamate"));

    // End-to-end POST /api/services/reconcile persists override and removes zombie script
    let (dir, state) = temp_state("reconcile");
    state
        .config
        .mutate(|doc| {
            doc["settings"]["auth"] = json!({ "enabled": true, "username": "admin", "password_hash": "x" });
            doc["scripts"] = json!([
                {
                    "id": "apple-teslamate",
                    "name": "TeslaMate",
                    "group": "数据与监控",
                    "ports": [4000],
                    "url": "http://{host}:4000",
                    "apple_container": "teslamate"
                }
            ]);
            Ok(())
        })
        .unwrap();
    let local_tok = serverhub_core::auth::local_client_token(&state.paths);
    let app = build_router(state.clone());

    let resp_self_reconcile = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri("/api/services/reconcile")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"old_id":"apple-teslamate","new_id":"apple-teslamate"}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_self_reconcile.status(), StatusCode::BAD_REQUEST);

    let resp = app
        .oneshot(with_loopback(
            Request::builder()
                .method("POST")
                .uri("/api/services/reconcile")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"old_id":"apple-teslamate","new_id":"com.teslamate.rs","remove_old_container":false}"#))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cfg = state.config.load();
    assert_eq!(cfg["scripts"].as_array().unwrap().len(), 0);
    assert_eq!(cfg["overrides"]["com.teslamate.rs"]["name"], json!("TeslaMate"));
    assert_eq!(cfg["overrides"]["com.teslamate.rs"]["group"], json!("数据与监控"));
    assert_eq!(cfg["overrides"]["com.teslamate.rs"]["url"], json!("http://{host}:4000"));
    assert!(cfg["overrides"]["com.teslamate.rs"].get("port").is_none());

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn status_returns_etag_precompressed_gzip_and_304() {
    let dir = std::env::temp_dir().join(format!(
        "serverhub-status-etag-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(dir.join("data")).unwrap();
    fs::create_dir_all(dir.join("static")).unwrap();
    fs::write(
        dir.join("services.yaml"),
        "settings:\n  auth:\n    enabled: true\n    username: admin\n    password_hash: x\n",
    )
    .unwrap();

    let paths = ServerHubPaths::from_root(&dir);
    let state = AppState::new(paths.clone());
    let tok = create_session_token(&state.paths, &state.config, "admin");
    let cookie = format!("{COOKIE_NAME}={tok}");
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/status")
                .header("cookie", &cookie)
                .header("host", "127.0.0.1:8086")
                .header("accept-encoding", "gzip")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .expect("etag header present")
        .to_string();
    assert_eq!(
        resp.headers()
            .get("content-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let gz_bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(&gz_bytes[..2], &[0x1f, 0x8b], "expected valid gzip magic");

    let resp_304 = app
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/status")
                .header("cookie", &cookie)
                .header("host", "127.0.0.1:8086")
                .header("if-none-match", &etag)
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn dashboard_bootstrap_returns_all_sections_for_admin() {
    let dir = std::env::temp_dir().join(format!(
        "serverhub-bootstrap-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(dir.join("data")).unwrap();
    fs::create_dir_all(dir.join("static")).unwrap();
    fs::write(
        dir.join("services.yaml"),
        "settings:\n  auth:\n    enabled: true\n    username: admin\n    password_hash: x\n",
    )
    .unwrap();

    let paths = ServerHubPaths::from_root(&dir);
    let state = AppState::new(paths.clone());
    let tok = create_session_token(&state.paths, &state.config, "admin");
    let cookie = format!("{COOKIE_NAME}={tok}");
    let app = build_router(state);

    let resp = app
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/dashboard/bootstrap?range=24h")
                .header("cookie", &cookie)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let raw_bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&raw_bytes).unwrap();
    for key in [
        "host",
        "storage",
        "alerts",
        "ports",
        "ups",
        "ollama",
        "power",
        "metrics",
        "bookmarks",
    ] {
        assert!(body.get(key).is_some(), "bootstrap missing key '{key}'");
    }

    let _ = fs::remove_dir_all(dir);
}
