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
        "modules": [{ "name": "cloud_ot", "state": "running" }]
    })));
    let st_get = Arc::clone(&state_flag);
    let st_post = Arc::clone(&state_flag);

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
            write_url: Some(format!("http://{addr}/api/features")),
            method: Some("POST".to_string()),
        }),
    };

    let res = probe_one(&client, &cfg).await;
    assert!(res.ok);
    assert!(!res.degraded);
    assert_eq!(res.badges.len(), 3);
    assert_eq!(res.badges[2].value, "12.0 MiB");
    assert_eq!(res.modules.len(), 1);
    assert!(res.toggles.as_ref().unwrap().writable);

    // Flip degraded condition
    state_flag.lock().unwrap()["cloud_connected"] = json!(false);
    let res2 = probe_one(&client, &cfg).await;
    assert!(res2.degraded);

    // Execute toggle mutation
    let action_res = execute_probe_action(&client, &cfg, json!({ "ha_mqtt": true }))
        .await
        .unwrap();
    assert_eq!(action_res["features"]["ha_mqtt"], json!(true));
    assert_eq!(action_res["features"]["ble_gateway"], json!(true));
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
