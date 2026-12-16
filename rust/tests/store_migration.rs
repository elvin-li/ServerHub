use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use serverhub_core::auth::{create_session_token, local_client_token, COOKIE_NAME};
use serverhub_core::paths::ServerHubPaths;
use serverhub_core::store::StateStore;
use serverhub_core::{build_router, AppState};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use tower::ServiceExt;

fn temp_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "serverhub-store-test-{name}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(dir.join("data")).unwrap();
    fs::create_dir_all(dir.join("static")).unwrap();
    dir
}

fn with_loopback(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
    req
}

async fn read_json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn legacy_jsonl_migrates_non_destructively_and_is_idempotent() {
    let dir = temp_root("legacy-migrate");
    let data = dir.join("data");
    fs::write(
        dir.join("services.yaml"),
        "settings:\n  auth:\n    enabled: true\n    username: admin\n    password_hash: x\n",
    )
    .unwrap();

    let now = chrono::Utc::now().timestamp();
    let raw_t1 = now - 600;
    let raw_t2 = now - 300;
    let five_m_t = now - 2 * 86_400;
    let one_h_t = now - 60 * 86_400;

    let metrics_raw = format!(
        "{}\n\nnot-valid-json\n{}\n",
        json!({"t": raw_t1, "load1": 1.2, "cpu_used_pct": 12.0, "mem_used_pct": 40}),
        json!({"t": raw_t2, "load1": 2.4, "cpu_used_pct": 24.0, "mem_used_pct": 42}),
    );
    let metrics_5m = format!(
        "{}\n",
        json!({"t": five_m_t, "n": 3, "load1": 1.5, "load1_max": 2.1, "cpu_used_pct": 15.0})
    );
    let metrics_1h = format!(
        "{}\n",
        json!({"t": one_h_t, "n": 10, "load1": 3.0, "load1_max": 5.0, "cpu_used_pct": 30.0})
    );
    let alerts_raw = format!(
        "{}\n{{\"corrupt\": \n{}\n",
        json!({"t": now - 120, "id": "svc.a", "level": "down", "event": "problem", "message": "svc.a down"}),
        json!({"t": now - 60, "id": "svc.a", "level": "ok", "event": "resolved", "message": "svc.a ok"}),
    );
    let alert_state_raw = json!({"svc.a": {"state": "ok", "t": now - 60}}).to_string();
    let auth_audit_raw = format!(
        "{}\n{}\n",
        json!({"ts": "2026-12-16T00:00:00Z", "event": "auth.login.ok", "username": "admin", "client": "127.0.0.1"}),
        json!({"ts": "2026-12-16T00:05:00Z", "event": "service_policy_updated", "username": "admin", "client": "127.0.0.1"}),
    );
    let term_audit_raw = format!(
        "{}\n{}\n",
        json!({"ts": now - 90, "target": "host", "command": "uptime", "rc": 0}),
        json!({"ts": now - 30, "target": "host", "command": "uname -a", "rc": 0}),
    );

    fs::write(data.join("metrics.jsonl"), &metrics_raw).unwrap();
    fs::write(data.join("metrics-5m.jsonl"), &metrics_5m).unwrap();
    fs::write(data.join("metrics-1h.jsonl"), &metrics_1h).unwrap();
    fs::write(data.join("alerts.jsonl"), &alerts_raw).unwrap();
    fs::write(data.join("alert_state.json"), &alert_state_raw).unwrap();
    fs::write(data.join("auth-audit.jsonl"), &auth_audit_raw).unwrap();
    fs::write(data.join("terminal-audit.jsonl"), &term_audit_raw).unwrap();

    let paths = ServerHubPaths::from_root(&dir);
    let state = AppState::new(paths.clone());

    assert!(paths.db_file().is_file(), "SQLite DB should be created");
    assert_eq!(fs::read_to_string(data.join("metrics.jsonl")).unwrap(), metrics_raw);
    assert_eq!(fs::read_to_string(data.join("alerts.jsonl")).unwrap(), alerts_raw);
    assert_eq!(fs::read_to_string(data.join("alert_state.json")).unwrap(), alert_state_raw);
    assert_eq!(fs::read_to_string(data.join("auth-audit.jsonl")).unwrap(), auth_audit_raw);
    assert_eq!(fs::read_to_string(data.join("terminal-audit.jsonl")).unwrap(), term_audit_raw);

    assert_eq!(state.store.load_alert_state()["svc.a"]["state"], json!("ok"));
    assert_eq!(state.store.metrics_count(), 2);

    let tok = create_session_token(&state.paths, &state.config, "admin");
    let cookie = format!("{COOKIE_NAME}={tok}");
    let app = build_router(state.clone());

    for (range, expected_tier, expected_len) in [("1h", "raw", 2), ("7d", "5m", 1), ("90d", "1h", 1)] {
        let resp = app
            .clone()
            .oneshot(with_loopback(
                Request::builder()
                    .uri(format!("/api/metrics?range={range}"))
                    .header("cookie", &cookie)
                    .header("host", "127.0.0.1:8086")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = read_json_body(resp).await;
        assert_eq!(body["tier"], json!(expected_tier));
        assert_eq!(body["points"].as_array().unwrap().len(), expected_len);
    }

    let alerts_resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/alerts?limit=10")
                .header("cookie", &cookie)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(alerts_resp.status(), StatusCode::OK);
    let alerts_body = read_json_body(alerts_resp).await;
    let alerts_arr = alerts_body["alerts"].as_array().unwrap();
    assert_eq!(alerts_arr.len(), 2);
    assert_eq!(alerts_arr[0]["event"], json!("resolved"));
    assert_eq!(alerts_arr[1]["event"], json!("problem"));

    let auth_resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/audit/auth?limit=10")
                .header("cookie", &cookie)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body = read_json_body(auth_resp).await;
    assert_eq!(auth_body["count"], json!(2));

    let term_resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/terminal/history?limit=10")
                .header("cookie", &cookie)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(term_resp.status(), StatusCode::OK);
    let term_body = read_json_body(term_resp).await;
    assert_eq!(term_body["count"], json!(2));

    // Re-opening StateStore does not duplicate legacy rows.
    drop(app);
    drop(state);
    let reopened = StateStore::for_paths(&paths);
    assert_eq!(reopened.list_alerts(20).len(), 2);
    assert_eq!(reopened.list_auth_audit(20).len(), 2);
    assert_eq!(reopened.list_terminal_audit(20).len(), 2);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn metrics_insert_updates_5m_and_1h_rollups() {
    let dir = temp_root("rollups");
    let paths = ServerHubPaths::from_root(&dir);
    let store = StateStore::for_paths(&paths);

    // Pick a bucket-aligned hour boundary in the recent past so retention pruning doesn't touch it.
    let base = ((chrono::Utc::now().timestamp() / 3600) * 3600) - 3600;
    store.insert_metric_raw(
        base + 10,
        &json!({ "t": base + 10, "load1": 2.0, "cpu_used_pct": 20.0 }),
    );
    store.insert_metric_raw(
        base + 70,
        &json!({ "t": base + 70, "load1": 4.0, "cpu_used_pct": 60.0 }),
    );

    assert_eq!(store.metrics_count(), 2);
    assert_eq!(store.latest_metric().unwrap()["load1"], json!(4.0));

    let r5 = store.query_metrics("5m", base, base + 300);
    assert_eq!(r5.len(), 1);
    assert_eq!(r5[0]["t"], json!(base));
    assert_eq!(r5[0]["n"], json!(2));
    assert_eq!(r5[0]["load1"], json!(3.0));
    assert_eq!(r5[0]["load1_max"], json!(4.0));
    assert_eq!(r5[0]["cpu_used_pct"], json!(40.0));
    assert_eq!(r5[0]["cpu_used_pct_max"], json!(60.0));

    let r1h = store.query_metrics("1h", base, base + 3600);
    assert_eq!(r1h.len(), 1);
    assert_eq!(r1h[0]["n"], json!(2));
    assert_eq!(r1h[0]["load1"], json!(3.0));
    assert_eq!(r1h[0]["load1_max"], json!(4.0));

    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn service_runtime_policy_persists_in_sqlite_without_dirtying_services_yaml() {
    let dir = temp_root("policy-sqlite");
    let yaml_before = r#"settings:
  auth:
    enabled: true
    username: admin
    password_hash: x
scripts:
  - id: custom.demo
    name: Custom Demo
    group: 测试服务
    ports: [65512]
    start: echo start
    stop: echo stop
"#;
    fs::write(dir.join("services.yaml"), yaml_before).unwrap();

    let paths = ServerHubPaths::from_root(&dir);
    let state = AppState::new(paths.clone());
    let local_tok = local_client_token(&state.paths);
    let app = build_router(state.clone());

    let resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .method("PUT")
                .uri("/api/services/custom.demo/policy")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"run_policy":"disabled","monitor_paused":true,"pause_minutes":30,"apply_now":false}"#,
                ))
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let policy_body = read_json_body(resp).await;
    assert_eq!(policy_body["run_policy"], json!("disabled"));
    assert_eq!(policy_body["monitor_paused"], json!(true));

    // Verify services.yaml was not modified on disk.
    let yaml_after = fs::read_to_string(dir.join("services.yaml")).unwrap();
    assert_eq!(yaml_after, yaml_before);

    // Verify GET /api/status?force=true reflects the SQLite runtime state.
    let st_resp = app
        .clone()
        .oneshot(with_loopback(
            Request::builder()
                .uri("/api/status?force=true")
                .header("x-serverhub-local-token", &local_tok)
                .header("host", "127.0.0.1:8086")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(st_resp.status(), StatusCode::OK);
    let st_body = read_json_body(st_resp).await;
    let demo_row = st_body["groups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["services"].as_array().unwrap().iter())
        .find(|s| s["id"] == json!("custom.demo"))
        .expect("custom.demo present in status");
    assert_eq!(demo_row["run_policy"], json!("disabled"));
    assert_eq!(demo_row["monitor_paused"], json!(true));

    // Fresh AppState still sees SQLite-backed policy.
    drop(app);
    drop(state);
    let fresh_state = AppState::new(paths);
    let rt = fresh_state
        .store
        .get_service_runtime_state("custom.demo")
        .expect("runtime state persists in SQLite");
    assert_eq!(rt.run_policy.as_deref(), Some("disabled"));
    assert_eq!(rt.monitor_paused, Some(true));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn upgrades_v1_json_metrics_table_to_v2_columnar_losslessly() {
    let dir = temp_root("v1-to-v2");
    let paths = ServerHubPaths::from_root(&dir);
    let now = chrono::Utc::now().timestamp();
    let hour_base = ((now / 3600) * 3600) - 3600;
    let raw_ts = hour_base + 120;

    // Seed a legacy v1 SQLite DB whose `metrics` table stores JSON `payload` TEXT.
    {
        let conn = rusqlite::Connection::open(paths.db_file()).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE metrics (
                 tier TEXT NOT NULL,
                 ts INTEGER NOT NULL,
                 payload TEXT NOT NULL,
                 PRIMARY KEY (tier, ts)
             );
             INSERT INTO schema_meta (key, value) VALUES ('migrated_metrics_raw', '1');
             INSERT INTO schema_meta (key, value) VALUES ('migrated_metrics_5m', '1');
             INSERT INTO schema_meta (key, value) VALUES ('migrated_metrics_1h', '1');",
        )
        .unwrap();
        let raw_payload = json!({
            "t": raw_ts,
            "load1": 2.5,
            "cpu_used_pct": 25.0,
            "mem_used_pct": 60,
            "gpu_util_pct": null,
            "custom_metric": 7.5
        })
        .to_string();
        let m5_payload = json!({
            "t": hour_base,
            "n": 2,
            "load1": 2.0,
            "load1_max": 3.0,
            "cpu_used_pct": 20.0,
            "cpu_used_pct_max": 30.0
        })
        .to_string();
        let m1h_payload = json!({
            "t": hour_base,
            "n": 4,
            "load1": 1.8,
            "load1_max": 4.2
        })
        .to_string();
        conn.execute(
            "INSERT INTO metrics (tier, ts, payload) VALUES (?1, ?2, ?3)",
            rusqlite::params!["raw", raw_ts, raw_payload],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metrics (tier, ts, payload) VALUES (?1, ?2, ?3)",
            rusqlite::params!["5m", hour_base, m5_payload],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metrics (tier, ts, payload) VALUES (?1, ?2, ?3)",
            rusqlite::params!["1h", hour_base, m1h_payload],
        )
        .unwrap();
    }

    let store = StateStore::for_paths(&paths);
    assert_eq!(store.metrics_count(), 1);

    // Inspect schema directly to verify v2 columnar layout + auto_vacuum = INCREMENTAL (2).
    {
        let conn = rusqlite::Connection::open(paths.db_file()).unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(metrics)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .flatten()
            .collect();
        assert!(!cols.iter().any(|c| c == "payload"));
        assert!(cols.iter().any(|c| c == "load1"));
        assert!(cols.iter().any(|c| c == "cpu_used_pct_max"));
        assert!(cols.iter().any(|c| c == "extra"));
        let auto_vacuum: i64 = conn
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .unwrap();
        assert_eq!(auto_vacuum, 2);
    }

    let raw = store.query_metrics("raw", raw_ts - 10, raw_ts + 10);
    assert_eq!(raw.len(), 1);
    assert_eq!(raw[0]["load1"], json!(2.5));
    assert_eq!(raw[0]["mem_used_pct"], json!(60));
    assert_eq!(raw[0]["custom_metric"], json!(7.5));
    assert!(raw[0].get("gpu_util_pct").is_none());

    let latest = store.latest_metric().unwrap();
    assert_eq!(latest["t"], json!(raw_ts));

    // Subsequent insert merges cleanly into migrated 5m & 1h buckets.
    store.insert_metric_raw(
        hour_base + 180,
        &json!({ "t": hour_base + 180, "load1": 5.0, "cpu_used_pct": 50.0 }),
    );
    let r5 = store.query_metrics("5m", hour_base, hour_base + 300);
    assert_eq!(r5.len(), 1);
    assert_eq!(r5[0]["n"], json!(3));
    assert_eq!(r5[0]["load1"], json!(3.0));
    assert_eq!(r5[0]["load1_max"], json!(5.0));

    let r1h = store.query_metrics("1h", hour_base, hour_base + 3600);
    assert_eq!(r1h.len(), 1);
    assert_eq!(r1h[0]["n"], json!(5));
    assert_eq!(r1h[0]["load1_max"], json!(5.0));

    let _ = fs::remove_dir_all(dir);
}
