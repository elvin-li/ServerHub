use crate::config::ConfigStore;
use crate::paths::ServerHubPaths;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

const MAX_ALERTS_ROWS: i64 = 5_000;
const MAX_AUTH_AUDIT_ROWS: i64 = 5_000;
const MAX_TERMINAL_AUDIT_ROWS: i64 = 2_000;
const RAW_METRICS_RETENTION_SECS: i64 = 172_800; // 48h
const FIVE_MIN_METRICS_RETENTION_SECS: i64 = 30 * 86_400; // 30d
const ONE_HOUR_METRICS_RETENTION_SECS: i64 = 365 * 86_400; // 365d

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceRuntimeState {
    pub run_policy: Option<String>,
    pub monitor_paused: Option<bool>,
    pub monitor_paused_until: Option<i64>,
    pub monitor_note: Option<String>,
}

impl ServiceRuntimeState {
    pub fn is_empty(&self) -> bool {
        self.run_policy.is_none()
            && self.monitor_paused != Some(true)
            && self.monitor_paused_until.is_none()
            && self
                .monitor_note
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
    }
}

pub struct StateStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    insert_counter: AtomicU64,
}

static STORE_CACHE: OnceLock<Mutex<HashMap<PathBuf, Weak<StateStore>>>> = OnceLock::new();

impl StateStore {
    pub fn for_paths(paths: &ServerHubPaths) -> Arc<Self> {
        let db_path = paths.db_file();
        let cache = STORE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        {
            let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = map.get(&db_path).and_then(|w| w.upgrade()) {
                return existing;
            }
            let created = Arc::new(Self::open_and_init(paths, db_path.clone()));
            map.insert(db_path, Arc::downgrade(&created));
            created
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn open_and_init(paths: &ServerHubPaths, db_path: PathBuf) -> Self {
        let _ = paths.ensure_state_dirs();
        let conn = Connection::open(&db_path).unwrap_or_else(|e| {
            tracing::warn!("failed to open SQLite store {}: {e}; using in-memory fallback", db_path.display());
            Connection::open_in_memory().expect("in-memory sqlite")
        });

        #[cfg(unix)]
        if db_path.exists() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
        }

        if let Err(e) = conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;",
        ) {
            tracing::warn!("sqlite pragma setup failed: {e}");
        }

        if let Err(e) = conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS metrics (
                tier TEXT NOT NULL,
                ts INTEGER NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (tier, ts)
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC, id DESC);
            CREATE TABLE IF NOT EXISTS alert_state (
                service_id TEXT PRIMARY KEY,
                state_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                event TEXT NOT NULL,
                username TEXT NOT NULL,
                client TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS terminal_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS service_runtime_state (
                service_id TEXT PRIMARY KEY,
                run_policy TEXT,
                monitor_paused INTEGER,
                monitor_paused_until INTEGER,
                monitor_note TEXT,
                updated_at INTEGER NOT NULL
            );",
        ) {
            tracing::warn!("sqlite schema creation failed: {e}");
        }

        let store = Self {
            db_path,
            conn: Mutex::new(conn),
            insert_counter: AtomicU64::new(0),
        };
        store.migrate_legacy_files_if_needed(paths);
        store
    }

    fn meta_done(conn: &Connection, key: &str) -> bool {
        conn.query_row(
            "SELECT value FROM schema_meta WHERE key = ?1",
            [key],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .as_deref()
            == Some("1")
    }

    fn mark_meta_done(tx: &rusqlite::Transaction<'_>, key: &str) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?1, '1')",
            [key],
        )?;
        Ok(())
    }

    fn migrate_legacy_files_if_needed(&self, paths: &ServerHubPaths) {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Self::migrate_metrics_tier(&mut conn, "migrated_metrics_raw", "raw", &paths.metrics_file());
        Self::migrate_metrics_tier(&mut conn, "migrated_metrics_5m", "5m", &paths.metrics_5m_file());
        Self::migrate_metrics_tier(&mut conn, "migrated_metrics_1h", "1h", &paths.metrics_1h_file());
        Self::migrate_alerts_file(&mut conn, &paths.alerts_file());
        Self::migrate_alert_state_file(&mut conn, &paths.alert_state_file());
        Self::migrate_auth_audit_file(&mut conn, &paths.audit_log_file());
        Self::migrate_terminal_audit_file(&mut conn, &paths.terminal_audit_file());
    }

    fn migrate_metrics_tier(conn: &mut Connection, meta_key: &str, tier: &str, path: &Path) {
        if Self::meta_done(conn, meta_key) {
            return;
        }
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if path.is_file() {
            if let Ok(file) = File::open(path) {
                if let Ok(mut stmt) = tx.prepare(
                    "INSERT OR IGNORE INTO metrics (tier, ts, payload) VALUES (?1, ?2, ?3)",
                ) {
                    let reader = BufReader::new(file);
                    for line in reader.lines().map_while(Result::ok) {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                            continue;
                        };
                        let Some(ts) = extract_i64_field(&val, "t") else {
                            continue;
                        };
                        let payload = serde_json::to_string(&val).unwrap_or_else(|_| trimmed.to_string());
                        let _ = stmt.execute(params![tier, ts, payload]);
                    }
                }
            }
        }
        if Self::mark_meta_done(&tx, meta_key).is_ok() {
            let _ = tx.commit();
        }
    }

    fn migrate_alerts_file(conn: &mut Connection, path: &Path) {
        if Self::meta_done(conn, "migrated_alerts") {
            return;
        }
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if path.is_file() {
            if let Ok(file) = File::open(path) {
                if let Ok(mut stmt) = tx.prepare("INSERT INTO alerts (ts, payload) VALUES (?1, ?2)") {
                    let reader = BufReader::new(file);
                    for line in reader.lines().map_while(Result::ok) {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                            continue;
                        };
                        let ts = extract_i64_field(&val, "t").unwrap_or(0);
                        let payload = serde_json::to_string(&val).unwrap_or_else(|_| trimmed.to_string());
                        let _ = stmt.execute(params![ts, payload]);
                    }
                }
            }
        }
        if Self::mark_meta_done(&tx, "migrated_alerts").is_ok() {
            let _ = tx.commit();
        }
    }

    fn migrate_alert_state_file(conn: &mut Connection, path: &Path) {
        if Self::meta_done(conn, "migrated_alert_state") {
            return;
        }
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(path) {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
                    let now = Utc::now().timestamp();
                    if let Ok(mut stmt) = tx.prepare(
                        "INSERT OR IGNORE INTO alert_state (service_id, state_json, updated_at) VALUES (?1, ?2, ?3)",
                    ) {
                        for (sid, st) in map {
                            if let Ok(serialized) = serde_json::to_string(&st) {
                                let _ = stmt.execute(params![sid, serialized, now]);
                            }
                        }
                    }
                }
            }
        }
        if Self::mark_meta_done(&tx, "migrated_alert_state").is_ok() {
            let _ = tx.commit();
        }
    }

    fn migrate_auth_audit_file(conn: &mut Connection, path: &Path) {
        if Self::meta_done(conn, "migrated_auth_audit") {
            return;
        }
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if path.is_file() {
            if let Ok(file) = File::open(path) {
                if let Ok(mut stmt) = tx.prepare(
                    "INSERT INTO auth_audit (ts, event, username, client, payload) VALUES (?1, ?2, ?3, ?4, ?5)",
                ) {
                    let reader = BufReader::new(file);
                    for line in reader.lines().map_while(Result::ok) {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                            continue;
                        };
                        let ts = val.get("ts").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let event = val.get("event").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let username = val.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let client = val.get("client").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let payload = serde_json::to_string(&val).unwrap_or_else(|_| trimmed.to_string());
                        let _ = stmt.execute(params![ts, event, username, client, payload]);
                    }
                }
            }
        }
        if Self::mark_meta_done(&tx, "migrated_auth_audit").is_ok() {
            let _ = tx.commit();
        }
    }

    fn migrate_terminal_audit_file(conn: &mut Connection, path: &Path) {
        if Self::meta_done(conn, "migrated_terminal_audit") {
            return;
        }
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if path.is_file() {
            if let Ok(file) = File::open(path) {
                if let Ok(mut stmt) = tx.prepare("INSERT INTO terminal_audit (ts, payload) VALUES (?1, ?2)") {
                    let reader = BufReader::new(file);
                    for line in reader.lines().map_while(Result::ok) {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                            continue;
                        };
                        let ts = extract_i64_field(&val, "ts")
                            .or_else(|| extract_i64_field(&val, "t"))
                            .unwrap_or(0);
                        let payload = serde_json::to_string(&val).unwrap_or_else(|_| trimmed.to_string());
                        let _ = stmt.execute(params![ts, payload]);
                    }
                }
            }
        }
        if Self::mark_meta_done(&tx, "migrated_terminal_audit").is_ok() {
            let _ = tx.commit();
        }
    }

    // ── Metrics ───────────────────────────────────────────────────────────────

    pub fn insert_metric_raw(&self, ts: i64, sample: &Value) {
        let Ok(raw_json) = serde_json::to_string(sample) else {
            return;
        };
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if tx
            .execute(
                "INSERT OR REPLACE INTO metrics (tier, ts, payload) VALUES ('raw', ?1, ?2)",
                params![ts, raw_json],
            )
            .is_err()
        {
            return;
        }

        if let Some(sample_obj) = sample.as_object() {
            for (tier, bucket_sec) in [("5m", 300_i64), ("1h", 3600_i64)] {
                let bucket_ts = ts - ts.rem_euclid(bucket_sec);
                let existing: Option<String> = tx
                    .query_row(
                        "SELECT payload FROM metrics WHERE tier = ?1 AND ts = ?2",
                        params![tier, bucket_ts],
                        |r| r.get(0),
                    )
                    .optional()
                    .ok()
                    .flatten();
                let updated = merge_metric_bucket(existing.as_deref(), bucket_ts, sample_obj);
                if let Ok(bucket_json) = serde_json::to_string(&updated) {
                    let _ = tx.execute(
                        "INSERT OR REPLACE INTO metrics (tier, ts, payload) VALUES (?1, ?2, ?3)",
                        params![tier, bucket_ts, bucket_json],
                    );
                }
            }
        }

        if self
            .insert_counter
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(60)
        {
            let _ = tx.execute(
                "DELETE FROM metrics WHERE tier = 'raw' AND ts < ?1",
                params![ts - RAW_METRICS_RETENTION_SECS],
            );
            let _ = tx.execute(
                "DELETE FROM metrics WHERE tier = '5m' AND ts < ?1",
                params![ts - FIVE_MIN_METRICS_RETENTION_SECS],
            );
            let _ = tx.execute(
                "DELETE FROM metrics WHERE tier = '1h' AND ts < ?1",
                params![ts - ONE_HOUR_METRICS_RETENTION_SECS],
            );
        }

        let _ = tx.commit();
    }

    pub fn query_metrics(&self, tier: &str, start: i64, end: i64) -> Vec<Value> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT payload FROM metrics WHERE tier = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![tier, start, end], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten()
            .filter_map(|raw| serde_json::from_str::<Value>(&raw).ok())
            .collect()
    }

    pub fn latest_metric(&self) -> Option<Value> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        for tier in ["raw", "5m", "1h"] {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT payload FROM metrics WHERE tier = ?1 ORDER BY ts DESC LIMIT 1",
                    [tier],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if let Some(val) = raw.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
                return Some(val);
            }
        }
        None
    }

    pub fn metrics_count(&self) -> usize {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT COUNT(*) FROM metrics WHERE tier = 'raw'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .ok()
        .map(|n| n.max(0) as usize)
        .unwrap_or(0)
    }

    // ── Alerts & Alert State ──────────────────────────────────────────────────

    pub fn append_alert(&self, row: &Value) {
        let Ok(payload) = serde_json::to_string(row) else {
            return;
        };
        let ts = extract_i64_field(row, "t").unwrap_or_else(|| Utc::now().timestamp());
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if tx
            .execute(
                "INSERT INTO alerts (ts, payload) VALUES (?1, ?2)",
                params![ts, payload],
            )
            .is_ok()
        {
            let _ = tx.execute(
                "DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY id DESC LIMIT ?1)",
                params![MAX_ALERTS_ROWS],
            );
            let _ = tx.commit();
        }
    }

    pub fn list_alerts(&self, limit: usize) -> Vec<Value> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT payload FROM alerts ORDER BY ts DESC, id DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([limit as i64], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten()
            .filter_map(|raw| serde_json::from_str::<Value>(&raw).ok())
            .collect()
    }

    pub fn load_alert_state(&self) -> Map<String, Value> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare("SELECT service_id, state_json FROM alert_state") else {
            return Map::new();
        };
        let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) else {
            return Map::new();
        };
        let mut out = Map::new();
        for row in rows.flatten() {
            if let Ok(val) = serde_json::from_str::<Value>(&row.1) {
                out.insert(row.0, val);
            }
        }
        out
    }

    pub fn save_alert_state(&self, state: &Map<String, Value>) {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if tx.execute("DELETE FROM alert_state", []).is_err() {
            return;
        }
        let now = Utc::now().timestamp();
        if let Ok(mut stmt) = tx.prepare(
            "INSERT INTO alert_state (service_id, state_json, updated_at) VALUES (?1, ?2, ?3)",
        ) {
            for (sid, val) in state {
                if let Ok(serialized) = serde_json::to_string(val) {
                    let _ = stmt.execute(params![sid, serialized, now]);
                }
            }
        }
        let _ = tx.commit();
    }

    // ── Auth & Terminal Audit ─────────────────────────────────────────────────

    pub fn record_auth_audit(
        &self,
        ts: &str,
        event: &str,
        username: &str,
        client: &str,
        row: &Value,
    ) {
        let Ok(payload) = serde_json::to_string(row) else {
            return;
        };
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if tx
            .execute(
                "INSERT INTO auth_audit (ts, event, username, client, payload) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![ts, event, username, client, payload],
            )
            .is_ok()
        {
            let _ = tx.execute(
                "DELETE FROM auth_audit WHERE id NOT IN (SELECT id FROM auth_audit ORDER BY id DESC LIMIT ?1)",
                params![MAX_AUTH_AUDIT_ROWS],
            );
            let _ = tx.commit();
        }
    }

    pub fn list_auth_audit(&self, limit: usize) -> Vec<Value> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT payload FROM auth_audit ORDER BY id DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([limit as i64], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten()
            .filter_map(|raw| serde_json::from_str::<Value>(&raw).ok())
            .collect()
    }

    pub fn record_terminal_audit(&self, row: &Value) {
        let Ok(payload) = serde_json::to_string(row) else {
            return;
        };
        let ts = extract_i64_field(row, "ts")
            .or_else(|| extract_i64_field(row, "t"))
            .unwrap_or_else(|| Utc::now().timestamp());
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if tx
            .execute(
                "INSERT INTO terminal_audit (ts, payload) VALUES (?1, ?2)",
                params![ts, payload],
            )
            .is_ok()
        {
            let _ = tx.execute(
                "DELETE FROM terminal_audit WHERE id NOT IN (SELECT id FROM terminal_audit ORDER BY id DESC LIMIT ?1)",
                params![MAX_TERMINAL_AUDIT_ROWS],
            );
            let _ = tx.commit();
        }
    }

    pub fn list_terminal_audit(&self, limit: usize) -> Vec<Value> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT payload FROM terminal_audit ORDER BY id DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([limit as i64], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten()
            .filter_map(|raw| serde_json::from_str::<Value>(&raw).ok())
            .collect()
    }

    // ── Service Runtime State ─────────────────────────────────────────────────

    pub fn migrate_service_policies_from_config(&self, config: &ConfigStore) {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if Self::meta_done(&conn, "migrated_service_policies") {
            return;
        }
        let overrides = config.overrides_map();
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        let now = Utc::now().timestamp();
        if let Ok(mut stmt) = tx.prepare(
            "INSERT OR IGNORE INTO service_runtime_state
             (service_id, run_policy, monitor_paused, monitor_paused_until, monitor_note, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        ) {
            for (sid, raw_val) in overrides {
                let Some(obj) = raw_val.as_object() else {
                    continue;
                };
                let run_policy = obj
                    .get("run_policy")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let monitor_paused = obj.get("monitor_paused").and_then(|v| v.as_bool());
                let monitor_paused_until = obj.get("monitor_paused_until").and_then(|v| v.as_i64());
                let monitor_note = obj
                    .get("monitor_note")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if run_policy.is_none()
                    && monitor_paused.is_none()
                    && monitor_paused_until.is_none()
                    && monitor_note.is_none()
                {
                    continue;
                }
                let paused_int = monitor_paused.map(|b| if b { 1_i64 } else { 0_i64 });
                let _ = stmt.execute(params![
                    sid,
                    run_policy,
                    paused_int,
                    monitor_paused_until,
                    monitor_note,
                    now
                ]);
            }
        }
        if Self::mark_meta_done(&tx, "migrated_service_policies").is_ok() {
            let _ = tx.commit();
        }
    }

    pub fn get_service_runtime_state(&self, service_id: &str) -> Option<ServiceRuntimeState> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT run_policy, monitor_paused, monitor_paused_until, monitor_note
             FROM service_runtime_state WHERE service_id = ?1",
            [service_id],
            |r| {
                let paused_int: Option<i64> = r.get(1)?;
                Ok(ServiceRuntimeState {
                    run_policy: r.get(0)?,
                    monitor_paused: paused_int.map(|v| v != 0),
                    monitor_paused_until: r.get(2)?,
                    monitor_note: r.get(3)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn all_service_runtime_states(&self) -> HashMap<String, ServiceRuntimeState> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT service_id, run_policy, monitor_paused, monitor_paused_until, monitor_note
             FROM service_runtime_state",
        ) else {
            return HashMap::new();
        };
        let Ok(rows) = stmt.query_map([], |r| {
            let sid: String = r.get(0)?;
            let paused_int: Option<i64> = r.get(2)?;
            Ok((
                sid,
                ServiceRuntimeState {
                    run_policy: r.get(1)?,
                    monitor_paused: paused_int.map(|v| v != 0),
                    monitor_paused_until: r.get(3)?,
                    monitor_note: r.get(4)?,
                },
            ))
        }) else {
            return HashMap::new();
        };
        rows.flatten().collect()
    }

    pub fn upsert_service_runtime_state(&self, service_id: &str, st: &ServiceRuntimeState) {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if st.is_empty() && st.monitor_paused != Some(false) {
            let _ = conn.execute(
                "DELETE FROM service_runtime_state WHERE service_id = ?1",
                [service_id],
            );
            return;
        }
        let paused_int = st.monitor_paused.map(|b| if b { 1_i64 } else { 0_i64 });
        let now = Utc::now().timestamp();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO service_runtime_state
             (service_id, run_policy, monitor_paused, monitor_paused_until, monitor_note, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                service_id,
                st.run_policy,
                paused_int,
                st.monitor_paused_until,
                st.monitor_note,
                now
            ],
        );
    }

    pub fn delete_service_runtime_state(&self, service_id: &str) {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let _ = conn.execute(
            "DELETE FROM service_runtime_state WHERE service_id = ?1",
            [service_id],
        );
    }
}

fn extract_i64_field(val: &Value, key: &str) -> Option<i64> {
    let field = val.get(key)?;
    field.as_i64().or_else(|| field.as_f64().map(|f| f as i64))
}

fn round_2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn merge_metric_bucket(existing_json: Option<&str>, bucket_ts: i64, sample: &Map<String, Value>) -> Value {
    let prev_obj = existing_json
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned());

    let mut out = Map::new();
    out.insert("t".to_string(), json!(bucket_ts));

    let prev_n = prev_obj
        .as_ref()
        .and_then(|m| m.get("n"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let new_n = prev_n + 1;
    out.insert("n".to_string(), json!(new_n));

    if let Some(ref prev) = prev_obj {
        for (k, v) in prev {
            if k != "t" && k != "n" {
                out.insert(k.clone(), v.clone());
            }
        }
    }

    for (k, v) in sample {
        if k == "t" || k == "n" {
            continue;
        }
        let Some(val) = v.as_f64() else {
            continue;
        };
        let prev_avg = prev_obj
            .as_ref()
            .and_then(|m| m.get(k))
            .and_then(|x| x.as_f64());
        let new_avg = if let Some(pa) = prev_avg.filter(|_| prev_n > 0) {
            round_2((pa * (prev_n as f64) + val) / (new_n as f64))
        } else {
            round_2(val)
        };

        let max_key = format!("{k}_max");
        let prev_max = prev_obj
            .as_ref()
            .and_then(|m| m.get(&max_key))
            .and_then(|x| x.as_f64());
        let new_max = round_2(prev_max.map(|pm| pm.max(val)).unwrap_or(val));

        out.insert(k.clone(), json!(new_avg));
        out.insert(max_key, json!(new_max));
    }

    Value::Object(out)
}
