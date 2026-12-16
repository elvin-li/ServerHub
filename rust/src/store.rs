use crate::config::ConfigStore;
use crate::paths::ServerHubPaths;
use chrono::Utc;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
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

const TIER_RAW: i64 = 0;
const TIER_5M: i64 = 1;
const TIER_1H: i64 = 2;

const METRIC_FIELDS: [&str; 13] = [
    "cpu_used_pct",
    "disk_pct",
    "disk_used_gb",
    "gpu_util_pct",
    "load1",
    "load5",
    "load15",
    "load_pct",
    "mem_free_pct",
    "mem_used_pct",
    "ncpu",
    "net_rx_bps",
    "net_tx_bps",
];

const METRIC_INT_RAW: [bool; 13] = [
    false, false, false, false, false, false, false, false, true, true, true, true, true,
];

const METRICS_V2_SELECT_COLS: &str = "ts, n, \
    cpu_used_pct, disk_pct, disk_used_gb, gpu_util_pct, load1, load5, load15, load_pct, \
    mem_free_pct, mem_used_pct, ncpu, net_rx_bps, net_tx_bps, \
    cpu_used_pct_max, disk_pct_max, disk_used_gb_max, gpu_util_pct_max, load1_max, load5_max, \
    load15_max, load_pct_max, mem_free_pct_max, mem_used_pct_max, ncpu_max, net_rx_bps_max, \
    net_tx_bps_max, extra";

const METRICS_V2_INSERT_SQL: &str = "INSERT OR REPLACE INTO metrics (tier, ts, n, \
    cpu_used_pct, disk_pct, disk_used_gb, gpu_util_pct, load1, load5, load15, load_pct, \
    mem_free_pct, mem_used_pct, ncpu, net_rx_bps, net_tx_bps, \
    cpu_used_pct_max, disk_pct_max, disk_used_gb_max, gpu_util_pct_max, load1_max, load5_max, \
    load15_max, load_pct_max, mem_free_pct_max, mem_used_pct_max, ncpu_max, net_rx_bps_max, \
    net_tx_bps_max, extra) VALUES \
    (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
     ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30)";

const METRICS_V2_TABLE_BODY: &str = "(
    tier INTEGER NOT NULL,
    ts INTEGER NOT NULL,
    n INTEGER,
    cpu_used_pct REAL,
    disk_pct REAL,
    disk_used_gb REAL,
    gpu_util_pct REAL,
    load1 REAL,
    load5 REAL,
    load15 REAL,
    load_pct REAL,
    mem_free_pct REAL,
    mem_used_pct REAL,
    ncpu REAL,
    net_rx_bps REAL,
    net_tx_bps REAL,
    cpu_used_pct_max REAL,
    disk_pct_max REAL,
    disk_used_gb_max REAL,
    gpu_util_pct_max REAL,
    load1_max REAL,
    load5_max REAL,
    load15_max REAL,
    load_pct_max REAL,
    mem_free_pct_max REAL,
    mem_used_pct_max REAL,
    ncpu_max REAL,
    net_rx_bps_max REAL,
    net_tx_bps_max REAL,
    extra TEXT,
    PRIMARY KEY (tier, ts)
) WITHOUT ROWID";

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
             PRAGMA cache_size = -2000;
             PRAGMA foreign_keys = ON;",
        ) {
            tracing::warn!("sqlite pragma setup failed: {e}");
        }

        let page_count: i64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap_or(0);
        let table_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if page_count == 0 && table_count == 0 {
            let _ = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;");
        }

        if let Err(e) = conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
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

        let mut conn = conn;
        Self::ensure_metrics_v2_schema(&mut conn);

        let store = Self {
            db_path,
            conn: Mutex::new(conn),
            insert_counter: AtomicU64::new(0),
        };
        store.migrate_legacy_files_if_needed(paths);
        store
    }

    fn ensure_metrics_v2_schema(conn: &mut Connection) {
        let mut cols = Vec::new();
        if let Ok(mut stmt) = conn.prepare("PRAGMA table_info(metrics)") {
            if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) {
                cols.extend(rows.flatten());
            }
        }

        if cols.is_empty() {
            let sql = format!(
                "CREATE TABLE IF NOT EXISTS metrics {METRICS_V2_TABLE_BODY};
                 INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('metrics_schema_version', '2');"
            );
            if let Err(e) = conn.execute_batch(&sql) {
                tracing::warn!("sqlite metrics v2 creation failed: {e}");
            }
            return;
        }

        if cols.iter().any(|c| c == "payload") {
            let migrated = (|| -> rusqlite::Result<()> {
                let tx = conn.unchecked_transaction()?;
                tx.execute_batch(&format!("CREATE TABLE metrics_v2 {METRICS_V2_TABLE_BODY};"))?;
                {
                    let mut read_stmt = tx.prepare("SELECT tier, ts, payload FROM metrics")?;
                    let insert_v2_sql = METRICS_V2_INSERT_SQL.replacen(
                        "INSERT OR REPLACE INTO metrics",
                        "INSERT OR REPLACE INTO metrics_v2",
                        1,
                    );
                    let mut ins_stmt = tx.prepare(&insert_v2_sql)?;
                    let mut rows = read_stmt.query([])?;
                    while let Some(r) = rows.next()? {
                        let tier_str: String = r.get(0)?;
                        let ts: i64 = r.get(1)?;
                        let payload: String = r.get(2)?;
                        let Some(tier_code) = tier_to_code(&tier_str) else {
                            continue;
                        };
                        let Ok(val) = serde_json::from_str::<Value>(&payload) else {
                            continue;
                        };
                        let mrow = MetricRow::from_json(ts, &val);
                        ins_stmt.execute(params_from_iter(mrow.sql_params(tier_code)))?;
                    }
                }
                tx.execute_batch(
                    "DROP TABLE metrics;
                     ALTER TABLE metrics_v2 RENAME TO metrics;
                     INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('metrics_schema_version', '2');",
                )?;
                tx.commit()?;
                Ok(())
            })();
            match migrated {
                Ok(()) => {
                    if let Err(e) = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;") {
                        tracing::warn!("sqlite post-v2 vacuum failed: {e}");
                    }
                }
                Err(e) => {
                    tracing::warn!("sqlite metrics v1->v2 migration failed: {e}");
                }
            }
            return;
        }

        let auto_vacuum: i64 = conn
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .unwrap_or(0);
        if auto_vacuum != 2 {
            let _ = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;");
        }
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
        let Some(tier_code) = tier_to_code(tier) else {
            return;
        };
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        let insert_ignore_sql = METRICS_V2_INSERT_SQL.replacen(
            "INSERT OR REPLACE INTO metrics",
            "INSERT OR IGNORE INTO metrics",
            1,
        );
        if path.is_file() {
            if let Ok(file) = File::open(path) {
                if let Ok(mut stmt) = tx.prepare(&insert_ignore_sql) {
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
                        let row = MetricRow::from_json(ts, &val);
                        let _ = stmt.execute(params_from_iter(row.sql_params(tier_code)));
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
        let raw_row = MetricRow::from_json(ts, sample);
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(tx) = conn.unchecked_transaction() else {
            return;
        };
        if tx
            .execute(
                METRICS_V2_INSERT_SQL,
                params_from_iter(raw_row.sql_params(TIER_RAW)),
            )
            .is_err()
        {
            return;
        }

        let select_bucket_sql = format!(
            "SELECT {METRICS_V2_SELECT_COLS} FROM metrics WHERE tier = ?1 AND ts = ?2"
        );
        for (tier_code, bucket_sec) in [(TIER_5M, 300_i64), (TIER_1H, 3600_i64)] {
            let bucket_ts = ts - ts.rem_euclid(bucket_sec);
            let existing = tx
                .query_row(
                    &select_bucket_sql,
                    params![tier_code, bucket_ts],
                    MetricRow::from_sql_row,
                )
                .optional()
                .ok()
                .flatten();
            let updated = merge_metric_row(existing, bucket_ts, &raw_row);
            let _ = tx.execute(
                METRICS_V2_INSERT_SQL,
                params_from_iter(updated.sql_params(tier_code)),
            );
        }

        let prune_tick = self
            .insert_counter
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(60);
        if prune_tick {
            let _ = tx.execute(
                "DELETE FROM metrics WHERE tier = ?1 AND ts < ?2",
                params![TIER_RAW, ts - RAW_METRICS_RETENTION_SECS],
            );
            let _ = tx.execute(
                "DELETE FROM metrics WHERE tier = ?1 AND ts < ?2",
                params![TIER_5M, ts - FIVE_MIN_METRICS_RETENTION_SECS],
            );
            let _ = tx.execute(
                "DELETE FROM metrics WHERE tier = ?1 AND ts < ?2",
                params![TIER_1H, ts - ONE_HOUR_METRICS_RETENTION_SECS],
            );
        }

        if tx.commit().is_ok() && prune_tick {
            let _ = conn.execute_batch("PRAGMA incremental_vacuum(64);");
        }
    }

    pub fn query_metrics(&self, tier: &str, start: i64, end: i64) -> Vec<Value> {
        let Some(tier_code) = tier_to_code(tier) else {
            return Vec::new();
        };
        let is_raw = tier_code == TIER_RAW;
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = format!(
            "SELECT {METRICS_V2_SELECT_COLS} FROM metrics \
             WHERE tier = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts ASC"
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![tier_code, start, end], MetricRow::from_sql_row)
        else {
            return Vec::new();
        };
        rows.flatten().map(|r| r.to_json(is_raw)).collect()
    }

    pub fn latest_metric(&self) -> Option<Value> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let sql = format!(
            "SELECT {METRICS_V2_SELECT_COLS} FROM metrics WHERE tier = ?1 ORDER BY ts DESC LIMIT 1"
        );
        for tier_code in [TIER_RAW, TIER_5M, TIER_1H] {
            let row = conn
                .query_row(&sql, [tier_code], MetricRow::from_sql_row)
                .optional()
                .ok()
                .flatten();
            if let Some(m) = row {
                return Some(m.to_json(tier_code == TIER_RAW));
            }
        }
        None
    }

    pub fn metrics_count(&self) -> usize {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.query_row(
            "SELECT COUNT(*) FROM metrics WHERE tier = ?1",
            [TIER_RAW],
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

fn tier_to_code(tier: &str) -> Option<i64> {
    match tier {
        "raw" => Some(TIER_RAW),
        "5m" => Some(TIER_5M),
        "1h" => Some(TIER_1H),
        _ => None,
    }
}

fn metric_field_index(name: &str) -> Option<usize> {
    METRIC_FIELDS.iter().position(|&f| f == name)
}

#[derive(Clone, Debug, Default)]
struct MetricRow {
    ts: i64,
    n: Option<i64>,
    vals: [Option<f64>; 13],
    maxs: [Option<f64>; 13],
    extra: Option<Map<String, Value>>,
}

impl MetricRow {
    fn from_json(ts: i64, sample: &Value) -> Self {
        let mut row = Self {
            ts,
            ..Default::default()
        };
        let Some(obj) = sample.as_object() else {
            return row;
        };
        row.n = obj
            .get("n")
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
        let mut extra = Map::new();
        for (k, v) in obj {
            if k == "t" || k == "n" {
                continue;
            }
            if let Some(idx) = metric_field_index(k) {
                row.vals[idx] = v.as_f64();
            } else if let Some(base) = k.strip_suffix("_max") {
                if let Some(idx) = metric_field_index(base) {
                    row.maxs[idx] = v.as_f64();
                    continue;
                }
                if !v.is_null() {
                    extra.insert(k.clone(), v.clone());
                }
            } else if !v.is_null() {
                extra.insert(k.clone(), v.clone());
            }
        }
        if !extra.is_empty() {
            row.extra = Some(extra);
        }
        row
    }

    fn from_sql_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let mut row = Self {
            ts: r.get(0)?,
            n: r.get(1)?,
            ..Default::default()
        };
        for i in 0..METRIC_FIELDS.len() {
            row.vals[i] = r.get(2 + i)?;
            row.maxs[i] = r.get(15 + i)?;
        }
        let extra_raw: Option<String> = r.get(28)?;
        if let Some(raw) = extra_raw {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
                if !map.is_empty() {
                    row.extra = Some(map);
                }
            }
        }
        Ok(row)
    }

    fn sql_params(&self, tier_code: i64) -> Vec<SqlValue> {
        let mut out = Vec::with_capacity(30);
        out.push(SqlValue::Integer(tier_code));
        out.push(SqlValue::Integer(self.ts));
        out.push(match self.n {
            Some(n) => SqlValue::Integer(n),
            None => SqlValue::Null,
        });
        for v in self.vals {
            out.push(match v {
                Some(x) => SqlValue::Real(x),
                None => SqlValue::Null,
            });
        }
        for m in self.maxs {
            out.push(match m {
                Some(x) => SqlValue::Real(x),
                None => SqlValue::Null,
            });
        }
        let extra_sql = self
            .extra
            .as_ref()
            .filter(|m| !m.is_empty())
            .and_then(|m| serde_json::to_string(m).ok());
        out.push(match extra_sql {
            Some(s) => SqlValue::Text(s),
            None => SqlValue::Null,
        });
        out
    }

    fn to_json(&self, is_raw: bool) -> Value {
        let mut out = Map::new();
        out.insert("t".to_string(), json!(self.ts));
        if !is_raw {
            if let Some(n) = self.n {
                out.insert("n".to_string(), json!(n));
            }
        }
        for i in 0..METRIC_FIELDS.len() {
            let key = METRIC_FIELDS[i];
            if let Some(v) = self.vals[i] {
                let val_json = if is_raw
                    && METRIC_INT_RAW[i]
                    && v.is_finite()
                    && v.fract() == 0.0
                    && v >= (i64::MIN as f64)
                    && v <= (i64::MAX as f64)
                {
                    json!(v as i64)
                } else {
                    json!(v)
                };
                out.insert(key.to_string(), val_json);
            }
            if !is_raw {
                if let Some(m) = self.maxs[i] {
                    out.insert(format!("{key}_max"), json!(m));
                }
            }
        }
        if let Some(ref extra) = self.extra {
            for (k, v) in extra {
                out.insert(k.clone(), v.clone());
            }
        }
        Value::Object(out)
    }
}

fn merge_metric_row(existing: Option<MetricRow>, bucket_ts: i64, sample: &MetricRow) -> MetricRow {
    let prev_n = existing.as_ref().and_then(|r| r.n).unwrap_or(0).max(0);
    let new_n = prev_n + 1;
    let mut out = MetricRow {
        ts: bucket_ts,
        n: Some(new_n),
        ..Default::default()
    };

    for i in 0..METRIC_FIELDS.len() {
        let prev_val = existing.as_ref().and_then(|r| r.vals[i]);
        let prev_max = existing.as_ref().and_then(|r| r.maxs[i]);
        if let Some(val) = sample.vals[i] {
            let avg = if let Some(pa) = prev_val.filter(|_| prev_n > 0) {
                round_2((pa * (prev_n as f64) + val) / (new_n as f64))
            } else {
                round_2(val)
            };
            let max = round_2(prev_max.map(|pm| pm.max(val)).unwrap_or(val));
            out.vals[i] = Some(avg);
            out.maxs[i] = Some(max);
        } else {
            out.vals[i] = prev_val;
            out.maxs[i] = prev_max;
        }
    }

    let mut extra = existing
        .as_ref()
        .and_then(|r| r.extra.clone())
        .unwrap_or_default();
    if let Some(ref sample_extra) = sample.extra {
        for (k, v) in sample_extra {
            let Some(val) = v.as_f64() else {
                continue;
            };
            let prev_avg = existing
                .as_ref()
                .and_then(|r| r.extra.as_ref())
                .and_then(|m| m.get(k))
                .and_then(|x| x.as_f64());
            let new_avg = if let Some(pa) = prev_avg.filter(|_| prev_n > 0) {
                round_2((pa * (prev_n as f64) + val) / (new_n as f64))
            } else {
                round_2(val)
            };
            let max_key = format!("{k}_max");
            let prev_max = existing
                .as_ref()
                .and_then(|r| r.extra.as_ref())
                .and_then(|m| m.get(&max_key))
                .and_then(|x| x.as_f64());
            let new_max = round_2(prev_max.map(|pm| pm.max(val)).unwrap_or(val));
            extra.insert(k.clone(), json!(new_avg));
            extra.insert(max_key, json!(new_max));
        }
    }
    if !extra.is_empty() {
        out.extra = Some(extra);
    }
    out
}
