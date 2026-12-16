use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServicePolicyResponse {
    pub ok: bool,
    pub id: String,
    pub run_policy: String,
    pub monitor_paused: bool,
    pub monitor_paused_until: Option<i64>,
    pub keep_alive: Option<bool>,
    pub run_at_load: Option<bool>,
    pub disabled: Option<bool>,
    pub runtime_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsResponse {
    pub points: Vec<Value>,
    pub latest: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsResponse {
    pub alerts: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditListResponse {
    pub entries: Vec<Value>,
    pub count: usize,
    pub max_limit: usize,
    pub retained_lines: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalHistoryResponse {
    pub entries: Vec<Value>,
    pub count: usize,
}
