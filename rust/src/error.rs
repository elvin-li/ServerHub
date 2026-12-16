use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub params: Map<String, Value>,
    pub message: String,
}

impl ApiError {
    pub fn from_code(code: &str) -> Self {
        Self::with_params(code, Map::new())
    }

    pub fn with_params(code: &str, params: Map<String, Value>) -> Self {
        let (status, tmpl) = lookup_code(code);
        let mut msg = tmpl.to_string();
        for (k, v) in &params {
            let placeholder = format!("{{{k}}}");
            let val_s = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            msg = msg.replace(&placeholder, &val_s);
        }
        Self {
            status,
            code: code.to_string(),
            params,
            message: msg,
        }
    }

    pub fn with_detail(code: &str, detail: impl Into<String>) -> Self {
        let mut params = Map::new();
        params.insert("detail".to_string(), Value::String(detail.into()));
        Self::with_params(code, params)
    }

    pub fn with_param(code: &str, key: &str, val: impl Into<Value>) -> Self {
        let mut params = Map::new();
        params.insert(key.to_string(), val.into());
        Self::with_params(code, params)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut detail = Map::new();
        detail.insert("code".to_string(), Value::String(self.code));
        if !self.params.is_empty() {
            detail.insert("params".to_string(), Value::Object(self.params));
        }
        detail.insert("message".to_string(), Value::String(self.message));
        (self.status, Json(json!({ "detail": detail }))).into_response()
    }
}

fn lookup_code(code: &str) -> (StatusCode, &'static str) {
    match code {
        "auth.setup_required" => (StatusCode::UNAUTHORIZED, "administrator password is not set yet"),
        "auth.login_required" => (StatusCode::UNAUTHORIZED, "login required"),
        "request.too_large" => (StatusCode::PAYLOAD_TOO_LARGE, "the request body is too large"),
        "auth.bad_credentials" => (StatusCode::UNAUTHORIZED, "incorrect username or password"),
        "auth.rate_limited" => (StatusCode::TOO_MANY_REQUESTS, "too many attempts, retry in {retry} seconds"),
        "auth.already_setup" => (StatusCode::CONFLICT, "administrator password is already set"),
        "auth.bad_setup_token" => (StatusCode::FORBIDDEN, "invalid first-run setup token"),
        "auth.setup_token_localhost_only" => (
            StatusCode::FORBIDDEN,
            "the setup token is only visible to localhost clients",
        ),
        "auth.cannot_disable" => (StatusCode::BAD_REQUEST, "authentication cannot be disabled"),
        "auth.password_too_short" => (
            StatusCode::BAD_REQUEST,
            "password must be at least {min} characters",
        ),
        "auth.password_reused" => (
            StatusCode::BAD_REQUEST,
            "the new password must differ from the current one",
        ),
        "auth.username_required" => (StatusCode::BAD_REQUEST, "username is required"),
        "auth.admin_required" => (StatusCode::FORBIDDEN, "administrator access is required"),
        "auth.cross_site_denied" => (StatusCode::FORBIDDEN, "cross-site write requests are refused"),
        "auth.bad_origin" => (StatusCode::BAD_REQUEST, "invalid Origin header"),
        "auth.local_token_required" => (
            StatusCode::BAD_REQUEST,
            "localhost clients require a dedicated token",
        ),
        "auth.totp_required" => (
            StatusCode::UNAUTHORIZED,
            "a two-factor code is required to finish signing in",
        ),
        "auth.bad_api_key" => (StatusCode::UNAUTHORIZED, "invalid, revoked or expired API key"),
        "accounts.bad_username" => (
            StatusCode::BAD_REQUEST,
            "usernames are 1-64 letters, digits and . _ @ + - starting with a letter or digit",
        ),
        "container.apple_unavailable" => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Apple container engine is unavailable",
        ),
        "container.bad_container_name" => (StatusCode::BAD_REQUEST, "invalid container name"),
        "container.apple_action_failed" => (StatusCode::CONFLICT, "Apple container operation failed"),
        "container.apple_logs_unavailable" => (
            StatusCode::NOT_FOUND,
            "Apple container logs are unavailable",
        ),
        "services.not_found" => (StatusCode::NOT_FOUND, "service not found: {id}"),
        "services.script_not_found" => (StatusCode::NOT_FOUND, "managed script not found: {id}"),
        "services.bad_action" => (StatusCode::BAD_REQUEST, "unsupported service action: {action}"),
        "services.probe_unavailable" => (
            StatusCode::BAD_GATEWAY,
            "service probe endpoint is unavailable: {detail}",
        ),
        "services.probe_action_failed" => (
            StatusCode::CONFLICT,
            "service probe action failed: {detail}",
        ),
        "services.rule_not_found" => (StatusCode::NOT_FOUND, "group rule not found: {id}"),
        "services.signature_not_found" => (StatusCode::NOT_FOUND, "signature not found: {slug}"),
        "services.self_protected" => (
            StatusCode::CONFLICT,
            "cannot disable ServerHub itself",
        ),
        "services.policy_disabled" => (
            StatusCode::CONFLICT,
            "service is disabled by policy; re-enable it before starting",
        ),
        "maintenance.not_found" => (StatusCode::NOT_FOUND, "maintenance task not found: {id}"),
        "maintenance.busy" => (StatusCode::CONFLICT, "maintenance task is already running"),
        "maintenance.bad_command" => (StatusCode::BAD_REQUEST, "maintenance task command is invalid"),
        "tools.confirm_required" => (StatusCode::BAD_REQUEST, "confirmation is required"),
        "tools.not_a_git_checkout" => (
            StatusCode::BAD_REQUEST,
            "ServerHub is not running from a git checkout",
        ),
        "tools.github_unreachable" => (
            StatusCode::BAD_GATEWAY,
            "could not reach GitHub releases: {error}",
        ),
        "tools.no_update" => (StatusCode::CONFLICT, "ServerHub is already up to date"),
        "tools.dirty_tree" => (
            StatusCode::CONFLICT,
            "local git working tree has uncommitted changes",
        ),
        "tools.brew_busy" => (StatusCode::CONFLICT, "Homebrew is busy or unavailable"),
        "tools.bad_host" => (StatusCode::BAD_REQUEST, "invalid host name or address"),
        "ollama.bad_model" => (StatusCode::BAD_REQUEST, "invalid model identifier"),
        "ollama.pull_busy" => (StatusCode::CONFLICT, "another model download is already running"),
        "ollama.confirm_required" => (StatusCode::BAD_REQUEST, "confirmation is required"),
        "ollama.model_in_use" => (
            StatusCode::CONFLICT,
            "model is currently active and running: {detail}",
        ),
        "ollama.unavailable" => (
            StatusCode::BAD_GATEWAY,
            "local model service is unavailable: {detail}",
        ),
        "upstream.unavailable" => (
            StatusCode::BAD_GATEWAY,
            "legacy backend upstream unavailable: {detail}",
        ),
        _ => (StatusCode::BAD_REQUEST, "request failed: {detail}"),
    }
}
