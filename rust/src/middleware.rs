use crate::error::ApiError;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

const CSP_TTL: Duration = Duration::from_secs(30);
const INDEX_HASH_CAP: u64 = 2 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone)]
struct CspCache {
    static_dir: PathBuf,
    sig: (i64, u64, u64),
    checked_at: Instant,
    header: String,
}

static CSP_CACHE: Mutex<Option<CspCache>> = Mutex::new(None);

fn inline_script_hashes(static_dir: &std::path::Path) -> Vec<String> {
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static SRC_ATTR_RE: OnceLock<Regex> = OnceLock::new();
    let re = SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<script([^>]*)>(.*?)</script>").unwrap());
    let src_re = SRC_ATTR_RE.get_or_init(|| Regex::new(r"(?i)(?:^|\s)src\s*=").unwrap());
    let index_path = static_dir.join("index.html");
    let Ok(meta) = fs::metadata(&index_path) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > INDEX_HASH_CAP {
        return Vec::new();
    }
    let Ok(text) = fs::read_to_string(&index_path) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cap in re.captures_iter(&text) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if src_re.is_match(attrs) {
            continue;
        }
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if body.trim().is_empty() {
            continue;
        }
        let digest = Sha256::digest(body.as_bytes());
        let expr = format!("'sha256-{}'", B64.encode(digest));
        if seen.insert(expr.clone()) {
            out.push(expr);
        }
    }
    out
}

pub fn csp_header_for(static_dir: &PathBuf) -> String {
    let now = Instant::now();
    if let Ok(guard) = CSP_CACHE.lock() {
        if let Some(hit) = &*guard {
            if &hit.static_dir == static_dir && now.duration_since(hit.checked_at) < CSP_TTL {
                return hit.header.clone();
            }
        }
    }
    let index_path = static_dir.join("index.html");
    let sig = fs::metadata(&index_path)
        .map(|m| {
            #[cfg(unix)]
            {
                (m.mtime_nsec(), m.len(), m.ino())
            }
            #[cfg(not(unix))]
            {
                (0, m.len(), 0)
            }
        })
        .unwrap_or((-1, 0, 0));

    if let Ok(mut guard) = CSP_CACHE.lock() {
        if let Some(hit) = &mut *guard {
            if &hit.static_dir == static_dir && hit.sig == sig {
                hit.checked_at = now;
                return hit.header.clone();
            }
        }
    }

    let mut script_parts = vec!["'self'".to_string()];
    script_parts.extend(inline_script_hashes(static_dir));
    let header = format!(
        "default-src 'self'; base-uri 'none'; object-src 'none'; \
         frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; \
         style-src 'self' 'unsafe-inline'; script-src {}; \
         connect-src 'self' ws: wss:",
        script_parts.join(" ")
    );

    if let Ok(mut guard) = CSP_CACHE.lock() {
        *guard = Some(CspCache {
            static_dir: static_dir.clone(),
            sig,
            checked_at: now,
            header: header.clone(),
        });
    }
    header
}

fn valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_method(m: &Method) -> bool {
    matches!(
        *m,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    )
}

fn host_matches_origin(origin: &str, host: &str) -> bool {
    let Some(rest) = origin.split("://").nth(1) else {
        return false;
    };
    let origin_authority = rest.split('/').next().unwrap_or("");
    let strip_default_port = |a: &str| -> String {
        a.to_ascii_lowercase()
    };
    strip_default_port(origin_authority) == strip_default_port(host)
}

pub async fn security_headers_middleware(
    State(state): State<crate::AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let headers = req.headers();
    let rid = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| valid_request_id(s))
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let is_https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false);

    if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if len > MAX_BODY_BYTES {
            let mut resp = ApiError::from_code("request.too_large").into_response();
            attach_headers(resp.headers_mut(), &rid, &path, &method, is_https, &state.paths.static_dir);
            return resp;
        }
    }

    if !is_safe_method(&method) {
        let mut denied = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.eq_ignore_ascii_case("cross-site"))
            .unwrap_or(false);
        if !denied {
            if let (Some(origin), Some(host)) = (
                headers.get("origin").and_then(|v| v.to_str().ok()),
                headers.get("host").and_then(|v| v.to_str().ok()),
            ) {
                if !host_matches_origin(origin, host) {
                    denied = true;
                }
            }
        }
        if denied {
            let mut resp = ApiError::from_code("auth.cross_site_denied").into_response();
            attach_headers(resp.headers_mut(), &rid, &path, &method, is_https, &state.paths.static_dir);
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    if resp.status() == StatusCode::PAYLOAD_TOO_LARGE {
        resp = ApiError::from_code("request.too_large").into_response();
    }
    attach_headers(resp.headers_mut(), &rid, &path, &method, is_https, &state.paths.static_dir);
    resp
}

fn attach_headers(
    h: &mut axum::http::HeaderMap,
    rid: &str,
    path: &str,
    method: &Method,
    is_https: bool,
    static_dir: &PathBuf,
) {
    let set_if_missing = |h: &mut axum::http::HeaderMap, k: &'static str, v: &str| {
        let name = HeaderName::from_static(k);
        if !h.contains_key(&name) {
            if let Ok(hv) = HeaderValue::from_str(v) {
                h.insert(name, hv);
            }
        }
    };

    set_if_missing(h, "x-request-id", rid);
    set_if_missing(h, "x-content-type-options", "nosniff");
    set_if_missing(h, "x-frame-options", "DENY");
    set_if_missing(h, "referrer-policy", "same-origin");
    set_if_missing(h, "cross-origin-opener-policy", "same-origin");
    set_if_missing(h, "cross-origin-resource-policy", "same-origin");
    set_if_missing(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    );
    set_if_missing(h, "content-security-policy", &csp_header_for(static_dir));
    if is_https {
        set_if_missing(
            h,
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        );
    }

    if path.starts_with("/assets/") {
        set_if_missing(h, "cache-control", "public, max-age=31536000, immutable");
    } else if path == "/" || !path.starts_with("/api/") {
        set_if_missing(h, "cache-control", "no-cache");
    } else if path.starts_with("/api/auth") {
        set_if_missing(h, "cache-control", "no-store");
    } else if *method == Method::GET && path.starts_with("/api/") {
        set_if_missing(h, "cache-control", "private, max-age=3");
    }
}
