use crate::error::ApiError;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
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

fn has_src_attr(attrs: &str) -> bool {
    let lower = attrs.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("src") {
        let idx = pos + rel;
        let boundary_before = idx == 0 || bytes[idx - 1].is_ascii_whitespace();
        if boundary_before {
            let mut after = idx + 3;
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if after < bytes.len() && bytes[after] == b'=' {
                return true;
            }
        }
        pos = idx + 1;
    }
    false
}

fn extract_inline_scripts(text: &str) -> Vec<&str> {
    let lower = text.to_ascii_lowercase();
    if lower.len() != text.len() {
        // Fallback safety in case non-ASCII char changes byte length under case folding
        // (to_ascii_lowercase preserves byte lengths 1:1 on UTF-8, so this never triggers).
        return Vec::new();
    }
    let bytes = lower.as_bytes();
    let mut bodies = Vec::new();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<script") {
        let tag_start = pos + rel;
        let after_kw = tag_start + "<script".len();
        if after_kw < bytes.len() && !(bytes[after_kw] == b'>' || bytes[after_kw].is_ascii_whitespace()) {
            pos = after_kw;
            continue;
        }
        let Some(gt_rel) = lower[after_kw..].find('>') else {
            break;
        };
        let gt = after_kw + gt_rel;
        let attrs = &text[after_kw..gt];
        let body_start = gt + 1;
        let Some(close_rel) = lower[body_start..].find("</script>") else {
            break;
        };
        let close = body_start + close_rel;
        if !has_src_attr(attrs) {
            let body = &text[body_start..close];
            if !body.trim().is_empty() {
                bodies.push(body);
            }
        }
        pos = close + "</script>".len();
    }
    bodies
}

fn inline_script_hashes(static_dir: &std::path::Path) -> Vec<String> {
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
    for body in extract_inline_scripts(&text) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_script_scanner_ignores_external_src_and_preserves_inline() {
        let html = r#"
<script type="module" src="/assets/index.js"></script>
<script SRC = "/assets/other.js"></script>
<SCRIPT data-src="ignored">window.__THEME__ = 1;</SCRIPT>
<script>   </script>
<scripting>ignore</scripting>
"#;
        let bodies = extract_inline_scripts(html);
        assert_eq!(bodies, vec!["window.__THEME__ = 1;"]);
        assert!(has_src_attr(r#" type="module" src="/a.js""#));
        assert!(has_src_attr(r#" SRC = "/a.js""#));
        assert!(!has_src_attr(r#" data-src="ignored""#));
    }
}
