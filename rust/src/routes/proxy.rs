use crate::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Response, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::Json;
use serde_json::json;
use std::path::Path;

pub async fn spa_fallback(State(state): State<AppState>, req: Request<Body>) -> Response<Body> {
    let raw_path = req.uri().path();
    if raw_path == "/api" || raw_path.starts_with("/api/") {
        return (StatusCode::NOT_FOUND, Json(json!({ "detail": "Not Found" }))).into_response();
    }

    let static_dir = &state.paths.static_dir;
    let index_file = static_dir.join("index.html");
    if index_file.is_file() {
        let rel = raw_path.trim_start_matches('/');
        if !rel.is_empty() {
            if let (Ok(root_canon), Ok(cand_canon)) = (
                std::fs::canonicalize(static_dir),
                std::fs::canonicalize(static_dir.join(rel)),
            ) {
                if cand_canon.starts_with(&root_canon) && cand_canon.is_file() {
                    if let Some(resp) = serve_file(&cand_canon).await {
                        return resp;
                    }
                }
            }
        }
        if let Some(resp) = serve_file(&index_file).await {
            return resp;
        }
    } else if state.paths.legacy_index.is_file() {
        if let Some(resp) = serve_file(&state.paths.legacy_index).await {
            return resp;
        }
    }

    Html("Not Found".to_string()).into_response_with(StatusCode::NOT_FOUND)
}

async fn serve_file(path: &Path) -> Option<Response<Body>> {
    let data = tokio::fs::read(path).await.ok()?;
    let mime = guess_mime(path);
    Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, mime)
        .body(Body::from(data))
        .ok()
}

fn guess_mime(path: &Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

trait IntoResponseWith {
    fn into_response_with(self, status: StatusCode) -> Response<Body>;
}

impl IntoResponseWith for Html<String> {
    fn into_response_with(self, status: StatusCode) -> Response<Body> {
        let mut r = self.into_response();
        *r.status_mut() = status;
        r
    }
}
