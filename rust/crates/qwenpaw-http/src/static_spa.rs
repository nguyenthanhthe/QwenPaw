//! Static Console distribution resolution, `GET /`, `/assets/*`, `/console/*`,
//! and SPA catchall routing matching `src/qwenpaw/app/_app.py:948-1156`.

#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde::Serialize;

use qwenpaw_types::constants::{EnvVarLoader, PROJECT_NAME};

use crate::error::ApiError;
use crate::json::CompactJson;
use crate::state::AppState;

/// Environment variable overriding the Console static assets directory.
pub const CONSOLE_STATIC_DIR_ENV: &str = "QWENPAW_CONSOLE_STATIC_DIR";

/// Message returned at `GET /` when the web console `index.html` is not present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConsoleUnavailableMessage {
    pub message: String,
}

impl ConsoleUnavailableMessage {
    pub fn default_message() -> Self {
        Self {
            message: format!(
                "{PROJECT_NAME} web console is not available. \
If you installed the project from source code, please run \
`npm ci && npm run build` in the `console/` \
directory, and restart {PROJECT_NAME} to enable the \
web console."
            ),
        }
    }
}

/// Resolve the Console static build directory following upstream precedence (`_app.py:951-980`):
/// 1. `QWENPAW_CONSOLE_STATIC_DIR` env var (if non-empty)
/// 2. `<exe_ancestors>/{console/dist,console_dist,src/qwenpaw/console}` (containing `index.html`)
/// 3. `<cwd>/{src/qwenpaw/console,console/dist,console_dist}` (containing `index.html`)
/// 4. Ancestor `<repo>/console/dist` (containing `index.html`)
/// 5. Fallback `<cwd>/console/dist`
pub fn resolve_console_static_dir() -> PathBuf {
    let explicit = EnvVarLoader::get_str(CONSOLE_STATIC_DIR_ENV, "");
    let exe = std::env::current_exe().ok();
    let cwd = std::env::current_dir().ok();
    resolve_console_static_dir_with(&explicit, exe.as_deref(), cwd.as_deref())
}

fn resolve_console_static_dir_with(
    explicit: &str,
    exe_path: Option<&Path>,
    cwd: Option<&Path>,
) -> PathBuf {
    let trimmed = explicit.trim();
    if !trimmed.is_empty() {
        return PathBuf::from(trimmed);
    }

    if let Some(exe) = exe_path {
        for ancestor in exe.ancestors().skip(1).take(6) {
            for rel in ["console/dist", "console_dist", "src/qwenpaw/console"] {
                let candidate = ancestor.join(rel);
                if candidate.is_dir() && candidate.join("index.html").is_file() {
                    return candidate;
                }
            }
        }
    }

    if let Some(cwd_dir) = cwd {
        for rel in ["src/qwenpaw/console", "console/dist", "console_dist"] {
            let candidate = cwd_dir.join(rel);
            if candidate.is_dir() && candidate.join("index.html").is_file() {
                return candidate;
            }
        }
        for ancestor in cwd_dir.ancestors().skip(1).take(4) {
            let candidate = ancestor.join("console").join("dist");
            if candidate.is_dir() && candidate.join("index.html").is_file() {
                return candidate;
            }
        }
        return cwd_dir.join("console").join("dist");
    }

    PathBuf::from("console").join("dist")
}

/// Serve `index.html` with strict no-cache headers (`Cache-Control`, `Pragma`, `Expires`).
pub fn serve_index_html(console_static_dir: &Path) -> Response {
    let index_path = console_static_dir.join("index.html");
    match std::fs::read(&index_path) {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = StatusCode::OK;
            let headers = resp.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache, no-store, must-revalidate"),
            );
            headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
            resp
        }
        Err(_) => ApiError::not_found().into_response(),
    }
}

/// Safely resolve a relative path inside `root` without directory traversal or symlink escapes.
pub fn safe_resolve_static_file(root: &Path, rel_path: &str) -> Option<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\\') || rel_path.contains('\0') {
        return None;
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return None;
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => return None,
        }
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let candidate = root.join(rel);
    let canon_file = std::fs::canonicalize(&candidate).ok()?;
    if !canon_file.starts_with(&canon_root) || !canon_file.is_file() {
        return None;
    }
    Some(canon_file)
}

/// Serve an arbitrary regular static file with guessed MIME type.
pub fn serve_static_file(path: &Path) -> Response {
    match std::fs::read(path) {
        Ok(bytes) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            let mut resp = Response::new(Body::from(bytes));
            *resp.status_mut() = StatusCode::OK;
            if let Ok(hv) = HeaderValue::from_str(mime.as_ref()) {
                resp.headers_mut().insert(header::CONTENT_TYPE, hv);
            }
            resp
        }
        Err(_) => ApiError::not_found().into_response(),
    }
}

/// `GET /` handler: serves `index.html` if built, else exact unavailable JSON message.
pub async fn read_root(State(state): State<Arc<AppState>>) -> Response {
    if state.is_console_installed() {
        serve_index_html(&state.console_static_dir)
    } else {
        CompactJson(ConsoleUnavailableMessage::default_message()).into_response()
    }
}

/// Fallback handler serving `/assets/*`, `/console/*`, and SPA static files / `index.html`
/// for `GET`/`HEAD` when `console_static_dir` exists, and returning `404 {"detail":"Not Found"}`
/// for `docs`, `redoc`, `openapi.json`, `api`, `api/*`, non-GET/HEAD requests, or missing console dist.
pub async fn spa_fallback(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return ApiError::not_found().into_response();
    }

    let path = uri.path();
    let trimmed = path.trim_start_matches('/');
    if matches!(trimmed, "docs" | "redoc" | "openapi.json")
        || trimmed == "api"
        || trimmed.starts_with("api/")
    {
        return ApiError::not_found().into_response();
    }

    if !state.console_static_dir.is_dir() {
        return ApiError::not_found().into_response();
    }

    if let Some(asset_rel) = trimmed.strip_prefix("assets/") {
        let assets_root = state.console_static_dir.join("assets");
        return match safe_resolve_static_file(&assets_root, asset_rel) {
            Some(file) => serve_static_file(&file),
            None => ApiError::not_found().into_response(),
        };
    }

    if trimmed == "console" || trimmed == "console/" || trimmed.starts_with("console/") {
        return serve_index_html(&state.console_static_dir);
    }

    if !trimmed.is_empty() && !trimmed.contains("..") {
        if let Some(file) = safe_resolve_static_file(&state.console_static_dir, trimmed) {
            return serve_static_file(&file);
        }
    }

    serve_index_html(&state.console_static_dir)
}

/// Build the root + SPA fallback router (serving `GET /` and delegating `/assets/*`,
/// `/console/*`, and SPA routes to [`spa_fallback`] while leaving unmatched non-GET
/// routes returning `404 {"detail":"Not Found"}`).
pub fn spa_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(read_root))
        .fallback(spa_fallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tempfile::tempdir;

    #[test]
    fn default_console_unavailable_message_matches_golden_01() {
        let json = serde_json::to_string(&ConsoleUnavailableMessage::default_message()).unwrap();
        assert_eq!(
            json,
            r#"{"message":"QwenPaw web console is not available. If you installed the project from source code, please run `npm ci && npm run build` in the `console/` directory, and restart QwenPaw to enable the web console."}"#
        );
    }

    #[tokio::test]
    async fn safe_resolve_prevents_traversal_and_serves_index_with_no_cache() {
        let tmp = tempdir().unwrap();
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(dist.join("assets")).unwrap();
        std::fs::write(dist.join("index.html"), "<html>ok</html>").unwrap();
        std::fs::write(dist.join("assets/app.js"), "console.log(1);").unwrap();
        std::fs::write(tmp.path().join("secret.txt"), "topsecret").unwrap();

        assert!(safe_resolve_static_file(&dist, "../secret.txt").is_none());
        assert!(safe_resolve_static_file(&dist, "assets/app.js").is_some());

        let resp = serve_index_html(&dist);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache, no-store, must-revalidate")
        );
        assert_eq!(
            resp.headers()
                .get(header::PRAGMA)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            resp.headers()
                .get(header::EXPIRES)
                .and_then(|v| v.to_str().ok()),
            Some("0")
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"<html>ok</html>");
    }

    #[test]
    fn resolve_console_ignores_unbuilt_vite_source_dir() {
        let tmp = tempdir().unwrap();
        let repo = tmp.path();
        std::fs::create_dir_all(repo.join("console")).unwrap();
        std::fs::write(repo.join("console/index.html"), "<html>vite-src</html>").unwrap();
        std::fs::create_dir_all(repo.join("rust/target/debug")).unwrap();
        let exe = repo.join("rust/target/debug/qwenpaw");

        let resolved = resolve_console_static_dir_with("", Some(&exe), Some(repo));
        assert_eq!(resolved, repo.join("console/dist"));

        std::fs::create_dir_all(repo.join("console/dist")).unwrap();
        std::fs::write(repo.join("console/dist/index.html"), "<html>built</html>").unwrap();
        let resolved_built = resolve_console_static_dir_with("", Some(&exe), Some(repo));
        assert_eq!(resolved_built, repo.join("console/dist"));
    }
}
