//! 6-layer HTTP/WebSocket middleware stack matching `src/qwenpaw/app/_app.py:926-945`:
//!
//! Outer -> Inner execution order on inbound requests:
//! 1. `CorsLayer` (when `QWENPAW_CORS_ORIGINS` is configured)
//! 2. `RuntimeBoundaryLayer` (`X-QwenPaw-Runtime-Token` & `X-QwenPaw-PawApp-Scope`)
//! 3. `TrustedProxySchemeLayer` (`X-Forwarded-Proto` validation when peer is in `trusted_proxies`)
//! 4. `AuthLayer` (Bearer / `?token=` verification + `allow_no_auth_hosts` + loopback guard)
//! 5. `AgentContextLayer` (`/api/agents/{agentId}/...`, `X-Agent-Id`, `X-Root-Session-Id`)
//! 6. `ResponseCompressionLayer` (`minimum_size = 1000`, `vary: Accept-Encoding` + gzip level 6)

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::future::Future;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, HttpBody};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::BodyExt;
use qwenpaw_security::{
    is_loopback_ip, is_trusted_proxy, normalize_ip, resolve_client_ip, runtime_token_matches,
    PUBLIC_PATHS, PUBLIC_PREFIXES,
};
use serde_json::Value;
use tower::{Layer, Service};
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

use crate::error::ApiError;
use crate::state::AppState;

/// Default compression threshold matching `ResponseCompressionMiddleware(minimum_size=1000)`.
pub const DEFAULT_COMPRESSION_MIN_BYTES: usize = 1000;

/// Context injected by `AgentContextLayer` into request extensions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestAgentContext {
    pub agent_id: Option<String>,
    pub path_agent_id: Option<String>,
    pub root_session_id: Option<String>,
}

/// Authenticated username injected by `AuthLayer` into request extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser(pub String);

/// Validated external scheme (`"http"`, `"https"`, `"ws"`, `"wss"`) injected by `TrustedProxySchemeLayer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedScheme(pub String);

/// Resolved client IP injected by `AuthLayer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIp(pub String);

/// Extract direct TCP peer IP from Axum `ConnectInfo<SocketAddr>`, `SocketAddr`, or `IpAddr` extensions.
pub fn extract_direct_peer(req: &Request) -> String {
    if let Some(ci) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return ci.0.ip().to_string();
    }
    if let Some(sa) = req.extensions().get::<SocketAddr>() {
        return sa.ip().to_string();
    }
    if let Some(ip) = req.extensions().get::<IpAddr>() {
        return ip.to_string();
    }
    String::new()
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
}

// ---------------------------------------------------------------------------
// 1. ResponseCompressionLayer (innermost)
// ---------------------------------------------------------------------------

/// Tower `Layer` replicating `src/qwenpaw/app/response_compression.py`:
/// - Only applies to HTTP `200 OK` non-streaming (`exact()` size known) responses
///   with media type `application/json` or `text/plain`, uncompressed body `>= minimum_size`,
///   and absent `content-encoding`, `content-disposition`, `content-range`.
/// - Appends `vary: Accept-Encoding` ONLY when eligible.
/// - Compresses with gzip level 6 when client `Accept-Encoding` negotiates `gzip` (`q > 0`).
#[derive(Debug, Clone, Copy)]
pub struct ResponseCompressionLayer {
    pub minimum_size: usize,
}

impl Default for ResponseCompressionLayer {
    fn default() -> Self {
        Self::new(DEFAULT_COMPRESSION_MIN_BYTES)
    }
}

impl ResponseCompressionLayer {
    pub fn new(minimum_size: usize) -> Self {
        Self { minimum_size }
    }
}

impl<S> Layer<S> for ResponseCompressionLayer {
    type Service = ResponseCompressionService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ResponseCompressionService {
            inner,
            minimum_size: self.minimum_size,
        }
    }
}

/// Tower `Service` backing [`ResponseCompressionLayer`].
#[derive(Debug, Clone)]
pub struct ResponseCompressionService<S> {
    inner: S,
    minimum_size: usize,
}

impl<S> Service<Request> for ResponseCompressionService<S>
where
    S: Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let accepts_gzip = request_accepts_gzip(req.headers());
        let min_size = self.minimum_size;
        let fut = self.inner.call(req);

        Box::pin(async move {
            let resp = fut.await?;
            Ok(maybe_compress_response(resp, accepts_gzip, min_size).await)
        })
    }
}

/// Parse `Accept-Encoding` headers with q-value quality negotiation matching `response_compression.py`.
pub fn request_accepts_gzip(headers: &HeaderMap) -> bool {
    let mut parts_joined = Vec::new();
    for val in headers.get_all(header::ACCEPT_ENCODING) {
        if let Ok(s) = val.to_str() {
            parts_joined.push(s);
        }
    }
    if parts_joined.is_empty() {
        return false;
    }
    let combined = parts_joined.join(",");
    let mut qualities: HashMap<String, f64> = HashMap::new();
    for entry in combined.split(',') {
        let mut segments = entry.trim().split(';');
        let encoding = segments.next().unwrap_or("").trim().to_ascii_lowercase();
        if encoding == "gzip" || encoding == "*" {
            let mut quality = 1.0_f64;
            for param in segments {
                if let Some((k, v)) = param.trim().split_once('=') {
                    if k.trim().eq_ignore_ascii_case("q") {
                        quality = v.trim().parse::<f64>().unwrap_or(0.0);
                    }
                }
            }
            qualities.insert(encoding, quality);
        }
    }
    let effective = qualities
        .get("gzip")
        .or_else(|| qualities.get("*"))
        .copied()
        .unwrap_or(0.0);
    effective > 0.0
}

fn response_media_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn append_vary_accept_encoding(headers: &mut HeaderMap) {
    let existing: Vec<String> = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if existing
        .iter()
        .any(|v| v.eq_ignore_ascii_case("accept-encoding"))
    {
        return;
    }
    if existing.is_empty() {
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    } else {
        let mut combined = existing;
        combined.push("Accept-Encoding".to_string());
        if let Ok(hv) = HeaderValue::from_str(&combined.join(", ")) {
            headers.insert(header::VARY, hv);
        }
    }
}

async fn maybe_compress_response(resp: Response, accepts_gzip: bool, min_size: usize) -> Response {
    if resp.status() != StatusCode::OK {
        return resp;
    }
    let headers = resp.headers();
    if headers.contains_key(header::CONTENT_ENCODING)
        || headers.contains_key(header::CONTENT_DISPOSITION)
        || headers.contains_key(header::CONTENT_RANGE)
    {
        return resp;
    }
    let media_type = response_media_type(headers);
    if media_type != "application/json" && media_type != "text/plain" {
        return resp;
    }
    let Some(exact_len) = resp.body().size_hint().exact() else {
        // Streaming / unknown-length response: never buffer or set Vary.
        return resp;
    };
    if exact_len < min_size as u64 {
        return resp;
    }

    let (mut parts, body) = resp.into_parts();
    let Ok(collected) = body.collect().await else {
        return Response::from_parts(parts, Body::empty());
    };
    let raw_bytes = collected.to_bytes();
    if raw_bytes.len() < min_size {
        return Response::from_parts(parts, Body::from(raw_bytes));
    }

    append_vary_accept_encoding(&mut parts.headers);
    if !accepts_gzip {
        return Response::from_parts(parts, Body::from(raw_bytes));
    }

    let compressed = match tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
        encoder.write_all(&raw_bytes)?;
        encoder.finish()
    })
    .await
    {
        Ok(Ok(bytes)) => bytes,
        _ => {
            return Response::from_parts(parts, Body::empty());
        }
    };

    parts
        .headers
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    if let Ok(len_hv) = HeaderValue::from_str(&compressed.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len_hv);
    }
    Response::from_parts(parts, Body::from(compressed))
}

// ---------------------------------------------------------------------------
// 2. AgentContextLayer
// ---------------------------------------------------------------------------

/// Extract `agentId` from `/api/agents/{agentId}/...` or `X-Agent-Id`, and `X-Root-Session-Id`.
pub async fn agent_context_middleware(mut req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let parts: Vec<&str> = path.split('/').collect();
    let path_agent_id = if parts.len() >= 4 && parts[1] == "api" && parts[2] == "agents" {
        let candidate = parts[3].trim();
        if candidate.is_empty() {
            None
        } else {
            Some(candidate.to_string())
        }
    } else {
        None
    };

    let header_agent_id = req
        .headers()
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let root_session_id = req
        .headers()
        .get("x-root-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let ctx = RequestAgentContext {
        agent_id: path_agent_id.clone().or(header_agent_id),
        path_agent_id,
        root_session_id,
    };
    req.extensions_mut().insert(ctx);
    next.run(req).await
}

// ---------------------------------------------------------------------------
// 3. AuthLayer
// ---------------------------------------------------------------------------

fn extract_bearer_or_query_token(req: &Request) -> Option<String> {
    let auth_hdr = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(bearer) = auth_hdr.strip_prefix("Bearer ") {
        if !bearer.is_empty() {
            return Some(bearer.to_string());
        }
    }
    if let Some(query) = req.uri().query() {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            if k == "token" && !v.is_empty() {
                return Some(v.into_owned());
            }
        }
    }
    None
}

fn should_skip_auth(state: &AppState, req: &Request, direct_peer: &str) -> (bool, String) {
    if !state.auth_service.is_enabled() || !state.auth_service.has_registered_users() {
        return (true, String::new());
    }
    let path = req.uri().path();
    let method = req.method();
    if path == "/api/config/theme" && method == Method::GET {
        return (true, String::new());
    }
    if method == Method::OPTIONS
        || PUBLIC_PATHS.contains(&path)
        || PUBLIC_PREFIXES.iter().any(|p| path.starts_with(p))
        || !path.starts_with("/api/")
    {
        return (true, String::new());
    }

    let sec = state
        .config_store
        .load_config()
        .map(|c| c.security)
        .unwrap_or_default();
    let xff = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok());
    let x_real_ip = req.headers().get("x-real-ip").and_then(|v| v.to_str().ok());
    let client_ip = resolve_client_ip(direct_peer, xff, x_real_ip, &sec.trusted_proxies);
    let norm = normalize_ip(&client_ip).unwrap_or(client_ip);

    if !sec.allow_no_auth_hosts.iter().any(|h| h == &norm) {
        return (false, norm);
    }

    // Defense-in-depth: loopback allowlist requires the direct TCP peer also be loopback.
    if is_loopback_ip(&norm) {
        let peer_is_loopback = normalize_ip(direct_peer).is_some_and(|p| is_loopback_ip(&p));
        if !peer_is_loopback {
            return (false, norm);
        }
    }
    (true, norm)
}

/// Bearer / `?token=` authentication middleware matching `auth.py::AuthMiddleware`.
pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let direct_peer = extract_direct_peer(&req);
    let (skip, client_ip) = should_skip_auth(&state, &req, &direct_peer);
    if skip {
        if !client_ip.is_empty() {
            req.extensions_mut().insert(ClientIp(client_ip));
        }
        return next.run(req).await;
    }

    let Some(token) = extract_bearer_or_query_token(&req) else {
        return ApiError::unauthorized("Not authenticated").into_response();
    };

    let Some(username) = state.auth_service.verify_token(&token) else {
        return ApiError::unauthorized("Invalid or expired token").into_response();
    };

    req.extensions_mut().insert(AuthenticatedUser(username));
    if !client_ip.is_empty() {
        req.extensions_mut().insert(ClientIp(client_ip));
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// 4. TrustedProxySchemeLayer
// ---------------------------------------------------------------------------

/// Validate `X-Forwarded-Proto` from trusted proxies without spoofing direct TCP peer.
pub async fn trusted_proxy_scheme_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let values: Vec<&HeaderValue> = req.headers().get_all("x-forwarded-proto").iter().collect();
    if values.is_empty() {
        return next.run(req).await;
    }

    let direct_peer = extract_direct_peer(&req);
    let trusted_proxies = state
        .config_store
        .load_config()
        .map(|c| c.security.trusted_proxies)
        .unwrap_or_default();
    if !is_trusted_proxy(&direct_peer, &trusted_proxies) {
        return next.run(req).await;
    }

    let is_ws = is_websocket_upgrade(req.headers());
    let resolved_scheme = if values.len() == 1 {
        values[0].to_str().ok().and_then(|raw| {
            let trimmed = raw.trim().to_ascii_lowercase();
            if is_ws {
                match trimmed.as_str() {
                    "http" | "ws" => Some("ws"),
                    "https" | "wss" => Some("wss"),
                    _ => None,
                }
            } else {
                match trimmed.as_str() {
                    "http" => Some("http"),
                    "https" => Some("https"),
                    _ => None,
                }
            }
        })
    } else {
        None
    };

    let Some(scheme) = resolved_scheme else {
        return ApiError::bad_request("Invalid X-Forwarded-Proto").into_response();
    };
    req.extensions_mut()
        .insert(ForwardedScheme(scheme.to_string()));
    next.run(req).await
}

// ---------------------------------------------------------------------------
// 5. RuntimeBoundaryLayer
// ---------------------------------------------------------------------------

fn percent_decode_str(raw: &str) -> String {
    url::form_urlencoded::parse(format!("x={raw}").as_bytes())
        .find(|(k, _)| k == "x")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

fn is_truthy_json(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => !s.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Null => false,
    }
}

fn browser_read_allowed(state: &AppState, method: &Method, path: &str, app_id: &str) -> bool {
    if method != Method::GET && method != Method::HEAD {
        return false;
    }
    let once_decoded = percent_decode_str(path);
    let twice_decoded = percent_decode_str(&once_decoded);
    if once_decoded != path || twice_decoded != path || path.contains('\\') {
        return false;
    }
    if path.split('/').any(|part| part == "." || part == "..") {
        return false;
    }

    let is_pawapp = state
        .plugin_registry
        .read()
        .ok()
        .and_then(|reg| {
            reg.get(app_id).map(|info| {
                info.manifest
                    .extra
                    .get("meta")
                    .and_then(|m| m.get("pawapp"))
                    .is_some_and(is_truthy_json)
            })
        })
        .unwrap_or(false);
    if !is_pawapp {
        return false;
    }

    let frontend_prefix = format!("/api/frontend_plugin/{app_id}/files/");
    let pawapp_prefix = format!("/api/pawapps/{app_id}/static/");
    path.starts_with(&frontend_prefix) || path.starts_with(&pawapp_prefix)
}

/// Protect all HTTP/WebSocket paths of a managed runtime when `QWENPAW_RUNTIME_INTERNAL_TOKEN` is set.
pub async fn runtime_boundary_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let expected = state.runtime_internal_token();
    if expected.is_empty() {
        return next.run(req).await;
    }
    let supplied = req
        .headers()
        .get("x-qwenpaw-runtime-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let pawapp_scope = req
        .headers()
        .get("x-qwenpaw-pawapp-scope")
        .and_then(|v| v.to_str().ok())
        .map(percent_decode_str);

    let token_ok = runtime_token_matches(&expected, supplied);
    let scope_ok = match pawapp_scope {
        None => true,
        Some(ref app_id) => browser_read_allowed(&state, req.method(), req.uri().path(), app_id),
    };

    if token_ok && scope_ok {
        return next.run(req).await;
    }
    ApiError::unauthorized("Invalid runtime boundary token").into_response()
}

// ---------------------------------------------------------------------------
// 6. CorsLayer (outermost)
// ---------------------------------------------------------------------------

/// Build the configured `tower_http::cors::CorsLayer` if `origins` is non-empty.
pub fn build_cors_layer(origins: &[String]) -> Option<CorsLayer> {
    if origins.is_empty() {
        return None;
    }
    let allow_origin = if origins.iter().any(|o| o == "*") {
        AllowOrigin::mirror_request()
    } else {
        let parsed: Vec<HeaderValue> = origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        if parsed.is_empty() {
            return None;
        }
        AllowOrigin::list(parsed)
    };

    Some(
        CorsLayer::new()
            .allow_origin(allow_origin)
            .allow_credentials(true)
            .allow_methods(AllowMethods::mirror_request())
            .allow_headers(AllowHeaders::mirror_request())
            .expose_headers([HeaderName::from_static("content-disposition")]),
    )
}

/// Apply all 6 middleware layers around a fully-built stateless `Router` in exact
/// upstream order (`ResponseCompression` innermost -> `Cors` outermost).
pub fn apply_middleware_stack(router: Router, state: Arc<AppState>) -> Router {
    let cors_origins = state.cors_origins();

    // Innermost -> Outermost:
    // 1. ResponseCompression (minimum_size=1000)
    let app = router.layer(ResponseCompressionLayer::new(DEFAULT_COMPRESSION_MIN_BYTES));
    // 2. AgentContext
    let app = app.layer(middleware::from_fn(agent_context_middleware));
    // 3. Auth
    let app = app.layer(middleware::from_fn_with_state(
        Arc::clone(&state),
        auth_middleware,
    ));
    // 4. TrustedProxyScheme
    let app = app.layer(middleware::from_fn_with_state(
        Arc::clone(&state),
        trusted_proxy_scheme_middleware,
    ));
    // 5. RuntimeBoundary
    let app = app.layer(middleware::from_fn_with_state(
        state,
        runtime_boundary_middleware,
    ));
    // 6. CORS (when QWENPAW_CORS_ORIGINS is non-empty)
    if let Some(cors) = build_cors_layer(&cors_origins) {
        app.layer(cors)
    } else {
        app
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use flate2::read::GzDecoder;
    use qwenpaw_security::AuthService;
    use std::io::Read;
    use std::path::Path;
    use tempfile::tempdir;
    use tower::ServiceExt;

    use crate::json::CompactJson;
    use crate::router::build_app;

    async fn test_state(tmp: &Path) -> Arc<AppState> {
        AppState::from_dirs(
            tmp.join("work"),
            tmp.join("secret"),
            tmp.join("backup"),
            Some(tmp.join("missing_dist")),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn response_compression_vary_threshold_and_gzip_parity() {
        let small_payload = "a".repeat(999);
        let large_payload = "b".repeat(1000);
        let non_200_payload = "c".repeat(1200);

        let app = Router::new()
            .route(
                "/small",
                get(move || async move { CompactJson(serde_json::json!({"d": small_payload})) }),
            )
            .route(
                "/exact999",
                get(|| async {
                    let mut resp = Response::new(Body::from("x".repeat(999)));
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    resp
                }),
            )
            .route(
                "/large",
                get(move || async move {
                    let mut resp = Response::new(Body::from(large_payload.clone()));
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    resp
                }),
            )
            .route(
                "/not-found-large",
                get(move || async move {
                    let mut resp = Response::new(Body::from(non_200_payload.clone()));
                    *resp.status_mut() = StatusCode::NOT_FOUND;
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                    resp
                }),
            )
            .route(
                "/sse",
                get(|| async {
                    let stream =
                        futures_util::stream::iter(vec![Ok::<_, std::convert::Infallible>(
                            bytes::Bytes::from("data: hello\n\n".repeat(150)),
                        )]);
                    let mut resp = Response::new(Body::from_stream(stream));
                    resp.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    );
                    resp
                }),
            )
            .layer(ResponseCompressionLayer::new(1000));

        // 1. 999 bytes -> NO vary header, NOT gzipped
        let r999 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/exact999")
                    .header("accept-encoding", "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(r999.headers().get(header::VARY).is_none());
        assert!(r999.headers().get(header::CONTENT_ENCODING).is_none());

        // 2. 1000 bytes WITHOUT accept-encoding -> vary: Accept-Encoding present, plain body
        let r_large_plain = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/large")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_large_plain
                .headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        assert!(r_large_plain
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_none());
        let plain_bytes = r_large_plain
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(plain_bytes.len(), 1000);

        // 3. 1000 bytes WITH accept-encoding: gzip -> vary: Accept-Encoding + content-encoding: gzip
        let r_large_gz = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/large")
                    .header("accept-encoding", "gzip, deflate")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_large_gz
                .headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        assert_eq!(
            r_large_gz
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let gz_bytes = r_large_gz.into_body().collect().await.unwrap().to_bytes();
        let mut dec = GzDecoder::new(&gz_bytes[..]);
        let mut out = String::new();
        dec.read_to_string(&mut out).unwrap();
        assert_eq!(out.len(), 1000);

        // 4. Explicit gzip;q=0 overrides *;q=1 -> NOT compressed, vary still present
        let r_q0 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/large")
                    .header("accept-encoding", "*;q=1, gzip;q=0")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_q0.headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        assert!(r_q0.headers().get(header::CONTENT_ENCODING).is_none());

        // 5. Non-200 even >= 1000B -> NO vary header
        let r_404 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/not-found-large")
                    .header("accept-encoding", "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_404.status(), StatusCode::NOT_FOUND);
        assert!(r_404.headers().get(header::VARY).is_none());

        // 6. Streaming SSE -> NO vary header, NOT buffered
        let r_sse = app
            .oneshot(
                Request::builder()
                    .uri("/sse")
                    .header("accept-encoding", "gzip")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(r_sse.headers().get(header::VARY).is_none());
        assert!(r_sse.headers().get(header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn runtime_boundary_and_trusted_proxy_and_auth_and_agent_context_work() {
        let tmp = tempdir().unwrap();
        let mut st = Arc::try_unwrap(test_state(tmp.path()).await).unwrap();

        // Enable auth + register user + set trusted proxy + runtime boundary + CORS
        let auth_svc = Arc::new(
            AuthService::with_secret_store(st.secret_dir.clone(), Arc::clone(&st.secret_store))
                .with_enabled_override(Some(true)),
        );
        let token = auth_svc
            .register("admin", "secret-pass", None)
            .unwrap()
            .unwrap();
        st.auth_service = auth_svc;
        st.runtime_token_override = Some("rt-secret-123".to_string());
        st.cors_origins_override = Some(vec!["http://localhost:3000".to_string()]);
        st.config_store
            .mutate_config(|cfg| {
                cfg.security.trusted_proxies = vec!["10.0.0.1".to_string()];
                cfg.security.allow_no_auth_hosts = vec!["127.0.0.1".to_string()];
                Ok(())
            })
            .unwrap();
        let state = Arc::new(st);

        async fn echo_ctx(req: Request) -> CompactJson<Value> {
            let ctx = req
                .extensions()
                .get::<RequestAgentContext>()
                .cloned()
                .unwrap_or_default();
            let user = req
                .extensions()
                .get::<AuthenticatedUser>()
                .map(|u| u.0.clone());
            let scheme = req
                .extensions()
                .get::<ForwardedScheme>()
                .map(|s| s.0.clone());
            CompactJson(serde_json::json!({
                "agent_id": ctx.agent_id,
                "path_agent_id": ctx.path_agent_id,
                "root_session_id": ctx.root_session_id,
                "user": user,
                "scheme": scheme,
            }))
        }

        let inner = Router::new()
            .route("/api/agents/{agentId}/probe", get(echo_ctx))
            .route("/api/protected", post(echo_ctx))
            .route(
                "/api/version",
                get(|| async { CompactJson(serde_json::json!({"version": "test"})) }),
            )
            .with_state(Arc::clone(&state));
        let app = apply_middleware_stack(inner, Arc::clone(&state));

        // 1. Missing runtime boundary token -> 401
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/version")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let b =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert_eq!(b, r#"{"detail":"Invalid runtime boundary token"}"#);

        // 2. Public route with valid runtime token + CORS origin -> 200 with CORS headers
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/version")
                    .header("x-qwenpaw-runtime-token", "rt-secret-123")
                    .header("origin", "http://localhost:3000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("http://localhost:3000")
        );

        // 3. Trusted proxy with invalid X-Forwarded-Proto -> 400
        let mut req_bad_proto = Request::builder()
            .uri("/api/version")
            .header("x-qwenpaw-runtime-token", "rt-secret-123")
            .header("x-forwarded-proto", "ftp")
            .body(Body::empty())
            .unwrap();
        req_bad_proto
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 4444))));
        let r = app.clone().oneshot(req_bad_proto).await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let b =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert_eq!(b, r#"{"detail":"Invalid X-Forwarded-Proto"}"#);

        // 4. Protected route without auth token from non-loopback -> 401 Not authenticated
        let mut req_no_auth = Request::builder()
            .method("POST")
            .uri("/api/protected")
            .header("x-qwenpaw-runtime-token", "rt-secret-123")
            .body(Body::empty())
            .unwrap();
        req_no_auth
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 5], 1234))));
        let r = app.clone().oneshot(req_no_auth).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let b =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert_eq!(b, r#"{"detail":"Not authenticated"}"#);

        // 5. Loopback spoofing defense-in-depth: XFF=127.0.0.1 via trusted proxy 10.0.0.1 -> STILL requires token!
        let mut req_spoof = Request::builder()
            .method("POST")
            .uri("/api/protected")
            .header("x-qwenpaw-runtime-token", "rt-secret-123")
            .header("x-forwarded-for", "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        req_spoof
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 4444))));
        let r = app.clone().oneshot(req_spoof).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // 6. Direct loopback peer -> allow_no_auth_hosts skips auth!
        let mut req_loopback = Request::builder()
            .method("POST")
            .uri("/api/protected")
            .header("x-qwenpaw-runtime-token", "rt-secret-123")
            .header("x-agent-id", "hdr-agent")
            .header("x-root-session-id", "root-sess-999")
            .body(Body::empty())
            .unwrap();
        req_loopback
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4444))));
        let r = app.clone().oneshot(req_loopback).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let b: Value =
            serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b["agent_id"], "hdr-agent");
        assert_eq!(b["root_session_id"], "root-sess-999");

        // 7. Valid Bearer token + trusted proxy X-Forwarded-Proto=https + agent-scoped path
        let mut req_ok = Request::builder()
            .uri("/api/agents/qa_bot/probe")
            .header("x-qwenpaw-runtime-token", "rt-secret-123")
            .header("authorization", format!("Bearer {token}"))
            .header("x-forwarded-proto", "https")
            .header("x-agent-id", "ignored-by-path")
            .body(Body::empty())
            .unwrap();
        req_ok
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 4444))));
        let r = app.oneshot(req_ok).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let b: Value =
            serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(b["agent_id"], "qa_bot");
        assert_eq!(b["path_agent_id"], "qa_bot");
        assert_eq!(b["user"], "admin");
        assert_eq!(b["scheme"], "https");
    }

    #[tokio::test]
    async fn full_app_spa_and_fallback_404_work() {
        let tmp = tempdir().unwrap();
        let dist = tmp.path().join("console_dist");
        std::fs::create_dir_all(dist.join("assets")).unwrap();
        std::fs::write(dist.join("index.html"), "<!doctype html><html>SPA</html>").unwrap();
        std::fs::write(dist.join("assets/main.js"), "window.__APP=1;").unwrap();

        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(dist),
        )
        .await
        .unwrap();
        let app = build_app(state);

        // GET / -> index.html with no-cache
        let root_r = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(root_r.status(), StatusCode::OK);
        assert_eq!(
            root_r
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache, no-store, must-revalidate")
        );

        // GET /assets/main.js -> js asset
        let js_r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/assets/main.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js_r.status(), StatusCode::OK);

        // GET /console/settings -> SPA index.html
        let con_r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/console/settings")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(con_r.status(), StatusCode::OK);
        let con_body = String::from_utf8(
            con_r
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(con_body.contains("SPA"));

        // GET /docs, /redoc, /openapi.json, /api/unknown -> 404 {"detail":"Not Found"}
        for p in [
            "/docs",
            "/redoc",
            "/openapi.json",
            "/api",
            "/api/nonexistent",
        ] {
            let r = app
                .clone()
                .oneshot(Request::builder().uri(p).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "path {p}");
            let b = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap();
            assert_eq!(b, r#"{"detail":"Not Found"}"#, "path {p}");
        }

        // POST /event, POST /pet -> 404 {"detail":"Not Found"}
        for p in ["/event", "/pet"] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(p)
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "path {p}");
            let b = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap();
            assert_eq!(b, r#"{"detail":"Not Found"}"#, "path {p}");
        }
    }

    #[tokio::test]
    async fn cors_wildcard_preflight_and_auth_query_and_ws_scheme_and_pawapp_scope() {
        let tmp = tempdir().unwrap();
        let mut st = Arc::try_unwrap(test_state(tmp.path()).await).unwrap();

        let auth_svc = Arc::new(
            AuthService::with_secret_store(st.secret_dir.clone(), Arc::clone(&st.secret_store))
                .with_enabled_override(Some(true)),
        );
        let token = auth_svc
            .register("admin", "pass-1234", None)
            .unwrap()
            .unwrap();
        st.auth_service = auth_svc;
        st.runtime_token_override = Some("rt-tok".to_string());
        st.cors_origins_override = Some(vec!["*".to_string()]);
        st.config_store
            .mutate_config(|cfg| {
                cfg.security.trusted_proxies = vec!["10.0.0.1".to_string()];
                cfg.security.allow_no_auth_hosts = Vec::new();
                Ok(())
            })
            .unwrap();

        // Install a mock pawapp plugin into plugins dir + discover
        let paw_dir = st.working_dir.join("plugins").join("demo_app");
        std::fs::create_dir_all(&paw_dir).unwrap();
        std::fs::write(
            paw_dir.join("plugin.json"),
            r#"{"id":"demo_app","name":"Demo","version":"1.0.0","meta":{"pawapp":true}}"#,
        )
        .unwrap();
        {
            let mut reg = st.plugin_registry.write().unwrap();
            reg.discover(&[st.working_dir.join("plugins")]).unwrap();
        }
        let state = Arc::new(st);

        async fn ws_probe(req: Request) -> CompactJson<Value> {
            let scheme = req
                .extensions()
                .get::<ForwardedScheme>()
                .map(|s| s.0.clone());
            let user = req
                .extensions()
                .get::<AuthenticatedUser>()
                .map(|u| u.0.clone());
            CompactJson(serde_json::json!({"scheme": scheme, "user": user}))
        }

        let inner = Router::new()
            .route(
                "/api/config/theme",
                get(|| async { CompactJson(serde_json::json!({})) }),
            )
            .route("/api/ws/probe", get(ws_probe))
            .route(
                "/api/pawapps/{app_id}/static/{*file}",
                get(|| async { CompactJson(serde_json::json!({"ok": true})) }),
            )
            .with_state(Arc::clone(&state));
        let app = apply_middleware_stack(inner, Arc::clone(&state));

        // 1. CORS wildcard mirrors Origin on preflight OPTIONS without panicking
        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/ws/probe")
                    .header("x-qwenpaw-runtime-token", "rt-tok")
                    .header("origin", "http://127.0.0.1:5173")
                    .header("access-control-request-method", "GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::OK);
        assert_eq!(
            preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("http://127.0.0.1:5173")
        );

        // 2. GET /api/config/theme is public even when auth enabled & no token
        let theme_r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/config/theme")
                    .header("x-qwenpaw-runtime-token", "rt-tok")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(theme_r.status(), StatusCode::OK);

        // 3. Invalid Bearer token -> 401 Invalid or expired token
        let bad_tok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/ws/probe")
                    .header("x-qwenpaw-runtime-token", "rt-tok")
                    .header("authorization", "Bearer bad.token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);
        let bad_b = String::from_utf8(
            bad_tok
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(bad_b, r#"{"detail":"Invalid or expired token"}"#);

        // 4. ?token= query auth + WebSocket Upgrade + TrustedProxyScheme -> scheme = "wss"
        let mut ws_req = Request::builder()
            .uri(format!("/api/ws/probe?token={token}"))
            .header("x-qwenpaw-runtime-token", "rt-tok")
            .header("upgrade", "websocket")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        ws_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], 5000))));
        let ws_r = app.clone().oneshot(ws_req).await.unwrap();
        assert_eq!(ws_r.status(), StatusCode::OK);
        let ws_b: Value =
            serde_json::from_slice(&ws_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(ws_b["scheme"], "wss");
        assert_eq!(ws_b["user"], "admin");

        // 5. Untrusted peer X-Forwarded-Proto=ftp is ignored (scheme=null, status=200)
        let mut untrusted = Request::builder()
            .uri(format!("/api/ws/probe?token={token}"))
            .header("x-qwenpaw-runtime-token", "rt-tok")
            .header("x-forwarded-proto", "ftp")
            .body(Body::empty())
            .unwrap();
        untrusted
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 9], 5000))));
        let ut_r = app.clone().oneshot(untrusted).await.unwrap();
        assert_eq!(ut_r.status(), StatusCode::OK);
        let ut_b: Value =
            serde_json::from_slice(&ut_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(ut_b["scheme"], Value::Null);

        // 6. PawApp scope allows static GET for owned app and blocks other paths
        let paw_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/pawapps/demo_app/static/index.html")
                    .header("x-qwenpaw-runtime-token", "rt-tok")
                    .header("x-qwenpaw-pawapp-scope", "demo_app")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paw_ok.status(), StatusCode::OK);

        let paw_blocked = app
            .oneshot(
                Request::builder()
                    .uri("/api/ws/probe")
                    .header("x-qwenpaw-runtime-token", "rt-tok")
                    .header("x-qwenpaw-pawapp-scope", "demo_app")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paw_blocked.status(), StatusCode::UNAUTHORIZED);
    }
}
