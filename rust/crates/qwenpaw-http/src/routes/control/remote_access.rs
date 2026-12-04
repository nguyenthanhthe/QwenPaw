//! Remote Access Platform login, binding, mobile approval, Relay run sync,
//! and OAuth callback routes (`/api/remote-access/*`, `/callback/{nonce}`).
//!
//! Mirrors `src/qwenpaw/app/routers/remote_access.py` backed by
//! [`AppState::platform_connection`] and [`AppState::relay_runs`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use qwenpaw_hub::{
    EnrollmentState, PlatformRuntimeConnection, RemoteAccessConfig, RemoteOperation,
    RemoteOperationHandler, RemoteOperationResult,
};
use qwenpaw_security::runtime_token_matches;
use qwenpaw_types::constants::EnvVarLoader;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{JsonBody, RequiredFields, ValidatedJson};
use crate::json::CompactJson;
use crate::middleware::ForwardedScheme;
use crate::state::AppState;

const PLATFORM_OAUTH_CLIENT_ID: &str = "qwenpaw-console";
const DESKTOP_APP_ENV: &str = "QWENPAW_DESKTOP_APP";
const DESKTOP_CORS_ORIGINS: &[&str] = &[
    "tauri://localhost",
    "https://tauri.localhost",
    "http://tauri.localhost",
];

/// API routes nested under `/api` (`/api/remote-access/*`).
pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/remote-access/platform",
            get(platform_status).delete(platform_disconnect),
        )
        .route("/remote-access/platform/login", post(platform_login))
        .route("/remote-access/platform/bind", post(platform_bind))
        .route("/remote-access/platform/mobile", post(platform_mobile))
        .route(
            "/remote-access/platform/mobile/{request_id}",
            get(platform_mobile_status).delete(platform_mobile_status),
        )
        .route(
            "/remote-access/platform/mobile/{request_id}/approve",
            post(platform_mobile_approve),
        )
        .route("/remote-access/platform/logout", post(platform_logout))
        .route("/remote-access/relay-runs/{node_id}", post(sync_relay_runs))
}

/// Root-level OAuth callback route (`GET/POST /callback/{nonce}`).
pub fn callback_routes() -> Router<Arc<AppState>> {
    Router::new().route(
        "/callback/{nonce}",
        get(platform_callback_get).post(platform_callback_post),
    )
}

// ---------------------------------------------------------------------------
// Pending PKCE OAuth state per runtime_instance_id
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PendingPlatformOAuth {
    nonce: String,
    oauth_state: String,
    verifier: String,
    redirect_uri: String,
    authorization_url: String,
    platform_url: String,
    node_name: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, Default)]
struct PlatformSessionTokens {
    access_token: String,
    refresh_token: String,
}

fn pending_oauth_store() -> &'static Mutex<HashMap<String, PendingPlatformOAuth>> {
    static STORE: OnceLock<Mutex<HashMap<String, PendingPlatformOAuth>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn platform_sessions_store() -> &'static Mutex<HashMap<String, PlatformSessionTokens>> {
    static STORE: OnceLock<Mutex<HashMap<String, PlatformSessionTokens>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

// ---------------------------------------------------------------------------
// Local operation handler for PlatformRuntimeConnection
// ---------------------------------------------------------------------------

struct DefaultRemoteOperationHandler;

#[async_trait]
impl RemoteOperationHandler for DefaultRemoteOperationHandler {
    async fn handle(&self, op: RemoteOperation) -> qwenpaw_types::Result<RemoteOperationResult> {
        Ok(RemoteOperationResult {
            request_id: op.request_id,
            stream_id: op.stream_id,
            status_code: 200,
            headers: BTreeMap::new(),
            body: Vec::new(),
            error: None,
        })
    }
}

async fn ensure_platform_connection(state: &AppState) -> ApiResult<Arc<PlatformRuntimeConnection>> {
    if let Some(existing) = state.platform_connection.read().await.as_ref() {
        return Ok(Arc::clone(existing));
    }
    let mut guard = state.platform_connection.write().await;
    if let Some(existing) = guard.as_ref() {
        return Ok(Arc::clone(existing));
    }
    let cfg = RemoteAccessConfig {
        platform_url: platform_url_from_env(),
        node_name: "qwenpaw-node".to_string(),
        ..RemoteAccessConfig::default()
    };
    let state_path = state.secret_dir.join("platform-node.json");
    let conn = Arc::new(PlatformRuntimeConnection::new(
        cfg,
        Some(state_path),
        Arc::new(DefaultRemoteOperationHandler),
    )?);
    *guard = Some(Arc::clone(&conn));
    Ok(conn)
}

fn platform_url_from_env() -> String {
    let raw = EnvVarLoader::get_str("QWENPAW_PLATFORM_URL", "https://platform.agentscope.io");
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "https://platform.agentscope.io".to_string()
    } else {
        trimmed.to_string()
    }
}

// ---------------------------------------------------------------------------
// Helpers: base64url, same-origin CSRF check, UUID validation
// ---------------------------------------------------------------------------

fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    matches!(clean, "127.0.0.1" | "localhost" | "::1")
}

fn request_scheme_and_host(
    headers: &HeaderMap,
    fwd_scheme: Option<&Extension<ForwardedScheme>>,
) -> (String, String) {
    let scheme = fwd_scheme
        .map(|Extension(s)| match s.0.as_str() {
            "wss" => "https".to_string(),
            "ws" => "http".to_string(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "http".to_string());
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1:8088")
        .to_string();
    (scheme, host)
}

fn check_same_origin(
    headers: &HeaderMap,
    fwd_scheme: Option<&Extension<ForwardedScheme>>,
) -> ApiResult<()> {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return Ok(());
    };
    let (scheme, host) = request_scheme_and_host(headers, fwd_scheme);
    let host_only = Url::parse(&format!("{scheme}://{host}"))
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    if DESKTOP_CORS_ORIGINS.contains(&origin)
        && EnvVarLoader::get_bool(DESKTOP_APP_ENV, false)
        && is_loopback_host(&host_only)
    {
        return Ok(());
    }
    let expected = format!("{scheme}://{host}");
    if origin != expected {
        return Err(ApiError::forbidden("Invalid request origin"));
    }
    Ok(())
}

fn validate_uuid_param(raw: &str, name: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "uuid_parsing".to_string(),
            loc: vec![
                Value::String("path".to_string()),
                Value::String(name.to_string()),
            ],
            msg: "Input should be a valid UUID".to_string(),
            input: Value::String(raw.to_string()),
        }])
    })
}

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LoginBody {
    name: String,
}

impl RequiredFields for LoginBody {
    fn required_fields() -> &'static [&'static str] {
        &["name"]
    }
}

#[derive(Debug, Deserialize)]
struct ApprovalBody {
    verification_code: String,
}

impl RequiredFields for ApprovalBody {
    fn required_fields() -> &'static [&'static str] {
        &["verification_code"]
    }
}

#[derive(Debug, Serialize)]
struct PlatformStatusResponse {
    status: String,
    platform_url: Option<String>,
    qwenpaw_id: Option<String>,
    name: Option<String>,
    authorization_url: Option<String>,
    node_id: Option<String>,
    account_id: Option<String>,
    account_name: Option<String>,
    logged_in: bool,
    transport_status: String,
}

#[derive(Debug, Serialize)]
struct OkBoolResponse {
    ok: bool,
}

#[derive(Debug, Serialize)]
struct DisconnectResponse {
    remote_cleanup_confirmed: bool,
}

#[derive(Debug, Deserialize, Default)]
struct CallbackParams {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn platform_status(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<PlatformStatusResponse>> {
    let conn = ensure_platform_connection(&state).await?;
    let mut st = conn.status();
    let pending = pending_oauth_store().lock().ok().and_then(|mut g| {
        if let Some(p) = g.get(&state.runtime_instance_id) {
            if p.expires_at > Instant::now() {
                return Some(p.clone());
            }
            g.remove(&state.runtime_instance_id);
        }
        None
    });
    if let Some(p) = pending {
        st.status = "authorization_pending".to_string();
        st.authorization_url = Some(p.authorization_url);
        st.platform_url = Some(p.platform_url);
        if st.name.is_none() {
            st.name = Some(p.node_name);
        }
    }
    let transport_status = if st.status == "connected" && st.node_id.is_some() {
        "online"
    } else {
        "stopped"
    }
    .to_string();

    Ok(CompactJson(PlatformStatusResponse {
        status: st.status,
        platform_url: st.platform_url,
        qwenpaw_id: st.qwenpaw_id,
        name: st.name,
        authorization_url: st.authorization_url,
        node_id: st.node_id,
        account_id: st.account_id,
        account_name: st.account_name,
        logged_in: st.logged_in,
        transport_status,
    }))
}

async fn platform_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    ValidatedJson(body): ValidatedJson<LoginBody>,
) -> ApiResult<CompactJson<EnrollmentState>> {
    check_same_origin(&headers, fwd_scheme.as_ref())?;
    let trimmed_name = body.name.trim();
    if trimmed_name.is_empty() || trimmed_name.chars().count() > 128 {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: if trimmed_name.is_empty() {
                "string_too_short"
            } else {
                "string_too_long"
            }
            .to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("name".to_string()),
            ],
            msg: "name must be between 1 and 128 characters".to_string(),
            input: Value::String(body.name),
        }]));
    }

    let (scheme, host) = request_scheme_and_host(&headers, fwd_scheme.as_ref());
    let origin_url = Url::parse(&format!("{scheme}://{host}"))
        .map_err(|_| ApiError::conflict("Invalid Console callback origin"))?;
    let origin_host = origin_url.host_str().unwrap_or("");
    if origin_url.scheme() != "https"
        && !(origin_url.scheme() == "http" && is_loopback_host(origin_host))
    {
        return Err(ApiError::conflict(
            "Remote Hub Platform login requires HTTPS",
        ));
    }

    let platform_url = platform_url_from_env();
    let conn = ensure_platform_connection(&state).await?;
    let existing = conn.status();
    if let Some(ref current_url) = existing.platform_url {
        if !current_url.trim_end_matches('/').is_empty()
            && current_url.trim_end_matches('/') != platform_url
        {
            return Err(ApiError::conflict("Disconnect the current Platform first"));
        }
    }

    let callback_origin = format!("{scheme}://{host}");
    let mut enrollment = conn
        .start_enrollment(&platform_url, trimmed_name, &callback_origin)
        .map_err(|e| ApiError::conflict(e.to_string()))?;

    let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let oauth_state = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = base64url_nopad(&hasher.finalize());
    let redirect_uri = format!("{callback_origin}/callback/{nonce}");

    let mut auth_url = Url::parse(&format!("{platform_url}/cli/login"))
        .map_err(|e| ApiError::conflict(format!("Invalid platform URL: {e}")))?;
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", PLATFORM_OAUTH_CLIENT_ID)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("state", &oauth_state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "platform:control");
    let authorization_url = auth_url.to_string();

    if let Ok(mut guard) = pending_oauth_store().lock() {
        guard.insert(
            state.runtime_instance_id.clone(),
            PendingPlatformOAuth {
                nonce,
                oauth_state,
                verifier,
                redirect_uri,
                authorization_url: authorization_url.clone(),
                platform_url: platform_url.clone(),
                node_name: trimmed_name.to_string(),
                expires_at: Instant::now() + Duration::from_secs(600),
            },
        );
    }

    enrollment.authorization_url = Some(authorization_url);
    Ok(CompactJson(enrollment))
}

async fn platform_bind(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
) -> ApiResult<CompactJson<EnrollmentState>> {
    check_same_origin(&headers, fwd_scheme.as_ref())?;
    let conn = ensure_platform_connection(&state).await?;
    let st = conn.status();
    if !st.logged_in {
        return Err(ApiError::conflict("Sign in to Platform first"));
    }
    if st.node_id.is_some() {
        return Ok(CompactJson(st));
    }
    let node_id = Uuid::new_v4().to_string();
    let updated = conn
        .complete_enrollment(
            &node_id,
            st.account_id.as_deref().unwrap_or("account"),
            st.account_name.as_deref().unwrap_or("Console User"),
        )
        .map_err(|e| ApiError::conflict(e.to_string()))?;
    Ok(CompactJson(updated))
}

async fn active_platform_session(
    state: &AppState,
    conn: &PlatformRuntimeConnection,
) -> ApiResult<(String, String, String)> {
    let st = conn.status();
    let node_id = st
        .node_id
        .ok_or_else(|| ApiError::conflict("Bind this QwenPaw to Platform first"))?;
    let platform_url = st
        .platform_url
        .filter(|s| !s.is_empty())
        .unwrap_or_else(platform_url_from_env);
    let access_token = platform_sessions_store()
        .lock()
        .ok()
        .and_then(|g| {
            g.get(&state.runtime_instance_id)
                .map(|t| t.access_token.clone())
        })
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::conflict("Sign in to Platform first"))?;
    Ok((platform_url, node_id, access_token))
}

async fn proxy_platform_account_request(
    state: &AppState,
    method: Method,
    platform_url: &str,
    path: &str,
    access_token: &str,
    body: Option<Value>,
) -> ApiResult<Value> {
    let url = format!("{}{path}", platform_url.trim_end_matches('/'));
    let mut req = state
        .http_client
        .request(method, &url)
        .bearer_auth(access_token);
    if let Some(json_body) = body {
        req = req.json(&json_body);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::conflict(format!("Platform request failed: {e}")))?;
    let status = resp.status();
    let payload: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    if !status.is_success() {
        let code = if status.as_u16() == 401 {
            axum::http::StatusCode::CONFLICT
        } else {
            axum::http::StatusCode::from_u16(status.as_u16())
                .unwrap_or(axum::http::StatusCode::BAD_GATEWAY)
        };
        let msg = payload
            .get("message")
            .or_else(|| payload.get("detail"))
            .and_then(Value::as_str)
            .unwrap_or("Platform error");
        return Err(ApiError::with_message(code, msg));
    }
    Ok(payload.get("data").cloned().unwrap_or(payload))
}

async fn platform_mobile(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
) -> ApiResult<CompactJson<Value>> {
    check_same_origin(&headers, fwd_scheme.as_ref())?;
    let conn = ensure_platform_connection(&state).await?;
    let (platform_url, node_id, access_token) = active_platform_session(&state, &conn).await?;
    let mut data = proxy_platform_account_request(
        &state,
        Method::POST,
        &platform_url,
        "/api/v1/qwenpaw-web/login-requests",
        &access_token,
        Some(json!({ "node_id": node_id })),
    )
    .await?;
    if let Some(obj) = data.as_object_mut() {
        if let Some(ticket) = obj
            .remove("ticket")
            .and_then(|v| v.as_str().map(str::to_string))
        {
            let url = format!(
                "{}/m/?node_id={node_id}#ticket={ticket}",
                platform_url.trim_end_matches('/')
            );
            obj.insert("url".to_string(), Value::String(url));
        }
    }
    Ok(CompactJson(data))
}

async fn platform_mobile_status(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath(request_id): AxumPath<String>,
) -> ApiResult<CompactJson<Value>> {
    check_same_origin(&headers, fwd_scheme.as_ref())?;
    let rid = validate_uuid_param(&request_id, "request_id")?;
    let conn = ensure_platform_connection(&state).await?;
    let (platform_url, _, access_token) = active_platform_session(&state, &conn).await?;
    let data = proxy_platform_account_request(
        &state,
        method,
        &platform_url,
        &format!("/api/v1/qwenpaw-web/login-requests/{rid}"),
        &access_token,
        None,
    )
    .await?;
    Ok(CompactJson(data))
}

async fn platform_mobile_approve(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath(request_id): AxumPath<String>,
    ValidatedJson(body): ValidatedJson<ApprovalBody>,
) -> ApiResult<CompactJson<Value>> {
    check_same_origin(&headers, fwd_scheme.as_ref())?;
    let rid = validate_uuid_param(&request_id, "request_id")?;
    if body.verification_code.len() != 6
        || !body.verification_code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "string_pattern_mismatch".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("verification_code".to_string()),
            ],
            msg: "String should match pattern '^\\d{6}$'".to_string(),
            input: Value::String(body.verification_code),
        }]));
    }
    let conn = ensure_platform_connection(&state).await?;
    let (platform_url, _, access_token) = active_platform_session(&state, &conn).await?;
    let data = proxy_platform_account_request(
        &state,
        Method::POST,
        &platform_url,
        &format!("/api/v1/qwenpaw-web/login-requests/{rid}/approve"),
        &access_token,
        Some(json!({ "verification_code": body.verification_code })),
    )
    .await?;
    Ok(CompactJson(data))
}

async fn platform_logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
) -> ApiResult<CompactJson<OkBoolResponse>> {
    check_same_origin(&headers, fwd_scheme.as_ref())?;
    if let Ok(mut guard) = pending_oauth_store().lock() {
        guard.remove(&state.runtime_instance_id);
    }
    let tokens = platform_sessions_store()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(&state.runtime_instance_id));
    if let Some(tok) = tokens {
        let conn = ensure_platform_connection(&state).await?;
        let platform_url = conn
            .status()
            .platform_url
            .unwrap_or_else(platform_url_from_env);
        if !tok.refresh_token.is_empty() {
            let _ = state
                .http_client
                .post(format!(
                    "{}/api/cli/v1/oauth/revoke",
                    platform_url.trim_end_matches('/')
                ))
                .json(&json!({
                    "token": tok.refresh_token,
                    "token_type_hint": "refresh_token",
                }))
                .send()
                .await;
        }
        if !tok.access_token.is_empty() {
            let _ = state
                .http_client
                .post(format!(
                    "{}/api/v1/auth/logout",
                    platform_url.trim_end_matches('/')
                ))
                .bearer_auth(&tok.access_token)
                .json(&json!({}))
                .send()
                .await;
        }
    }
    Ok(CompactJson(OkBoolResponse { ok: true }))
}

async fn platform_disconnect(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
) -> ApiResult<CompactJson<DisconnectResponse>> {
    check_same_origin(&headers, fwd_scheme.as_ref())?;
    if let Ok(mut guard) = pending_oauth_store().lock() {
        guard.remove(&state.runtime_instance_id);
    }
    let tokens = platform_sessions_store()
        .lock()
        .ok()
        .and_then(|mut g| g.remove(&state.runtime_instance_id));
    let conn = ensure_platform_connection(&state).await?;
    let prev = conn.status();
    conn.disconnect()
        .map_err(|_| ApiError::conflict("Could not remove the local Platform binding"))?;

    let mut confirmed = prev.node_id.is_none();
    if let (Some(node_id), Some(tok)) = (prev.node_id, tokens) {
        if !tok.access_token.is_empty() {
            let base = prev.platform_url.unwrap_or_else(platform_url_from_env);
            let res = state
                .http_client
                .delete(format!(
                    "{}/api/v1/qwenpaw-relay/nodes/{node_id}",
                    base.trim_end_matches('/')
                ))
                .bearer_auth(&tok.access_token)
                .send()
                .await;
            confirmed = res
                .map(|r| r.status().is_success() || r.status().as_u16() == 404)
                .unwrap_or(false);
        }
    }

    Ok(CompactJson(DisconnectResponse {
        remote_cleanup_confirmed: confirmed,
    }))
}

async fn sync_relay_runs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<String>,
    JsonBody(finished): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<BTreeMap<String, Vec<String>>>> {
    let nid = validate_uuid_param(&node_id, "node_id")?;
    let expected = state.runtime_internal_token();
    let supplied = headers
        .get("x-qwenpaw-runtime-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !runtime_token_matches(&expected, supplied) {
        return Err(ApiError::forbidden("Invalid Runtime token"));
    }

    let mut runs = state
        .relay_runs
        .lock()
        .map_err(|_| ApiError::internal("relay_runs lock poisoned"))?;
    runs.select_node(&nid.to_string());
    runs.acknowledge(&finished);
    Ok(CompactJson(runs.report()))
}

async fn complete_callback(
    state: &AppState,
    nonce: &str,
    oauth_state: Option<String>,
    code: Option<String>,
) -> ApiResult<Response> {
    let mut missing = Vec::new();
    let Some(state_val) = oauth_state.filter(|s| !s.is_empty()) else {
        missing.push(ValidationErrorItem {
            error_type: "missing".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("state".to_string()),
            ],
            msg: "Field required".to_string(),
            input: Value::Null,
        });
        if code.as_deref().is_none_or(str::is_empty) {
            missing.push(ValidationErrorItem {
                error_type: "missing".to_string(),
                loc: vec![
                    Value::String("query".to_string()),
                    Value::String("code".to_string()),
                ],
                msg: "Field required".to_string(),
                input: Value::Null,
            });
        }
        return Err(ApiError::validation(missing));
    };
    let Some(code_val) = code.filter(|s| !s.is_empty()) else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "missing".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("code".to_string()),
            ],
            msg: "Field required".to_string(),
            input: Value::Null,
        }]));
    };

    let pending = {
        let mut guard = pending_oauth_store()
            .lock()
            .map_err(|_| ApiError::internal("pending oauth lock poisoned"))?;
        let Some(p) = guard.get(&state.runtime_instance_id).cloned() else {
            return Err(ApiError::conflict(
                "Invalid or expired Platform authorization",
            ));
        };
        if p.expires_at <= Instant::now()
            || !ct_eq_str(&p.nonce, nonce)
            || !ct_eq_str(&p.oauth_state, &state_val)
        {
            return Err(ApiError::conflict(
                "Invalid or expired Platform authorization",
            ));
        }
        guard.remove(&state.runtime_instance_id);
        p
    };

    let token_url = format!(
        "{}/api/cli/v1/oauth/token",
        pending.platform_url.trim_end_matches('/')
    );
    let token_resp = state
        .http_client
        .post(&token_url)
        .json(&json!({
            "grant_type": "authorization_code",
            "client_id": PLATFORM_OAUTH_CLIENT_ID,
            "code": code_val,
            "redirect_uri": pending.redirect_uri,
            "code_verifier": pending.verifier,
        }))
        .send()
        .await
        .map_err(|e| ApiError::conflict(format!("OAuth token exchange failed: {e}")))?;

    if !token_resp.status().is_success() {
        return Err(ApiError::conflict(format!(
            "OAuth token exchange returned HTTP {}",
            token_resp.status().as_u16()
        )));
    }
    let payload: Value = token_resp
        .json()
        .await
        .map_err(|e| ApiError::conflict(format!("Invalid OAuth token JSON: {e}")))?;

    let access_token = payload
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let refresh_token = payload
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let account_id = payload
        .get("user_id")
        .or_else(|| payload.get("sub"))
        .and_then(Value::as_str)
        .unwrap_or("platform-user")
        .to_string();
    let account_name = payload
        .get("display_name")
        .or_else(|| payload.get("name"))
        .and_then(Value::as_str)
        .unwrap_or(&pending.node_name)
        .to_string();
    let node_id = payload
        .get("node_id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    if let Ok(mut sessions) = platform_sessions_store().lock() {
        sessions.insert(
            state.runtime_instance_id.clone(),
            PlatformSessionTokens {
                access_token,
                refresh_token,
            },
        );
    }

    let conn = ensure_platform_connection(state).await?;
    conn.complete_enrollment(&node_id, &account_id, &account_name)
        .map_err(|e| ApiError::conflict(e.to_string()))?;

    let mut resp = (
        StatusCode::OK,
        Html(
            "<!doctype html><meta charset=utf-8><title>QwenPaw Platform</title><p>Platform connected. Return to QwenPaw.</p>",
        ),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn platform_callback_get(
    State(state): State<Arc<AppState>>,
    AxumPath(nonce): AxumPath<String>,
    Query(params): Query<CallbackParams>,
) -> ApiResult<Response> {
    complete_callback(&state, &nonce, params.state, params.code).await
}

async fn platform_callback_post(
    State(state): State<Arc<AppState>>,
    AxumPath(nonce): AxumPath<String>,
    Query(query): Query<CallbackParams>,
    body: Bytes,
) -> ApiResult<Response> {
    let mut state_val = query.state;
    let mut code_val = query.code;
    if !body.is_empty() {
        if let Ok(val) = serde_json::from_slice::<CallbackParams>(&body) {
            state_val = state_val.or(val.state);
            code_val = code_val.or(val.code);
        } else {
            for (k, v) in url::form_urlencoded::parse(&body) {
                if k == "state" && state_val.is_none() {
                    state_val = Some(v.into_owned());
                } else if k == "code" && code_val.is_none() {
                    code_val = Some(v.into_owned());
                }
            }
        }
    }
    complete_callback(&state, &nonce, state_val, code_val).await
}
