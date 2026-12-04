//! User profile avatar, community platform connection, community posts/drafts/media
//! proxy, and redacted diagnostic report routes.
//!
//! Mirrors `src/qwenpaw/app/routers/{avatars,community,community_connection,community_report}.py`
//! and `src/qwenpaw/user_assets/avatar_routes.py`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use chrono::Utc;
use qwenpaw_agent::{redact_secrets, ModelFactory};
use qwenpaw_providers::ChatRequest;
use qwenpaw_types::{Message as ChatMessage, QwenPawError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{parse_json_body, validate_required_fields, JsonBody, PathParamMap};
use crate::json::{compact_json_response, CompactJson};
use crate::routes::ops::plugins::ensure_builtin_hub_plugins_seeded;
use crate::state::{resolve_agent_workspace, AppState};

const AVATAR_OWNER: &str = "console";
const AVATAR_MAX_BYTES: usize = 2 * 1024 * 1024;
const PLATFORM_BASE_URL: &str = "https://platform.agentscope.io";
const COMMUNITY_AUTH_TTL_SECS: f64 = 300.0;
const BODY_MEDIA_LIMIT: usize = 500 * 1024 * 1024;
const COMMENT_MEDIA_LIMIT: usize = 10 * 1024 * 1024;
const VALID_MESSAGE_TYPES: &[&str] = &[
    "comments",
    "mentions",
    "interactions",
    "feedback",
    "notifications",
];

// ---------------------------------------------------------------------------
// Sub-routers
// ---------------------------------------------------------------------------

/// Build `/profile/avatars*` routes.
pub fn avatars_router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/profile/avatars",
            get(get_avatars)
                .post(upload_avatar)
                .layer(DefaultBodyLimit::max(AVATAR_MAX_BYTES + 1024)),
        )
        .route("/profile/avatars/selection", put(select_avatar))
        .route("/profile/avatars/{identifier}", get(get_avatar_image))
}

/// Build `/community/connection*` routes.
pub fn connection_router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/community/connection",
            get(get_connection_status).delete(disconnect_community),
        )
        .route(
            "/community/connection/password",
            post(connect_with_password).delete(clear_saved_password),
        )
        .route("/community/connection/start", post(start_connection))
        .route(
            "/community/connection/authorization/{flow_id}",
            get(get_authorization_status).delete(cancel_authorization),
        )
        .route(
            "/community/connection/sync",
            patch(update_sync_settings).post(sync_community),
        )
}

/// Build `/community/*` proxy & feedback-link routes.
pub fn community_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/community/feedback-link", post(feedback_link))
        .route(
            "/community/posts",
            get(community_posts).post(publish_community_post),
        )
        .route(
            "/community/posts/{post_id}",
            get(community_post)
                .put(edit_community_post)
                .delete(delete_community_post),
        )
        .route(
            "/community/posts/{post_id}/comments",
            get(community_comments).post(post_community_comment),
        )
        .route(
            "/community/posts/{post_id}/interactions/{action}",
            post(interact_with_community_post),
        )
        .route(
            "/community/posts/{post_id}/comments/{comment_id}/accept",
            post(accept_community_comment).delete(unaccept_community_comment),
        )
        .route(
            "/community/posts/{post_id}/resources",
            get(community_post_resources),
        )
        .route(
            "/community/comments/{comment_id}/like",
            post(like_community_comment),
        )
        .route(
            "/community/media",
            post(community_media_upload).layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/community/media/{media_id}",
            delete(community_media_delete),
        )
        .route("/community/media/screenshot", post(upload_community_image))
        .route("/community/skills/{skill_id}", get(community_related_skill))
        .route(
            "/community/plugins/{plugin_id}",
            get(community_related_plugin),
        )
        .route(
            "/community/drafts",
            get(community_drafts).put(save_community_draft),
        )
        .route(
            "/community/drafts/{draft_id}",
            get(community_draft).delete(delete_community_draft),
        )
}

/// Build `/community/report/*` diagnostic & report drafting routes.
pub fn report_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/community/report/generate", post(generate_report))
        .route("/community/report/resources", get(report_resources))
        .route("/community/report/diagnostics", post(collect_diagnostics))
}

// ---------------------------------------------------------------------------
// Avatar Handlers (/profile/avatars*)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AvatarSelectionReq {
    #[serde(default)]
    image_id: Option<String>,
}

async fn get_avatars(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<crate::state::AvatarProfile>> {
    let store = Arc::clone(&state.avatar_store);
    let profile = tokio::task::spawn_blocking(move || store.profile(AVATAR_OWNER))
        .await
        .map_err(|e| ApiError::internal(format!("Avatar join error: {e}")))??;
    Ok(CompactJson(profile))
}

async fn upload_avatar(State(state): State<Arc<AppState>>, req: Request) -> ApiResult<Response> {
    let bytes = axum::body::to_bytes(req.into_body(), AVATAR_MAX_BYTES + 1)
        .await
        .map_err(|_| {
            ApiError::with_message(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("Avatar exceeds {AVATAR_MAX_BYTES} bytes"),
            )
        })?;
    if bytes.len() > AVATAR_MAX_BYTES {
        return Err(ApiError::with_message(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("Avatar exceeds {AVATAR_MAX_BYTES} bytes"),
        ));
    }

    let store = Arc::clone(&state.avatar_store);
    let raw_vec = bytes.to_vec();
    let res = tokio::task::spawn_blocking(move || store.upload(AVATAR_OWNER, &raw_vec))
        .await
        .map_err(|e| ApiError::internal(format!("Avatar upload join error: {e}")))?;

    match res {
        Ok(profile) => Ok(compact_json_response(StatusCode::OK, &profile)),
        Err(QwenPawError::Validation(msg)) => Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            msg,
        )),
        Err(e) => Err(ApiError::from(e)),
    }
}

async fn select_avatar(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<crate::state::AvatarProfile>> {
    let req: AvatarSelectionReq = serde_json::from_value(raw.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: e.to_string(),
            input: raw.clone(),
        }])
    })?;
    if let Some(ref id) = req.image_id {
        if id.len() > 64 {
            return Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "string_too_long".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("image_id".to_string()),
                ],
                msg: "String should have at most 64 characters".to_string(),
                input: raw,
            }]));
        }
    }

    let store = Arc::clone(&state.avatar_store);
    let id_opt = req.image_id.clone();
    let res = tokio::task::spawn_blocking(move || store.select(AVATAR_OWNER, id_opt.as_deref()))
        .await
        .map_err(|e| ApiError::internal(format!("Avatar select join error: {e}")))?;

    match res {
        Ok(profile) => Ok(CompactJson(profile)),
        Err(QwenPawError::NotFound(_)) => Err(ApiError::not_found_detail("Avatar not found")),
        Err(e) => Err(ApiError::from(e)),
    }
}

async fn get_avatar_image(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<Response> {
    let identifier = params.require("identifier")?.to_string();
    let store = Arc::clone(&state.avatar_store);
    let res = tokio::task::spawn_blocking(move || store.image(AVATAR_OWNER, &identifier))
        .await
        .map_err(|e| ApiError::internal(format!("Avatar image join error: {e}")))?;

    let (data, mime) = match res {
        Ok(pair) => pair,
        Err(QwenPawError::NotFound(_)) => {
            return Err(ApiError::not_found_detail("Avatar not found"));
        }
        Err(e) => return Err(ApiError::from(e)),
    };

    let mut resp = Response::new(Body::from(data));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(&mime) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp.headers_mut().insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Community State & PKCE Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedCommunityConnection {
    account_id: String,
    #[serde(default)]
    connection_id: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default = "default_true")]
    sync_enabled: bool,
    #[serde(default = "default_message_types")]
    message_types: Vec<String>,
    #[serde(default)]
    saved_account: Option<String>,
    #[serde(default)]
    password_saved: bool,
    #[serde(default)]
    credential_state: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_message_types() -> Vec<String> {
    VALID_MESSAGE_TYPES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedCommunitySync {
    #[serde(default)]
    last_success_at: Option<f64>,
    #[serde(default)]
    last_error: Option<String>,
    #[serde(default)]
    cursor: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedCommunityState {
    #[serde(default)]
    connection: Option<PersistedCommunityConnection>,
    #[serde(default)]
    sync: PersistedCommunitySync,
    #[serde(default)]
    events: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
struct AuthFlowRecord {
    flow_id: String,
    authorize_url: String,
    expires_at: f64,
    #[allow(dead_code)]
    code_verifier: String,
    status: String,
}

fn auth_flows() -> &'static Mutex<HashMap<String, AuthFlowRecord>> {
    static FLOWS: OnceLock<Mutex<HashMap<String, AuthFlowRecord>>> = OnceLock::new();
    FLOWS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn community_state_path(state: &AppState) -> PathBuf {
    state.working_dir.join("community").join("state.json")
}

fn load_community_state(state: &AppState) -> PersistedCommunityState {
    let path = community_state_path(state);
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_community_state(state: &AppState, store: &PersistedCommunityState) -> ApiResult<()> {
    let path = community_state_path(state);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(QwenPawError::from)?;
    }
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| ApiError::internal(format!("Community state serialize error: {e}")))?;
    fs::write(path, bytes).map_err(QwenPawError::from)?;
    Ok(())
}

fn base64url_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn decode_base64_strict(input: &str) -> Option<Vec<u8>> {
    let clean: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let bytes = clean.as_bytes();
    let (chunks, rem) = bytes.as_chunks::<4>();
    if !rem.is_empty() {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let pad = if chunk[2] == b'=' && chunk[3] == b'=' {
            2
        } else if chunk[3] == b'=' {
            1
        } else {
            0
        };
        if pad > 0 && !is_last {
            return None;
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if pad == 2 { 0 } else { val(chunk[2])? };
        let d = if pad >= 1 { 0 } else { val(chunk[3])? };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((triple & 0xff) as u8);
        }
    }
    Some(out)
}

fn is_local_community_request(state: &AppState, req: &Request) -> bool {
    if !state.runtime_internal_token().is_empty() {
        return false;
    }
    let peer_ok = if let Some(ci) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        ci.0.ip().is_loopback()
    } else if let Some(sa) = req.extensions().get::<SocketAddr>() {
        sa.ip().is_loopback()
    } else if let Some(ip) = req.extensions().get::<IpAddr>() {
        ip.is_loopback()
    } else {
        true
    };
    if !peer_ok {
        return false;
    }
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        let allowed_tauri = matches!(
            origin,
            "tauri://localhost" | "http://tauri.localhost" | "https://tauri.localhost"
        );
        if !allowed_tauri {
            let Ok(parsed) = url::Url::parse(origin) else {
                return false;
            };
            let host = parsed.host_str().unwrap_or("");
            if !matches!(host, "localhost" | "127.0.0.1" | "::1")
                || !matches!(parsed.scheme(), "http" | "https" | "tauri")
            {
                return false;
            }
        }
    }
    true
}

fn community_messages_enabled() -> bool {
    std::env::var("QWENPAW_COMMUNITY_MESSAGES_ENABLED")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(true)
}

fn community_client_id() -> String {
    std::env::var("QWENPAW_COMMUNITY_CLIENT_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "agentscope-platform-cli".to_string())
}

fn community_scopes() -> String {
    std::env::var("QWENPAW_COMMUNITY_SCOPES")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "platform:control".to_string())
}

fn build_connection_status_json(
    store: &PersistedCommunityState,
    local: bool,
    active_flow: Option<&AuthFlowRecord>,
) -> Value {
    let client_id = community_client_id();
    let scopes = community_scopes();
    let configured = !client_id.is_empty() && !scopes.is_empty();
    let messages_enabled = community_messages_enabled();

    let status = if let Some(ref conn) = store.connection {
        if store.sync.last_error.as_deref() == Some("authorization_expired") {
            "expired"
        } else if !conn.account_id.is_empty() {
            "connected"
        } else {
            "disconnected"
        }
    } else if !configured {
        "not_configured"
    } else if active_flow.is_some() {
        "authorizing"
    } else if !local {
        "unsupported_remote"
    } else {
        "disconnected"
    };

    let account = store.connection.as_ref().map(|c| {
        json!({
            "id": c.account_id,
            "display_name": if c.display_name.is_empty() { c.account_id.clone() } else { c.display_name.clone() },
            "avatar_url": c.avatar_url,
        })
    });

    let authorization = active_flow.map(|f| {
        json!({
            "flow_id": f.flow_id,
            "authorize_url": f.authorize_url,
            "expires_at": f.expires_at,
        })
    });

    json!({
        "status": status,
        "account": account,
        "message_types": store.connection.as_ref().map(|c| c.message_types.clone()).unwrap_or_else(default_message_types),
        "sync_enabled": store.connection.as_ref().map(|c| c.sync_enabled).unwrap_or(true),
        "messages_enabled": messages_enabled,
        "last_success_at": store.sync.last_success_at,
        "last_error": store.sync.last_error,
        "authorization": authorization,
        "configured": configured,
        "local_login_supported": local,
        "connection_available": configured && (local || store.connection.is_some()),
        "password_login_supported": true,
        "saved_account": store.connection.as_ref().and_then(|c| c.saved_account.clone()),
        "password_saved": store.connection.as_ref().is_some_and(|c| c.password_saved),
        "credential_state": store.connection.as_ref().and_then(|c| c.credential_state.clone()),
    })
}

fn current_active_flow() -> Option<AuthFlowRecord> {
    let now = now_secs();
    let mut guard = auth_flows().lock().ok()?;
    guard.retain(|_, f| f.expires_at > now && f.status == "authorizing");
    guard.values().next().cloned()
}

// ---------------------------------------------------------------------------
// Community Connection Handlers (/community/connection*)
// ---------------------------------------------------------------------------

async fn get_connection_status(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> CompactJson<Value> {
    let local = is_local_community_request(&state, &req);
    let store = load_community_state(&state);
    let flow = current_active_flow();
    CompactJson(build_connection_status_json(&store, local, flow.as_ref()))
}

async fn start_connection(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<CompactJson<Value>> {
    if !is_local_community_request(&state, &req) {
        return Err(ApiError::conflict("unsupported_remote"));
    }
    let client_id = community_client_id();
    let scopes = community_scopes();
    if client_id.is_empty() || scopes.is_empty() {
        return Err(ApiError::conflict("not_configured"));
    }

    let flow_id = Uuid::new_v4().simple().to_string();
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = base64url_nopad(&Sha256::digest(verifier.as_bytes()));
    let expires_at = now_secs() + COMMUNITY_AUTH_TTL_SECS;
    let authorize_url = url::Url::parse_with_params(
        &format!("{PLATFORM_BASE_URL}/oauth/authorize"),
        &[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("scope", scopes.as_str()),
            ("state", flow_id.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ],
    )
    .map(|u| u.to_string())
    .unwrap_or_else(|_| format!("{PLATFORM_BASE_URL}/oauth/authorize?state={flow_id}"));

    let record = AuthFlowRecord {
        flow_id: flow_id.clone(),
        authorize_url: authorize_url.clone(),
        expires_at,
        code_verifier: verifier,
        status: "authorizing".to_string(),
    };
    if let Ok(mut guard) = auth_flows().lock() {
        guard.insert(flow_id.clone(), record);
    }

    Ok(CompactJson(json!({
        "flow_id": flow_id,
        "authorize_url": authorize_url,
        "expires_at": expires_at,
    })))
}

async fn get_authorization_status(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    req: Request,
) -> ApiResult<CompactJson<Value>> {
    let flow_id = params.require("flow_id")?;
    let local = is_local_community_request(&state, &req);
    let flow = auth_flows()
        .lock()
        .ok()
        .and_then(|g| g.get(flow_id).cloned())
        .ok_or_else(|| ApiError::not_found_detail("authorization_not_found"))?;
    let store = load_community_state(&state);
    Ok(CompactJson(build_connection_status_json(
        &store,
        local,
        Some(&flow),
    )))
}

async fn cancel_authorization(params: PathParamMap) -> ApiResult<CompactJson<Value>> {
    let flow_id = params.require("flow_id")?;
    if let Ok(mut guard) = auth_flows().lock() {
        guard.remove(flow_id);
    }
    Ok(CompactJson(json!({"cancelled": true})))
}

async fn connect_with_password(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<CompactJson<Value>> {
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let media_type = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type != "application/json" {
        return Err(ApiError::with_message(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "json_content_type_required",
        ));
    }

    let local = is_local_community_request(&state, &req);
    let bytes = axum::body::to_bytes(req.into_body(), 256 * 1024)
        .await
        .map_err(|_| {
            ApiError::with_message(StatusCode::UNPROCESSABLE_ENTITY, "credentials_required")
        })?;
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| {
        ApiError::with_message(StatusCode::UNPROCESSABLE_ENTITY, "credentials_required")
    })?;

    let account = body
        .get("account")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::with_message(StatusCode::UNPROCESSABLE_ENTITY, "credentials_required")
        })?
        .to_string();
    let password = body
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if password.is_empty() {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "credentials_required",
        ));
    }

    // Attempt password login against Platform when reachable; preserve sanitized error semantics.
    let login_url = format!("{PLATFORM_BASE_URL}/api/v1/auth/login");
    let resp = state
        .http_client
        .post(&login_url)
        .json(&json!({ "account": account, "password": password }))
        .send()
        .await
        .map_err(|_| ApiError::with_message(StatusCode::BAD_GATEWAY, "platform_unreachable"))?;

    if !resp.status().is_success() {
        let code = if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            StatusCode::CONFLICT
        } else {
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
        };
        return Err(ApiError::with_message(code, "invalid_credentials"));
    }

    let payload: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    let data = payload.get("data").unwrap_or(&payload);
    let account_id = data
        .get("user_id")
        .or_else(|| data.get("id"))
        .and_then(Value::as_str)
        .unwrap_or(&account)
        .to_string();
    let display_name = data
        .get("display_name")
        .or_else(|| data.get("nickname"))
        .and_then(Value::as_str)
        .unwrap_or(&account)
        .to_string();
    let token = data
        .get("access_token")
        .or_else(|| data.get("token"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut store = load_community_state(&state);
    store.connection = Some(PersistedCommunityConnection {
        account_id,
        connection_id: Uuid::new_v4().to_string(),
        display_name,
        avatar_url: data
            .get("avatar_url")
            .and_then(Value::as_str)
            .map(str::to_string),
        access_token: token,
        sync_enabled: true,
        message_types: default_message_types(),
        saved_account: Some(account),
        password_saved: true,
        credential_state: Some("active".to_string()),
    });
    store.sync.last_error = None;
    store.sync.last_success_at = Some(now_secs());
    save_community_state(&state, &store)?;

    {
        let mut cs = state.community_state.write().await;
        cs.connected = true;
        cs.last_checked_at = Some(Utc::now());
        cs.last_error = None;
    }

    Ok(CompactJson(build_connection_status_json(
        &store, local, None,
    )))
}

async fn clear_saved_password(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<CompactJson<Value>> {
    let local = is_local_community_request(&state, &req);
    let mut store = load_community_state(&state);
    if let Some(ref mut conn) = store.connection {
        conn.password_saved = false;
        conn.credential_state = Some("cleared".to_string());
    }
    save_community_state(&state, &store)?;
    Ok(CompactJson(build_connection_status_json(
        &store, local, None,
    )))
}

async fn disconnect_community(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<CompactJson<Value>> {
    let local = is_local_community_request(&state, &req);
    let store = PersistedCommunityState::default();
    save_community_state(&state, &store)?;
    {
        let mut cs = state.community_state.write().await;
        cs.connected = false;
        cs.last_checked_at = Some(Utc::now());
        cs.last_error = None;
    }
    Ok(CompactJson(build_connection_status_json(
        &store, local, None,
    )))
}

#[derive(Debug, Deserialize)]
struct SyncSettingsReq {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    message_types: Option<Vec<String>>,
}

async fn update_sync_settings(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<CompactJson<Value>> {
    let local = is_local_community_request(&state, &req);
    let bytes = axum::body::to_bytes(req.into_body(), 128 * 1024)
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid body: {e}")))?;
    let body: SyncSettingsReq = parse_json_body(&bytes)?;
    if let Some(ref types) = body.message_types {
        for t in types {
            if !VALID_MESSAGE_TYPES.contains(&t.as_str()) {
                return Err(ApiError::validation(vec![ValidationErrorItem {
                    error_type: "literal_error".to_string(),
                    loc: vec![
                        Value::String("body".to_string()),
                        Value::String("message_types".to_string()),
                    ],
                    msg: format!("Unsupported message_type '{t}'"),
                    input: json!(t),
                }]));
            }
        }
    }

    let mut store = load_community_state(&state);
    if let Some(ref mut conn) = store.connection {
        if let Some(en) = body.enabled {
            conn.sync_enabled = en;
        }
        if let Some(types) = body.message_types {
            conn.message_types = types;
        }
        save_community_state(&state, &store)?;
    }

    Ok(CompactJson(build_connection_status_json(
        &store, local, None,
    )))
}

async fn sync_community(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<CompactJson<Value>> {
    let local = is_local_community_request(&state, &req);
    let mut store = load_community_state(&state);
    if store.connection.is_none() {
        return Err(ApiError::conflict("community_login_required"));
    }
    store.sync.last_success_at = Some(now_secs());
    store.sync.last_error = None;
    save_community_state(&state, &store)?;
    Ok(CompactJson(build_connection_status_json(
        &store, local, None,
    )))
}

// ---------------------------------------------------------------------------
// Community Posts / Comments / Drafts / Media / Feedback-Link Handlers
// ---------------------------------------------------------------------------

fn is_valid_community_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn require_community_id(id: &str, name: &str) -> ApiResult<()> {
    if !is_valid_community_id(id) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "string_pattern_mismatch".to_string(),
            loc: vec![
                Value::String("path".to_string()),
                Value::String(name.to_string()),
            ],
            msg: "String should match pattern '^[A-Za-z0-9_-]{1,128}$'".to_string(),
            input: json!(id),
        }]));
    }
    Ok(())
}

fn active_community_token(state: &AppState, account_id: Option<&str>) -> ApiResult<Option<String>> {
    let store = load_community_state(state);
    let Some(conn) = store.connection else {
        if account_id.is_some() {
            return Err(ApiError::conflict("community_login_required"));
        }
        return Ok(None);
    };
    if let Some(aid) = account_id {
        if conn.account_id != aid {
            return Err(ApiError::conflict("connection_changed"));
        }
    }
    Ok(conn.access_token)
}

async fn platform_proxy(
    state: &AppState,
    method: reqwest::Method,
    path: &str,
    query: Option<&[(String, String)]>,
    json_body: Option<&Value>,
    account_id: Option<&str>,
) -> ApiResult<Value> {
    let token = active_community_token(state, account_id)?;
    let url = format!("{PLATFORM_BASE_URL}{path}");
    let mut builder = state.http_client.request(method, &url);
    if let Some(q) = query {
        builder = builder.query(q);
    }
    if let Some(tok) = token {
        builder = builder.bearer_auth(tok);
    }
    if let Some(body) = json_body {
        builder = builder.json(body);
    }
    let resp = builder
        .send()
        .await
        .map_err(|_| ApiError::with_message(StatusCode::BAD_GATEWAY, "platform_unreachable"))?;
    let st = resp.status();
    if !st.is_success() {
        let code = if st == reqwest::StatusCode::UNAUTHORIZED {
            StatusCode::CONFLICT
        } else {
            StatusCode::from_u16(st.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY)
        };
        return Err(ApiError::with_message(
            code,
            format!("platform_http_{}", st.as_u16()),
        ));
    }
    let body: Value = resp.json().await.map_err(|_| {
        ApiError::with_message(StatusCode::BAD_GATEWAY, "invalid_platform_response")
    })?;
    Ok(body.get("data").cloned().unwrap_or(body))
}

async fn feedback_link(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_required_fields(&raw, &["origin"])?;
    let origin = raw
        .get("origin")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ApiError::validation(vec![ValidationErrorItem {
                error_type: "model_attributes_type".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("origin".to_string()),
                ],
                msg: "Input should be a valid object".to_string(),
                input: raw.clone(),
            }])
        })?;
    let rtype = origin
        .get("resource_type")
        .and_then(Value::as_str)
        .unwrap_or("");
    let rid = origin
        .get("resource_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let source = origin.get("source").and_then(Value::as_str).unwrap_or("");
    if !matches!(rtype, "skill" | "plugin" | "app") || rid.is_empty() || source.is_empty() {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("origin".to_string()),
            ],
            msg: "A verified platform installation is required".to_string(),
            input: raw,
        }]));
    }
    let collection = if rtype == "skill" {
        "skills"
    } else {
        "plugins"
    };
    let detail_url = format!("{PLATFORM_BASE_URL}/api/v1/{collection}/{rid}");
    let resp = state
        .http_client
        .get(&detail_url)
        .send()
        .await
        .map_err(|_| {
            ApiError::with_message(
                StatusCode::BAD_GATEWAY,
                "Could not reach the community. Please try again.",
            )
        })?;
    if !resp.status().is_success() {
        let st = if resp.status() == reqwest::StatusCode::NOT_FOUND {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::BAD_GATEWAY
        };
        return Err(ApiError::with_message(
            st,
            "The community resource is unavailable. Please try again.",
        ));
    }
    let query_param = if rtype == "skill" {
        "relatedSkillId"
    } else {
        "relatedPluginId"
    };
    Ok(CompactJson(json!({
        "url": format!("{PLATFORM_BASE_URL}/community/ask?{query_param}={rid}"),
    })))
}

#[derive(Debug, Default, Deserialize)]
struct PostsQuery {
    #[serde(default = "default_one")]
    page: u32,
    #[serde(default)]
    keyword: String,
    #[serde(default = "default_all")]
    post_type: String,
    #[serde(default = "default_recommended")]
    sort: String,
}

fn default_one() -> u32 {
    1
}
fn default_all() -> String {
    "all".to_string()
}
fn default_recommended() -> String {
    "recommended".to_string()
}

async fn community_posts(
    State(state): State<Arc<AppState>>,
    Query(query): Query<PostsQuery>,
) -> ApiResult<CompactJson<Value>> {
    let qp = [
        ("page".to_string(), query.page.to_string()),
        ("page_size".to_string(), "20".to_string()),
        ("keyword".to_string(), query.keyword),
        ("type".to_string(), query.post_type),
        ("sort".to_string(), query.sort),
    ];
    let val = platform_proxy(
        &state,
        reqwest::Method::GET,
        "/api/v1/community/articles",
        Some(&qp),
        None,
        None,
    )
    .await?;
    Ok(CompactJson(val))
}

async fn community_post(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    require_community_id(post_id, "post_id")?;
    let val = platform_proxy(
        &state,
        reqwest::Method::GET,
        &format!("/api/v1/community/articles/{post_id}"),
        None,
        None,
        None,
    )
    .await?;
    Ok(CompactJson(val))
}

#[derive(Debug, Default, Deserialize)]
struct CommentsQuery {
    #[serde(default = "default_one")]
    page: u32,
    #[serde(default)]
    kind: Option<String>,
}

async fn community_comments(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    Query(query): Query<CommentsQuery>,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    require_community_id(post_id, "post_id")?;
    let mut qp = vec![
        ("page".to_string(), query.page.to_string()),
        ("page_size".to_string(), "20".to_string()),
    ];
    if let Some(k) = query.kind.filter(|s| !s.is_empty()) {
        qp.push(("kind".to_string(), k));
    }
    let val = platform_proxy(
        &state,
        reqwest::Method::GET,
        &format!("/api/v1/community/articles/{post_id}/comments"),
        Some(&qp),
        None,
        None,
    )
    .await?;
    Ok(CompactJson(val))
}

async fn post_community_comment(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    require_community_id(post_id, "post_id")?;
    validate_required_fields(&raw, &["content", "account_id"])?;
    let content = raw.get("content").and_then(Value::as_str).unwrap_or("");
    if content.trim().is_empty() {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "empty_comment",
        ));
    }
    let kind = raw.get("kind").and_then(Value::as_str).unwrap_or("comment");
    let parent_id = raw.get("parent_id").and_then(Value::as_str);
    if kind == "answer" && parent_id.is_some_and(|p| !p.is_empty()) {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "answer_must_be_top_level",
        ));
    }
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::POST,
        &format!("/api/v1/community/articles/{post_id}/comments"),
        None,
        Some(&raw),
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn publish_community_post(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_required_fields(&raw, &["title", "content", "account_id"])?;
    let title = raw.get("title").and_then(Value::as_str).unwrap_or("");
    let content = raw.get("content").and_then(Value::as_str).unwrap_or("");
    if title.trim().is_empty() || content.trim().is_empty() {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "empty_post",
        ));
    }
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let article_type = raw
        .get("article_type")
        .and_then(Value::as_str)
        .unwrap_or("question");
    let endpoint = if article_type == "question" {
        "/api/v1/community/questions"
    } else {
        "/api/v1/community/articles"
    };
    let val = platform_proxy(
        &state,
        reqwest::Method::POST,
        endpoint,
        None,
        Some(&raw),
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn edit_community_post(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    require_community_id(post_id, "post_id")?;
    validate_required_fields(&raw, &["title", "content", "account_id"])?;
    let title = raw.get("title").and_then(Value::as_str).unwrap_or("");
    let content = raw.get("content").and_then(Value::as_str).unwrap_or("");
    if title.trim().is_empty() || content.trim().is_empty() {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "empty_post",
        ));
    }
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::PUT,
        &format!("/api/v1/community/articles/{post_id}"),
        None,
        Some(&raw),
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn delete_community_post(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    require_community_id(post_id, "post_id")?;
    validate_required_fields(&raw, &["account_id"])?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::DELETE,
        &format!("/api/v1/community/articles/{post_id}"),
        None,
        None,
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn interact_with_community_post(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    let action = params.require("action")?;
    require_community_id(post_id, "post_id")?;
    if !matches!(action, "like" | "favorite") {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_interaction_action",
        ));
    }
    validate_required_fields(&raw, &["account_id"])?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::POST,
        &format!("/api/v1/community/articles/{post_id}/{action}"),
        None,
        None,
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn like_community_comment(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let comment_id = params.require("comment_id")?;
    require_community_id(comment_id, "comment_id")?;
    validate_required_fields(&raw, &["account_id"])?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::POST,
        &format!("/api/v1/community/comments/{comment_id}/like"),
        None,
        None,
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn accept_community_comment(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    let comment_id = params.require("comment_id")?;
    require_community_id(post_id, "post_id")?;
    require_community_id(comment_id, "comment_id")?;
    validate_required_fields(&raw, &["account_id"])?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::POST,
        &format!("/api/v1/community/articles/{post_id}/comments/{comment_id}/accept"),
        None,
        None,
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn unaccept_community_comment(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    let comment_id = params.require("comment_id")?;
    require_community_id(post_id, "post_id")?;
    require_community_id(comment_id, "comment_id")?;
    validate_required_fields(&raw, &["account_id"])?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::DELETE,
        &format!("/api/v1/community/articles/{post_id}/comments/{comment_id}/accept"),
        None,
        None,
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn community_related_skill(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let skill_id = params.require("skill_id")?;
    require_community_id(skill_id, "skill_id")?;
    let val = platform_proxy(
        &state,
        reqwest::Method::GET,
        &format!("/api/v1/skills/{skill_id}"),
        None,
        None,
        None,
    )
    .await?;
    Ok(CompactJson(val))
}

async fn community_related_plugin(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let plugin_id = params.require("plugin_id")?;
    require_community_id(plugin_id, "plugin_id")?;
    let val = platform_proxy(
        &state,
        reqwest::Method::GET,
        &format!("/api/v1/plugins/{plugin_id}"),
        None,
        None,
        None,
    )
    .await?;
    Ok(CompactJson(val))
}

async fn community_post_resources(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let post_id = params.require("post_id")?;
    require_community_id(post_id, "post_id")?;
    let post = platform_proxy(
        &state,
        reqwest::Method::GET,
        &format!("/api/v1/community/articles/{post_id}"),
        None,
        None,
        None,
    )
    .await?;

    let mut resources = Vec::new();
    let mut seen = BTreeSet::new();
    for (kind, field, col) in [
        ("skill", "related_skill_ids", "skills"),
        ("plugin", "related_plugin_ids", "plugins"),
    ] {
        if let Some(arr) = post.get(field).and_then(Value::as_array) {
            for id_val in arr {
                let Some(id) = id_val.as_str().filter(|s| !s.is_empty()) else {
                    continue;
                };
                if !seen.insert((kind, id.to_string())) {
                    continue;
                }
                resources.push(json!({
                    "id": id,
                    "type": kind,
                    "name": id,
                    "url": format!("{PLATFORM_BASE_URL}/{col}/{id}"),
                }));
            }
        }
    }
    Ok(CompactJson(json!({ "resources": resources })))
}

#[derive(Debug, Deserialize)]
struct MediaQuery {
    account_id: String,
    #[serde(default = "default_comment")]
    purpose: String,
}

fn default_comment() -> String {
    "comment".to_string()
}

fn build_multipart_file_payload(
    field_name: &str,
    filename: &str,
    content_type: &str,
    data: &[u8],
) -> (String, Vec<u8>) {
    let boundary = format!("----qwenpawmedia{}", Uuid::new_v4().simple());
    let safe_name = filename.replace('"', "_");
    let mut body = Vec::with_capacity(data.len() + 256);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{field_name}\"; filename=\"{safe_name}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

async fn community_media_upload(
    State(state): State<Arc<AppState>>,
    Query(query): Query<MediaQuery>,
    mut multipart: Multipart,
) -> ApiResult<CompactJson<Value>> {
    let limit = if query.purpose == "body" {
        BODY_MEDIA_LIMIT
    } else {
        COMMENT_MEDIA_LIMIT
    };
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut filename = "image.png".to_string();
    let mut content_type = "application/octet-stream".to_string();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid upload: {e}")))?
    {
        if field.name() == Some("file") {
            if let Some(fname) = field.file_name() {
                filename = fname.to_string();
            }
            if let Some(ct) = field.content_type() {
                content_type = ct.to_string();
            }
            let data = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad_request(format!("Failed reading media: {e}")))?;
            if data.len() > limit {
                return Err(ApiError::with_message(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "media_too_large",
                ));
            }
            file_bytes = Some(data.to_vec());
            break;
        }
    }
    let data = file_bytes.ok_or_else(|| ApiError::bad_request("file is required"))?;
    let token = active_community_token(&state, Some(&query.account_id))?;
    let (mp_ct, mp_body) = build_multipart_file_payload("file", &filename, &content_type, &data);
    let mut req = state
        .http_client
        .post(format!("{PLATFORM_BASE_URL}/api/v1/community/media"))
        .query(&[("purpose", query.purpose.as_str())])
        .header(reqwest::header::CONTENT_TYPE, mp_ct)
        .body(mp_body);
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|_| ApiError::with_message(StatusCode::BAD_GATEWAY, "platform_unreachable"))?;
    if !resp.status().is_success() {
        return Err(ApiError::with_message(
            StatusCode::BAD_GATEWAY,
            format!("platform_http_{}", resp.status().as_u16()),
        ));
    }
    let body: Value = resp.json().await.map_err(|_| {
        ApiError::with_message(StatusCode::BAD_GATEWAY, "invalid_platform_response")
    })?;
    Ok(CompactJson(body.get("data").cloned().unwrap_or(body)))
}

async fn community_media_delete(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    Query(query): Query<MediaQuery>,
) -> ApiResult<CompactJson<Value>> {
    let media_id = params.require("media_id")?;
    require_community_id(media_id, "media_id")?;
    let val = platform_proxy(
        &state,
        reqwest::Method::DELETE,
        &format!("/api/v1/community/media/{media_id}"),
        None,
        None,
        Some(&query.account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn upload_community_image(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_required_fields(&raw, &["data_url", "account_id"])?;
    let reviewed = raw
        .get("reviewed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !reviewed {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "image_not_reviewed",
        ));
    }
    let data_url = raw.get("data_url").and_then(Value::as_str).unwrap_or("");
    let (mime, decoded) = validate_screenshot_data_url(data_url).map_err(|msg| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("data_url".to_string()),
            ],
            msg,
            input: json!("(redacted)"),
        }])
    })?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let token = active_community_token(&state, Some(account_id))?;
    let ext = mime.split('/').nth(1).unwrap_or("png");
    let (mp_ct, mp_body) =
        build_multipart_file_payload("file", &format!("screenshot.{ext}"), &mime, &decoded);
    let mut req = state
        .http_client
        .post(format!("{PLATFORM_BASE_URL}/api/v1/community/media"))
        .query(&[("purpose", "body")])
        .header(reqwest::header::CONTENT_TYPE, mp_ct)
        .body(mp_body);
    if let Some(tok) = token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|_| ApiError::with_message(StatusCode::BAD_GATEWAY, "platform_unreachable"))?;
    if !resp.status().is_success() {
        return Err(ApiError::with_message(
            StatusCode::BAD_GATEWAY,
            "invalid_platform_response",
        ));
    }
    let val: Value = resp.json().await.map_err(|_| {
        ApiError::with_message(StatusCode::BAD_GATEWAY, "invalid_platform_response")
    })?;
    let data = val.get("data").unwrap_or(&val);
    let url = data.get("url").and_then(Value::as_str).unwrap_or("");
    let media_id = data.get("media_id").and_then(Value::as_str).unwrap_or("");
    if !url.starts_with("https://") || media_id.is_empty() {
        return Err(ApiError::with_message(
            StatusCode::BAD_GATEWAY,
            "invalid_platform_response",
        ));
    }
    Ok(CompactJson(json!({ "url": url, "media_id": media_id })))
}

#[derive(Debug, Default, Deserialize)]
struct DraftsQuery {
    account_id: String,
    #[serde(default = "default_one")]
    page: u32,
    #[serde(default)]
    draft_type: Option<String>,
}

async fn community_drafts(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DraftsQuery>,
) -> ApiResult<CompactJson<Value>> {
    let mut qp = vec![
        ("page".to_string(), query.page.to_string()),
        ("page_size".to_string(), "20".to_string()),
    ];
    if let Some(dt) = query.draft_type.filter(|s| !s.is_empty()) {
        qp.push(("type".to_string(), dt));
    }
    let val = platform_proxy(
        &state,
        reqwest::Method::GET,
        "/api/v1/community/me/drafts",
        Some(&qp),
        None,
        Some(&query.account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn community_draft(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    Query(query): Query<MediaQuery>,
) -> ApiResult<CompactJson<Value>> {
    let draft_id = params.require("draft_id")?;
    require_community_id(draft_id, "draft_id")?;
    let val = platform_proxy(
        &state,
        reqwest::Method::GET,
        &format!("/api/v1/community/articles/{draft_id}"),
        None,
        None,
        Some(&query.account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

async fn save_community_draft(
    State(state): State<Arc<AppState>>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_required_fields(&raw, &["account_id"])?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let article_type = raw
        .get("article_type")
        .and_then(Value::as_str)
        .unwrap_or("question");
    let kind = if article_type == "question" {
        "questions"
    } else {
        "articles"
    };
    let mut endpoint = format!("/api/v1/community/{kind}/drafts");
    if let Some(did) = raw
        .get("draft_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        endpoint.push('/');
        endpoint.push_str(did);
    }
    let result = platform_proxy(
        &state,
        reqwest::Method::PUT,
        &endpoint,
        None,
        Some(&raw),
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(
        json!({ "id": result.get("id").cloned().unwrap_or(Value::Null) }),
    ))
}

async fn delete_community_draft(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let draft_id = params.require("draft_id")?;
    require_community_id(draft_id, "draft_id")?;
    validate_required_fields(&raw, &["account_id"])?;
    let account_id = raw.get("account_id").and_then(Value::as_str).unwrap_or("");
    let val = platform_proxy(
        &state,
        reqwest::Method::DELETE,
        &format!("/api/v1/community/articles/drafts/{draft_id}"),
        None,
        None,
        Some(account_id),
    )
    .await?;
    Ok(CompactJson(val))
}

// ---------------------------------------------------------------------------
// Community Report & Diagnostics (/community/report/*)
// ---------------------------------------------------------------------------

fn validate_screenshot_data_url(data_url: &str) -> Result<(String, Vec<u8>), String> {
    let rest = data_url
        .strip_prefix("data:image/")
        .ok_or_else(|| "Only inline PNG, JPEG or WebP images are allowed".to_string())?;
    let (fmt, b64) = rest
        .split_once(";base64,")
        .ok_or_else(|| "Only inline PNG, JPEG or WebP images are allowed".to_string())?;
    if !matches!(fmt, "png" | "jpeg" | "webp") {
        return Err("Only inline PNG, JPEG or WebP images are allowed".to_string());
    }
    let raw = decode_base64_strict(b64).ok_or_else(|| "Invalid image data".to_string())?;
    if raw.len() > AVATAR_MAX_BYTES {
        return Err("Invalid image or image exceeds 2 MiB".to_string());
    }
    let valid_sig = match fmt {
        "png" => raw.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpeg" => raw.starts_with(&[0xff, 0xd8, 0xff]),
        "webp" => raw.len() >= 12 && raw.starts_with(b"RIFF") && &raw[8..12] == b"WEBP",
        _ => false,
    };
    if !valid_sig {
        return Err("Invalid image or image exceeds 2 MiB".to_string());
    }
    Ok((format!("image/{fmt}"), raw))
}

fn is_valid_agent_id_pattern(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[derive(Debug, Deserialize)]
struct CommunityReportRequest {
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    resource_name: String,
    resource_type: String,
    #[serde(default)]
    installed_version: String,
    #[serde(default)]
    draft: String,
    #[serde(default)]
    instructions: String,
    #[serde(default = "default_auto")]
    writing_style: String,
    #[serde(default)]
    logs: String,
    #[serde(default)]
    screenshots: Vec<Value>,
    #[serde(default = "default_question")]
    article_type: String,
    #[serde(default)]
    resource_context: String,
    #[serde(default)]
    materials_reviewed: bool,
    #[serde(default = "default_auto")]
    language: String,
}

fn default_auto() -> String {
    "auto".to_string()
}
fn default_question() -> String {
    "question".to_string()
}

async fn generate_report(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    validate_required_fields(&raw, &["resource_name", "resource_type"])?;
    let mut body: CommunityReportRequest =
        parse_json_body(&serde_json::to_vec(&raw).unwrap_or_default())?;

    if !matches!(body.resource_type.as_str(), "plugin" | "app" | "skill") {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "literal_error".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("resource_type".to_string()),
            ],
            msg: "Input should be 'plugin', 'app' or 'skill'".to_string(),
            input: json!(body.resource_type),
        }]));
    }
    if body.agent_id.is_none() {
        if let Some(hdr) = headers.get("x-agent-id").and_then(|v| v.to_str().ok()) {
            if !is_valid_agent_id_pattern(hdr) {
                return Err(ApiError::with_message(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_agent_id",
                ));
            }
            body.agent_id = Some(hdr.to_string());
        }
    } else if let Some(ref aid) = body.agent_id {
        if !is_valid_agent_id_pattern(aid) {
            return Err(ApiError::with_message(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_agent_id",
            ));
        }
    }

    if !body.materials_reviewed {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "materials_not_reviewed",
        ));
    }
    if body.draft.trim().is_empty() && body.instructions.trim().is_empty() {
        return Err(ApiError::with_message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "writing_input_required",
        ));
    }
    for shot in &body.screenshots {
        let data_url = shot.get("data_url").and_then(Value::as_str).unwrap_or("");
        if let Err(msg) = validate_screenshot_data_url(data_url) {
            return Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("screenshots".to_string()),
                ],
                msg,
                input: json!("(redacted)"),
            }]));
        }
    }

    let ws = resolve_agent_workspace(&state, &headers, body.agent_id.as_deref()).await?;
    let model = if let Some(override_m) = ws.override_model.read().ok().and_then(|g| g.clone()) {
        override_m
    } else {
        let cfg = ws.config_snapshot();
        ModelFactory::build(&cfg, &ws.provider_manager, None, None)
            .map_err(|_| ApiError::service_unavailable("model_not_available"))?
    };

    let redacted_logs = redact_secrets(&body.logs);
    let prompt = format!(
        "Draft a concise {} ({}) community {} report.\nResource: {} ({}, version: {})\nContext: {}\nInstructions: {}\nDraft:\n{}\nLogs:\n{}",
        body.language,
        body.writing_style,
        body.article_type,
        body.resource_name,
        body.resource_type,
        body.installed_version,
        redact_secrets(&body.resource_context),
        redact_secrets(&body.instructions),
        redact_secrets(&body.draft),
        redacted_logs,
    );
    let chat_req = ChatRequest {
        model: model.model_id().to_string(),
        messages: vec![ChatMessage::user(prompt)],
        tools: Vec::new(),
        tool_choice: None,
        temperature: None,
        top_p: None,
        max_tokens: None,
        stop: None,
        thinking: None,
        stream: false,
        extra_body: BTreeMap::new(),
    };
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        model.complete(chat_req),
    )
    .await
    .map_err(|_| ApiError::with_message(StatusCode::GATEWAY_TIMEOUT, "report_timeout"))?
    .map_err(|_| ApiError::service_unavailable("model_request_failed"))?;

    Ok(CompactJson(json!({ "report": response.content })))
}

async fn report_resources(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<CompactJson<Value>> {
    ensure_builtin_hub_plugins_seeded(&state)?;
    let ws = resolve_agent_workspace(&state, &headers, None).await?;
    let mut resources = Vec::new();
    let dir = state.working_dir.join("plugins");

    let plugin_infos = state
        .plugin_registry
        .read()
        .map(|r| r.list())
        .unwrap_or_default();
    for info in plugin_infos {
        let origin_path = dir.join(&info.id).join(".qwenpaw-origin.json");
        if let Ok(raw) = fs::read_to_string(origin_path) {
            if let Ok(origin) = serde_json::from_str::<Value>(&raw) {
                resources.push(json!({
                    "name": info.name,
                    "local_id": info.id,
                    "origin": origin,
                    "type": "plugin",
                    "description": info.description,
                }));
            }
        }
    }

    if let Ok(skills) = ws.skill_manager.list_skills().await {
        for sk in skills {
            if let Some(origin) = sk.installation_origin {
                resources.push(json!({
                    "name": sk.name,
                    "local_id": sk.name,
                    "origin": origin,
                    "type": "skill",
                    "description": sk.description,
                }));
            }
        }
    }

    Ok(CompactJson(json!({
        "resources": resources,
        "lookup_failed_ids": [],
    })))
}

#[derive(Debug, Default, Deserialize)]
struct DiagnosticsRequest {
    #[serde(default)]
    origins: Vec<Value>,
    #[serde(default = "default_minutes")]
    minutes: u64,
    #[serde(default)]
    session_id: String,
}

fn default_minutes() -> u64 {
    30
}

async fn collect_diagnostics(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let body: DiagnosticsRequest = parse_json_body(&serde_json::to_vec(&raw).unwrap_or_default())?;
    let ws = resolve_agent_workspace(&state, &headers, None).await?;

    let os_info = format!(
        "os={} arch={} agent={}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        ws.agent_id
    );
    let mut evidence = vec![json!({
        "id": "environment",
        "content": os_info,
    })];
    let mut warnings: Vec<String> = Vec::new();
    if !body.origins.is_empty() {
        warnings.push("no_matching_logs".to_string());
    }

    if !body.session_id.trim().is_empty() {
        let cutoff = now_secs() - (body.minutes as f64 * 60.0);
        let events = ws
            .inbox_store
            .query_events(&qwenpaw_storage::InboxQuery::default())
            .unwrap_or_default();
        let errors: Vec<String> = events
            .into_iter()
            .filter(|e| {
                (e.severity == "error" || matches!(e.status.as_str(), "error" | "failed"))
                    && e.created_at >= cutoff
                    && e.payload.get("session_id").and_then(Value::as_str)
                        == Some(body.session_id.as_str())
            })
            .take(2)
            .map(|e| redact_secrets(&e.body).chars().take(1000).collect())
            .collect();
        if errors.is_empty() {
            warnings.push("no_session_errors".to_string());
        } else {
            evidence.push(json!({
                "id": "session",
                "content": errors.join("\n\n"),
            }));
        }
    }

    Ok(CompactJson(json!({
        "evidence": evidence,
        "warnings": warnings,
    })))
}
