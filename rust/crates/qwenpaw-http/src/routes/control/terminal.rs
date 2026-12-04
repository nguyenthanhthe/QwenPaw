//! Authenticated interactive terminal endpoints (`/api/terminals/*`).
//!
//! Mirrors `src/qwenpaw/app/routers/terminal.py` backed by [`AppState::terminal_manager`].

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Router};
use futures_util::{SinkExt, StreamExt};
use qwenpaw_agent::Workspace;
use qwenpaw_sandbox::{TerminalInfo, TerminalOutputChunk, MAX_INPUT_BYTES};
use qwenpaw_security::runtime_token_matches;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{RequiredFields, ValidatedJson};
use crate::json::CompactJson;
use crate::middleware::{AuthenticatedUser, ForwardedScheme, RequestAgentContext};
use crate::state::{resolve_agent_workspace, AppState};

/// Sub-router mounted under `/api` for `/api/terminals/*`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/terminals/status", get(terminal_status))
        .route(
            "/terminals/{group}",
            get(list_terminals).post(create_terminal),
        )
        .route(
            "/terminals/{group}/{terminal_id}/output",
            get(terminal_output),
        )
        .route(
            "/terminals/{group}/{terminal_id}/input",
            post(terminal_input),
        )
        .route(
            "/terminals/{group}/{terminal_id}/resize",
            post(terminal_resize),
        )
        .route("/terminals/{group}/{terminal_id}/ws", get(terminal_ws))
        .route(
            "/terminals/{group}/{terminal_id}",
            delete(close_terminal).patch(rename_terminal),
        )
}

#[derive(Debug, Serialize)]
struct TerminalStatusResponse {
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct OkResponse {
    ok: bool,
}

#[derive(Debug, Deserialize)]
struct TerminalInputBody {
    data: String,
}

impl RequiredFields for TerminalInputBody {
    fn required_fields() -> &'static [&'static str] {
        &["data"]
    }
}

#[derive(Debug, Deserialize)]
struct TerminalSizeBody {
    rows: i64,
    cols: i64,
}

impl RequiredFields for TerminalSizeBody {
    fn required_fields() -> &'static [&'static str] {
        &["rows", "cols"]
    }
}

#[derive(Debug, Deserialize)]
struct TerminalTitleBody {
    title: String,
}

impl RequiredFields for TerminalTitleBody {
    fn required_fields() -> &'static [&'static str] {
        &["title"]
    }
}

#[derive(Debug, Deserialize, Default)]
struct TerminalOutputQuery {
    #[serde(default)]
    after: i64,
}

struct TerminalContext {
    owner: String,
    workspace: Arc<Workspace>,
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

fn is_loopback_host_str(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    matches!(trimmed, "localhost" | "127.0.0.1" | "::1")
}

fn verify_bearer_user(state: &AppState, headers: &HeaderMap) -> Option<String> {
    if !state.auth_service.has_registered_users() {
        return None;
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        return None;
    }
    state.auth_service.verify_token(token)
}

async fn resolve_terminal_context(
    state: &AppState,
    headers: &HeaderMap,
    ctx: Option<&Extension<RequestAgentContext>>,
    auth_user: Option<&Extension<AuthenticatedUser>>,
    fwd_scheme: Option<&Extension<ForwardedScheme>>,
    group_raw: &str,
) -> ApiResult<TerminalContext> {
    if !state.auth_service.is_enabled() {
        return Err(ApiError::forbidden(
            "Terminal requires QWENPAW_AUTH_ENABLED=true",
        ));
    }

    let runtime_token = state.runtime_internal_token();
    let supplied_rt = headers
        .get("x-qwenpaw-runtime-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let trusted_runtime = runtime_token_matches(&runtime_token, supplied_rt);

    let user = if trusted_runtime {
        "hub-runtime".to_string()
    } else if let Some(Extension(u)) = auth_user {
        u.0.clone()
    } else if let Some(u) = verify_bearer_user(state, headers) {
        u
    } else {
        return Err(ApiError::unauthorized("Terminal requires authentication"));
    };

    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !trusted_runtime {
            let configured_origins: Vec<String> = state.cors_origins();
            if !configured_origins.iter().any(|o| o == origin) {
                let parsed = Url::parse(origin)
                    .map_err(|_| ApiError::forbidden("Cross-site terminal request rejected"))?;
                let req_scheme = fwd_scheme
                    .map(|Extension(s)| match s.0.as_str() {
                        "wss" => "https",
                        "ws" => "http",
                        other => other,
                    })
                    .unwrap_or("http");
                let req_host_hdr = headers
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let req_url_opt = Url::parse(&format!("{req_scheme}://{req_host_hdr}")).ok();

                let origin_host = parsed.host_str().unwrap_or("");
                let origin_netloc = match parsed.port() {
                    Some(p) => format!("{origin_host}:{p}"),
                    None => origin_host.to_string(),
                };
                let local_console = parsed.scheme() == "http"
                    && req_scheme == "http"
                    && is_loopback_host_str(origin_host)
                    && req_url_opt
                        .as_ref()
                        .and_then(|u| u.host_str())
                        .is_some_and(is_loopback_host_str);

                let same_origin = req_url_opt.is_some_and(|u| {
                    let u_host = u.host_str().unwrap_or("");
                    let u_netloc = match u.port() {
                        Some(p) => format!("{u_host}:{p}"),
                        None => u_host.to_string(),
                    };
                    parsed.scheme() == u.scheme()
                        && (origin_netloc == u_netloc
                            || (origin_host == req_host_hdr && !req_host_hdr.is_empty()))
                });

                if !same_origin && !local_console {
                    return Err(ApiError::forbidden("Cross-site terminal request rejected"));
                }
            }
        }
    }

    let group = validate_uuid_param(group_raw, "group")?;
    let path_agent_id = ctx.and_then(|Extension(c)| c.path_agent_id.as_deref());
    let workspace = resolve_agent_workspace(state, headers, path_agent_id).await?;
    let owner = format!("{user}:{}:{group}", workspace.agent_id);
    Ok(TerminalContext { owner, workspace })
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home).join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            return PathBuf::from(home);
        }
    }
    PathBuf::from(trimmed)
}

fn extract_first_project_dir_from_meta(meta: &Value) -> Option<PathBuf> {
    if let Some(arr) = meta.get("project_dirs").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str().filter(|s| !s.trim().is_empty()) {
                return Some(expand_tilde_path(s));
            }
            if let Some(s) = item
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                return Some(expand_tilde_path(s));
            }
        }
    }
    meta.get("project_dir")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(expand_tilde_path)
}

async fn resolve_terminal_cwd(headers: &HeaderMap, workspace: &Workspace) -> ApiResult<PathBuf> {
    if let Some(chat_id) = headers
        .get("x-chat-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let chat = workspace
            .chat_service
            .get_chat(chat_id)
            .await?
            .ok_or_else(|| ApiError::not_found_detail("Chat not found"))?;
        if let Ok(meta_val) = serde_json::to_value(&chat.meta) {
            if let Some(p) = extract_first_project_dir_from_meta(&meta_val) {
                if !p.is_dir() {
                    return Err(ApiError::bad_request(format!(
                        "Project directory is unavailable: {}",
                        p.display()
                    )));
                }
                return Ok(p);
            }
        }
    } else if let Some(pending_override) = headers
        .get("x-session-project-dir")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pending_path = expand_tilde_path(pending_override);
        let canonical = pending_path.canonicalize().unwrap_or(pending_path);
        if !canonical.is_dir() {
            return Err(ApiError::bad_request(format!(
                "Project directory is unavailable: {}",
                canonical.display()
            )));
        }
        return Ok(canonical);
    }

    if let Ok(cfg) = workspace.config.read() {
        for entry in &cfg.project_dirs {
            if let Some(p) = entry
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                return Ok(expand_tilde_path(p));
            }
        }
        if let Some(ref p) = cfg.project_dir {
            if !p.trim().is_empty() {
                return Ok(expand_tilde_path(p));
            }
        }
    }

    Ok(workspace.workspace_dir.clone())
}

async fn terminal_status(
    State(state): State<Arc<AppState>>,
) -> CompactJson<TerminalStatusResponse> {
    if !state.auth_service.is_enabled() {
        return CompactJson(TerminalStatusResponse {
            enabled: false,
            reason: None,
        });
    }
    let st = state.terminal_manager.status(true);
    CompactJson(TerminalStatusResponse {
        enabled: st.enabled,
        reason: st.reason,
    })
}

async fn list_terminals(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath(group): AxumPath<String>,
) -> ApiResult<CompactJson<Vec<TerminalInfo>>> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    Ok(CompactJson(state.terminal_manager.list(&tc.owner)))
}

async fn create_terminal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath(group): AxumPath<String>,
) -> ApiResult<CompactJson<TerminalInfo>> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    let cwd = resolve_terminal_cwd(&headers, &tc.workspace).await?;
    if !cwd.is_dir() {
        return Err(ApiError::bad_request("Project directory is unavailable"));
    }
    let info = state
        .terminal_manager
        .create(&tc.owner, &cwd, 80, 24)
        .await
        .map_err(|e| ApiError::conflict(e.to_string()))?;
    Ok(CompactJson(info))
}

async fn terminal_output(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath((group, terminal_id)): AxumPath<(String, String)>,
    Query(query): Query<TerminalOutputQuery>,
) -> ApiResult<CompactJson<TerminalOutputChunk>> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    let tid = validate_uuid_param(&terminal_id, "terminal_id")?;
    if query.after < 0 {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "greater_than_equal".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("after".to_string()),
            ],
            msg: "Input should be greater than or equal to 0".to_string(),
            input: Value::from(query.after),
        }]));
    }
    let tid_str = tid.to_string();
    state
        .terminal_manager
        .get(&tc.owner, &tid_str)
        .map_err(|_| ApiError::not_found_detail("Terminal not found"))?;
    let chunk = state
        .terminal_manager
        .output(
            &tc.owner,
            &tid_str,
            query.after as usize,
            Duration::from_secs(20),
        )
        .await
        .map_err(|_| ApiError::not_found_detail("Terminal not found"))?;
    Ok(CompactJson(chunk))
}

async fn terminal_input(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath((group, terminal_id)): AxumPath<(String, String)>,
    ValidatedJson(body): ValidatedJson<TerminalInputBody>,
) -> ApiResult<CompactJson<OkResponse>> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    let tid = validate_uuid_param(&terminal_id, "terminal_id")?;
    if body.data.is_empty() || body.data.len() > MAX_INPUT_BYTES {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: if body.data.is_empty() {
                "string_too_short"
            } else {
                "string_too_long"
            }
            .to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("data".to_string()),
            ],
            msg: format!("Input must be between 1 and {MAX_INPUT_BYTES} bytes"),
            input: Value::String(body.data),
        }]));
    }
    let tid_str = tid.to_string();
    state
        .terminal_manager
        .get(&tc.owner, &tid_str)
        .map_err(|_| ApiError::not_found_detail("Terminal not found"))?;
    state
        .terminal_manager
        .write(&tc.owner, &tid_str, body.data.as_bytes())
        .map_err(|_| ApiError::conflict("Terminal has exited"))?;
    Ok(CompactJson(OkResponse { ok: true }))
}

async fn terminal_resize(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath((group, terminal_id)): AxumPath<(String, String)>,
    ValidatedJson(body): ValidatedJson<TerminalSizeBody>,
) -> ApiResult<CompactJson<OkResponse>> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    let tid = validate_uuid_param(&terminal_id, "terminal_id")?;
    if !(2..=500).contains(&body.rows) || !(2..=500).contains(&body.cols) {
        let mut errs = Vec::new();
        if !(2..=500).contains(&body.rows) {
            errs.push(ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("rows".to_string()),
                ],
                msg: "rows must be between 2 and 500".to_string(),
                input: Value::from(body.rows),
            });
        }
        if !(2..=500).contains(&body.cols) {
            errs.push(ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("cols".to_string()),
                ],
                msg: "cols must be between 2 and 500".to_string(),
                input: Value::from(body.cols),
            });
        }
        return Err(ApiError::validation(errs));
    }
    let tid_str = tid.to_string();
    state
        .terminal_manager
        .get(&tc.owner, &tid_str)
        .map_err(|_| ApiError::not_found_detail("Terminal not found"))?;
    state
        .terminal_manager
        .resize(&tc.owner, &tid_str, body.rows as u16, body.cols as u16)
        .map_err(|e| ApiError::conflict(e.to_string()))?;
    Ok(CompactJson(OkResponse { ok: true }))
}

async fn close_terminal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath((group, terminal_id)): AxumPath<(String, String)>,
) -> ApiResult<CompactJson<OkResponse>> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    let tid = validate_uuid_param(&terminal_id, "terminal_id")?;
    let tid_str = tid.to_string();
    state
        .terminal_manager
        .get(&tc.owner, &tid_str)
        .map_err(|_| ApiError::not_found_detail("Terminal not found"))?;
    let _ = state.terminal_manager.close(&tc.owner, &tid_str);
    Ok(CompactJson(OkResponse { ok: true }))
}

async fn rename_terminal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath((group, terminal_id)): AxumPath<(String, String)>,
    ValidatedJson(body): ValidatedJson<TerminalTitleBody>,
) -> ApiResult<CompactJson<TerminalInfo>> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    let tid = validate_uuid_param(&terminal_id, "terminal_id")?;
    if body.title.is_empty() || body.title.chars().count() > 64 {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: if body.title.is_empty() {
                "string_too_short"
            } else {
                "string_too_long"
            }
            .to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("title".to_string()),
            ],
            msg: "title must be between 1 and 64 characters".to_string(),
            input: Value::String(body.title),
        }]));
    }
    let trimmed = body.title.trim();
    if trimmed.is_empty() {
        return Err(ApiError::with_message(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "Terminal title must not be empty",
        ));
    }
    let tid_str = tid.to_string();
    let info = state
        .terminal_manager
        .rename(&tc.owner, &tid_str, trimmed)
        .map_err(|_| ApiError::not_found_detail("Terminal not found"))?;
    Ok(CompactJson(info))
}

async fn terminal_ws(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestAgentContext>>,
    auth_user: Option<Extension<AuthenticatedUser>>,
    fwd_scheme: Option<Extension<ForwardedScheme>>,
    AxumPath((group, terminal_id)): AxumPath<(String, String)>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    let tc = resolve_terminal_context(
        &state,
        &headers,
        ctx.as_ref(),
        auth_user.as_ref(),
        fwd_scheme.as_ref(),
        &group,
    )
    .await?;
    let tid = validate_uuid_param(&terminal_id, "terminal_id")?;
    let tid_str = tid.to_string();
    state
        .terminal_manager
        .get(&tc.owner, &tid_str)
        .map_err(|_| ApiError::not_found_detail("Terminal not found"))?;

    let manager = state.terminal_manager.clone();
    let owner = tc.owner;
    Ok(ws
        .on_upgrade(move |socket| serve_terminal_ws(manager, owner, tid_str, socket))
        .into_response())
}

async fn serve_terminal_ws(
    manager: Arc<qwenpaw_sandbox::TerminalManager>,
    owner: String,
    terminal_id: String,
    socket: WebSocket,
) {
    let (mut sink, mut stream) = socket.split();
    let mgr_out = Arc::clone(&manager);
    let owner_out = owner.clone();
    let tid_out = terminal_id.clone();

    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let writer = tokio::spawn(async move {
        let mut cursor = 0usize;
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = mgr_out.output(&owner_out, &tid_out, cursor, Duration::from_millis(500)) => {
                    let Ok(chunk) = res else {
                        break;
                    };
                    cursor = chunk.cursor;
                    if !chunk.data.is_empty() || chunk.exited {
                        if let Ok(payload) = serde_json::to_string(&json!({
                            "type": "output",
                            "data": chunk.data,
                            "cursor": chunk.cursor,
                            "reset": chunk.reset,
                            "exited": chunk.exited,
                            "exit_code": chunk.exit_code,
                        })) {
                            if sink.send(Message::Text(payload.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    if chunk.exited {
                        break;
                    }
                }
            }
        }
        let _ = sink.send(Message::Close(None)).await;
    });

    while let Some(frame) = stream.next().await {
        match frame {
            Ok(Message::Text(text)) => {
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    match val.get("type").and_then(Value::as_str) {
                        Some("input") => {
                            if let Some(data) = val.get("data").and_then(Value::as_str) {
                                let _ = manager.write(&owner, &terminal_id, data.as_bytes());
                            }
                        }
                        Some("resize") => {
                            if let (Some(rows), Some(cols)) = (
                                val.get("rows").and_then(Value::as_u64),
                                val.get("cols").and_then(Value::as_u64),
                            ) {
                                let _ = manager.resize(
                                    &owner,
                                    &terminal_id,
                                    rows.clamp(2, 500) as u16,
                                    cols.clamp(2, 500) as u16,
                                );
                            }
                        }
                        _ => {}
                    }
                } else if !text.is_empty() {
                    let _ = manager.write(&owner, &terminal_id, text.as_bytes());
                }
            }
            Ok(Message::Binary(bin)) => {
                if !bin.is_empty() {
                    let _ = manager.write(&owner, &terminal_id, &bin);
                }
            }
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
        }
    }

    let _ = stop_tx.send(());
    let _ = writer.await;
}
