//! Console SSE chat, stop, file upload, backend logs, push messages, inbox,
//! and background chat task routes (`/api/console/*` & `/api/agents/{agentId}/console/*`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{Extension, Multipart, Query, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt;
use qwenpaw_agent::{extract_assistant_text_from_events, ProjectDirInput, Workspace};
use qwenpaw_security::approval_display_fields;
use qwenpaw_storage::{ConsolePushMessage, InboxEvent, InboxQuery, NotificationEvent};
use qwenpaw_types::constants::{normalize_resolved_path, DEFAULT_STREAM_TASK_TIMEOUT_SECONDS};
use qwenpaw_types::schemas::{AgentRequest, Message};
use qwenpaw_types::{QwenPawError, SessionSource, DEFAULT_CHANNEL};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{JsonBody, PathParamMap};
use crate::json::CompactJson;
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState, ConsoleBackgroundTask};

use super::to_json_value;

#[derive(Debug, Clone, Serialize)]
pub struct PushMessagesResponse {
    pub messages: Vec<ConsolePushMessage>,
    pub pending_approvals: Vec<Value>,
    pub notification_events: Vec<NotificationEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InboxEventsResponse {
    pub events: Vec<InboxEvent>,
    pub total: usize,
    pub unread_count: usize,
}

const MAX_DEBUG_LOG_LINES: usize = 1000;
const DEBUG_LOG_TAIL_READ_BYTES: u64 = 2 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Query / Body DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct StopChatQuery {
    pub chat_id: String,
    #[serde(default = "default_cancel_reason")]
    pub cancel_reason: String,
    #[serde(default)]
    pub initiator: String,
}

fn default_cancel_reason() -> String {
    "user".to_string()
}

#[derive(Debug, Deserialize)]
pub struct BackendLogsQuery {
    #[serde(default = "default_log_lines")]
    pub lines: usize,
}

fn default_log_lines() -> usize {
    200
}

#[derive(Debug, Default, Deserialize)]
pub struct PushMessagesQuery {
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct MarkInboxReadRequest {
    #[serde(default)]
    pub event_ids: Vec<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub source_types: Option<Vec<String>>,
    #[serde(default)]
    pub agent_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn unix_now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn safe_filename(name: &str) -> String {
    let base = Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(200)
        .collect();
    if sanitized.is_empty() {
        "file".to_string()
    } else {
        sanitized
    }
}

fn check_upload_size(data: &[u8]) -> ApiResult<()> {
    let Ok(raw_limit) = std::env::var("QWENPAW_UPLOAD_MAX_SIZE_MB") else {
        return Ok(());
    };
    let Ok(limit_mb) = raw_limit.trim().parse::<usize>() else {
        return Ok(());
    };
    if limit_mb == 0 {
        return Ok(());
    }
    let max_bytes = limit_mb.saturating_mul(1024 * 1024);
    if data.len() > max_bytes {
        return Err(ApiError::bad_request(format!(
            "File too large ({} MB). Maximum is {} MB.",
            data.len() / (1024 * 1024),
            limit_mb
        )));
    }
    Ok(())
}

fn is_valid_image_magic(data: &[u8]) -> bool {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return true;
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return true;
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return true;
    }
    if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        return true;
    }
    if data.starts_with(b"BM") {
        return true;
    }
    if data.starts_with(b"II*\x00") || data.starts_with(b"MM\x00*") {
        return true;
    }
    false
}

fn resolve_session_id(raw: &Value, user_id: &str) -> String {
    if let Some(sid) = raw
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return sid.to_string();
    }
    if let Some(sid) = raw
        .get("meta")
        .and_then(Value::as_object)
        .and_then(|m| m.get("session_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return sid.to_string();
    }
    format!("console:{user_id}")
}

fn extract_agent_request_from_console_payload(
    raw: &Value,
) -> ApiResult<(AgentRequest, String, String, String, Option<String>, bool)> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "model_attributes_type".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Input should be a valid dictionary or object to extract fields from".to_string(),
            input: raw.clone(),
        }]));
    };

    let is_reconnect = obj
        .get("reconnect")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let user_id = obj
        .get("user_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();
    let session_id = resolve_session_id(raw, &user_id);
    let channel = obj
        .get("channel")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CHANNEL)
        .to_string();
    let chat_id_override = obj
        .get("chat_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let input: Vec<Message> = match obj.get("input") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                Vec::new()
            } else {
                vec![Message::user(s.as_str())]
            }
        }
        Some(Value::Array(arr)) => {
            let mut msgs = Vec::with_capacity(arr.len());
            for item in arr {
                let msg: Message = serde_json::from_value(item.clone()).map_err(|e| {
                    ApiError::validation(vec![ValidationErrorItem {
                        error_type: "value_error".to_string(),
                        loc: vec![
                            Value::String("body".to_string()),
                            Value::String("input".to_string()),
                        ],
                        msg: e.to_string(),
                        input: item.clone(),
                    }])
                })?;
                msgs.push(msg);
            }
            msgs
        }
        Some(other) => {
            return Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "list_type".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("input".to_string()),
                ],
                msg: "Input should be a valid list".to_string(),
                input: other.clone(),
            }]));
        }
    };

    if !is_reconnect && input.is_empty() {
        return Err(ApiError::bad_request("Chat input is empty"));
    }

    let mut req: AgentRequest = serde_json::from_value(raw.clone()).unwrap_or_default();
    req.input = input;
    req.session_id = Some(session_id.clone());
    req.user_id = Some(user_id.clone());
    req.extra
        .insert("channel".to_string(), Value::String(channel.clone()));
    if let Some(ref cid) = chat_id_override {
        req.extra
            .insert("chat_id".to_string(), Value::String(cid.clone()));
    }
    Ok((
        req,
        session_id,
        user_id,
        channel,
        chat_id_override,
        is_reconnect,
    ))
}

async fn persist_pending_project_dirs(ws: &Workspace, chat_id: &str, raw: &Value) -> ApiResult<()> {
    let Some(rc) = raw.get("request_context").and_then(Value::as_object) else {
        return Ok(());
    };
    if let Some(arr) = rc.get("project_dirs").and_then(Value::as_array) {
        let mut parsed = Vec::new();
        for item in arr {
            if let Some(p) = item.get("path").and_then(Value::as_str) {
                let trimmed = p.trim();
                if !trimmed.is_empty() {
                    parsed.push(ProjectDirInput {
                        path: trimmed.to_string(),
                        label: item
                            .get("label")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    });
                }
            } else if let Some(s) = item.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    parsed.push(ProjectDirInput {
                        path: trimmed.to_string(),
                        label: None,
                    });
                }
            }
        }
        if !parsed.is_empty() {
            let cfg = ws.config_snapshot();
            let _ = ws
                .chat_service
                .bind_project_dirs(chat_id, &ws.workspace_dir, Some(&cfg), parsed)
                .await;
        }
    } else if let Some(dir) = rc.get("project_dir").and_then(Value::as_str) {
        let trimmed = dir.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_dir() {
            let cfg = ws.config_snapshot();
            let _ = ws
                .chat_service
                .bind_project_dirs(
                    chat_id,
                    &ws.workspace_dir,
                    Some(&cfg),
                    vec![ProjectDirInput {
                        path: trimmed.to_string(),
                        label: None,
                    }],
                )
                .await;
        }
    }
    Ok(())
}

fn sse_response_from_rx(rx: mpsc::Receiver<Result<Bytes, Infallible>>) -> Response {
    let body = Body::from_stream(ReceiverStream::new(rx));
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

fn empty_sse_response() -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    resp
}

fn parse_stream_task_timeout(raw: Option<&Value>) -> ApiResult<u64> {
    let Some(val) = raw else {
        return Ok(DEFAULT_STREAM_TASK_TIMEOUT_SECONDS);
    };
    if val.is_null() {
        return Ok(DEFAULT_STREAM_TASK_TIMEOUT_SECONDS);
    }
    if val.is_boolean() {
        return Err(ApiError::bad_request(
            "'timeout' must be a positive number (seconds)",
        ));
    }
    let secs_f64 = if let Some(n) = val.as_i64() {
        if n <= 0 {
            return Err(ApiError::bad_request(
                "'timeout' must be a positive number (seconds)",
            ));
        }
        n as f64
    } else if let Some(f) = val.as_f64() {
        f
    } else if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ApiError::bad_request(
                "'timeout' must be a positive number (seconds)",
            ));
        }
        trimmed
            .parse::<f64>()
            .map_err(|_| ApiError::bad_request("'timeout' must be a positive number (seconds)"))?
    } else {
        return Err(ApiError::bad_request(
            "'timeout' must be a positive number (seconds)",
        ));
    };

    if !secs_f64.is_finite() || secs_f64 < 1.0 || secs_f64 > 86400.0 * 365.0 {
        return Err(ApiError::bad_request(
            "'timeout' must be a positive number (seconds)",
        ));
    }
    Ok(secs_f64 as u64)
}

fn tail_text_file(path: &Path, lines: usize) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size > DEBUG_LOG_TAIL_READ_BYTES {
        file.seek(SeekFrom::Start(size - DEBUG_LOG_TAIL_READ_BYTES))?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(lines);
    Ok(all[start..].join("\n"))
}

// ---------------------------------------------------------------------------
// Handlers: Console Chat, Stop, Upload, Logs
// ---------------------------------------------------------------------------

/// `POST /api/console/chat` & `POST /api/agents/{agentId}/console/chat`
pub async fn post_console_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<Response> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let (mut req, session_id, user_id, channel, chat_id_override, is_reconnect) =
        extract_agent_request_from_console_payload(&raw)?;

    let mut existing_chat = None;
    if let Some(ref cid) = chat_id_override {
        existing_chat = ws.chat_service.get_chat(cid).await?;
    }
    if existing_chat.is_none() {
        existing_chat = ws
            .chat_service
            .get_chat_by_session(&session_id, &channel, Some(&user_id))
            .await?;
    }

    if is_reconnect {
        let Some(chat) = existing_chat else {
            return Ok(empty_sse_response());
        };
        let Some(mut sub_stream) = ws.task_tracker.subscribe(&chat.id).await else {
            return Ok(empty_sse_response());
        };
        let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(128);
        tokio::spawn(async move {
            while let Some(frame) = sub_stream.next().await {
                if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                    break;
                }
            }
        });
        return Ok(sse_response_from_rx(rx));
    }

    let chat = if let Some(c) = existing_chat {
        c
    } else {
        let placeholder = req
            .input
            .first()
            .map(Message::text_content)
            .filter(|s| !s.trim().is_empty());
        ws.chat_service
            .get_or_create_chat(
                &session_id,
                &user_id,
                &channel,
                placeholder.as_deref(),
                SessionSource::Chat,
                None,
                None,
                None,
            )
            .await?
    };

    if ws.task_tracker.get_status(&chat.id).await == "running" {
        return Err(ApiError::conflict(
            "A task is already running for this chat. Wait for it to finish or use a different session_id.",
        ));
    }

    req.extra
        .insert("chat_id".to_string(), Value::String(chat.id.clone()));
    persist_pending_project_dirs(&ws, &chat.id, &raw).await?;

    let mut stream = ws.stream_query(req);
    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(128);
    tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            let line = match item {
                Ok(ev) => {
                    let json_str = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                    format!("data: {json_str}\n\n")
                }
                Err(err) => {
                    let err_json = serde_json::to_string(&json!({
                        "error": err.to_string(),
                    }))
                    .unwrap_or_else(|_| r#"{"error":"Stream error"}"#.to_string());
                    format!("data: {err_json}\n\n")
                }
            };
            if tx.send(Ok(Bytes::from(line))).await.is_err() {
                break;
            }
        }
    });

    Ok(sse_response_from_rx(rx))
}

/// `POST /api/console/chat/stop` & `POST /api/agents/{agentId}/console/chat/stop`
pub async fn post_console_chat_stop(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    Query(q): Query<StopChatQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;

    let mut resolved_chat_id = q.chat_id.clone();
    let mut runtime_session_id = None;
    if let Some(chat) = ws.chat_service.get_chat(&q.chat_id).await? {
        runtime_session_id = Some(chat.session_id);
    } else if let Some(chat) = ws
        .chat_service
        .get_chat_by_session(&q.chat_id, DEFAULT_CHANNEL, None)
        .await?
    {
        resolved_chat_id = chat.id;
        runtime_session_id = Some(chat.session_id);
    }

    let mut stopped = ws.task_tracker.stop_run(&resolved_chat_id).await;
    if !stopped && resolved_chat_id != q.chat_id {
        stopped = ws.task_tracker.stop_run(&q.chat_id).await;
    }

    if let Some(ref sid) = runtime_session_id {
        let c1 = ws.approval_service.cancel_all_pending_by_root_session(sid);
        let c2 = state
            .approval_service
            .cancel_all_pending_by_root_session(sid);
        if c1 > 0 || c2 > 0 {
            stopped = true;
        }
    }
    let _ = (&q.cancel_reason, &q.initiator);
    Ok(CompactJson(json!({ "stopped": stopped })))
}

/// `POST /api/console/upload` & `POST /api/agents/{agentId}/console/upload`
pub async fn post_console_upload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    mut multipart: Multipart,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut uploaded: Option<(String, Option<String>, Vec<u8>)> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("Invalid multipart payload: {e}")))?
    {
        let is_file = field.name() == Some("file");
        if is_file || uploaded.is_none() {
            let file_name = field.file_name().unwrap_or("file").to_string();
            let content_type = field.content_type().map(str::to_string);
            let data = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad_request(format!("Failed to read uploaded file: {e}")))?
                .to_vec();
            uploaded = Some((file_name, content_type, data));
            if is_file {
                break;
            }
        }
    }

    let Some((raw_name, content_type, data)) = uploaded else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "missing".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("file".to_string()),
            ],
            msg: "Field required".to_string(),
            input: Value::Null,
        }]));
    };

    check_upload_size(&data)?;
    let safe_name = safe_filename(&raw_name);
    let ext = Path::new(&safe_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| format!(".{}", s.to_ascii_lowercase()))
        .unwrap_or_default();
    let is_image_ct = content_type.as_deref().is_some_and(|ct| {
        matches!(
            ct,
            "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp" | "image/tiff"
        )
    });
    let is_image_ext = matches!(
        ext.as_str(),
        ".png" | ".jpg" | ".jpeg" | ".gif" | ".webp" | ".bmp" | ".tiff"
    );
    if (is_image_ct || is_image_ext) && !is_valid_image_magic(&data) {
        return Err(ApiError::bad_request(
            "The image is damaged or unsupported. Please upload it again.",
        ));
    }

    let media_dir = ws.workspace_dir.join("media");
    fs::create_dir_all(&media_dir).map_err(QwenPawError::from)?;
    let stored_name = format!("{}_{}", Uuid::new_v4().simple(), safe_name);
    let dest = media_dir.join(stored_name);
    fs::write(&dest, &data).map_err(QwenPawError::from)?;
    let resolved = normalize_resolved_path(fs::canonicalize(&dest).unwrap_or(dest));

    Ok(CompactJson(json!({
        "url": resolved.to_string_lossy(),
        "file_name": safe_name,
        "size": data.len(),
    })))
}

/// `GET /api/console/debug/backend-logs`
pub async fn get_backend_debug_logs(
    State(state): State<Arc<AppState>>,
    Query(q): Query<BackendLogsQuery>,
) -> ApiResult<CompactJson<Value>> {
    if !(20..=MAX_DEBUG_LOG_LINES).contains(&q.lines) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("lines".to_string()),
            ],
            msg: format!("lines must be between 20 and {MAX_DEBUG_LOG_LINES}"),
            input: json!(q.lines),
        }]));
    }

    let candidates = [
        state.working_dir.join("logs").join("qwenpaw.log"),
        state.working_dir.join("qwenpaw.log"),
    ];
    let log_path = candidates
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .unwrap_or_else(|| candidates[0].clone());

    if let Ok(meta) = fs::metadata(&log_path) {
        if meta.is_file() {
            let updated_at = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs_f64());
            let content = tail_text_file(&log_path, q.lines).unwrap_or_default();
            return Ok(CompactJson(json!({
                "path": log_path.to_string_lossy(),
                "exists": true,
                "lines": q.lines,
                "updated_at": updated_at,
                "size": meta.len(),
                "content": content,
            })));
        }
    }

    Ok(CompactJson(json!({
        "path": log_path.to_string_lossy(),
        "exists": false,
        "lines": q.lines,
        "updated_at": null,
        "size": 0,
        "content": "",
    })))
}

// ---------------------------------------------------------------------------
// Handlers: Push Messages & Inbox
// ---------------------------------------------------------------------------

/// `GET /api/console/push-messages` & `GET /api/agents/{agentId}/console/push-messages`
pub async fn get_push_messages(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    Query(q): Query<PushMessagesQuery>,
) -> ApiResult<CompactJson<PushMessagesResponse>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut messages: Vec<ConsolePushMessage> = if let Some(ref sid) = q.session_id {
        let mut items = ws.console_push.take(sid);
        if ws.agent_id == "default" {
            items.extend(state.console_push.take(sid));
        }
        items
    } else {
        let mut items = ws.console_push.get_recent(None)?;
        if ws.agent_id == "default" {
            items.extend(state.console_push.get_recent(None)?);
        }
        items
    };
    let mut seen_msg_ids = HashSet::new();
    messages.retain(|m| seen_msg_ids.insert(m.id.clone()));

    let mut all_pending = ws.approval_service.get_all_pending_by_agent(&ws.agent_id);
    let mut seen_req_ids: HashSet<String> =
        all_pending.iter().map(|p| p.request_id.clone()).collect();
    for p in state
        .approval_service
        .get_all_pending_by_agent(&ws.agent_id)
    {
        if seen_req_ids.insert(p.request_id.clone()) {
            all_pending.push(p);
        }
    }

    let approvals_data: Vec<Value> = all_pending
        .iter()
        .map(|p| {
            let disp = approval_display_fields(p);
            let tool_params = p
                .extra
                .get("tool_call")
                .and_then(Value::as_object)
                .and_then(|tc| tc.get("input"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let source_type = p
                .extra
                .get("source_type")
                .and_then(Value::as_str)
                .unwrap_or("tool_guard");
            let driver = p.extra.get("driver").cloned().unwrap_or(Value::Null);
            let reasoning = p
                .extra
                .get("reasoning")
                .and_then(Value::as_str)
                .unwrap_or("");
            json!({
                "request_id": p.request_id,
                "session_id": p.session_id,
                "root_session_id": p.root_session_id,
                "owner_agent_id": p.owner_agent_id,
                "agent_id": p.agent_id,
                "tool_name": p.tool_name,
                "tool_display_name": disp.tool_display_name,
                "tool_source": disp.tool_source,
                "exact_target": disp.exact_target,
                "similar_target": disp.similar_target,
                "is_generalized": disp.is_generalized,
                "approval_behavior": disp.approval_behavior,
                "severity": p.severity,
                "findings_count": p.findings_count,
                "findings_summary": p.result_summary,
                "tool_params": tool_params,
                "source_type": source_type,
                "driver": driver,
                "reasoning": reasoning,
                "created_at": p.created_at,
                "timeout_seconds": p.timeout_seconds,
            })
        })
        .collect();

    let mut notifications: Vec<NotificationEvent> = ws.notification_store.snapshot();
    if ws.agent_id == "default" {
        let mut seen_n: HashSet<String> = notifications.iter().map(|n| n.id.clone()).collect();
        for n in state.notification_store.snapshot() {
            if seen_n.insert(n.id.clone()) {
                notifications.push(n);
            }
        }
    }

    Ok(CompactJson(PushMessagesResponse {
        messages,
        pending_approvals: approvals_data,
        notification_events: notifications,
    }))
}

struct ParsedInboxQuery {
    limit: usize,
    offset: usize,
    source_types: HashSet<String>,
    status: Option<String>,
    agent_id: Option<String>,
    unread_only: bool,
    exclude_acl_pending: bool,
    event_id: Option<String>,
}

fn parse_inbox_raw_query(raw_query: Option<&str>) -> ApiResult<ParsedInboxQuery> {
    let mut limit: usize = 50;
    let mut offset: usize = 0;
    let mut source_types: HashSet<String> = HashSet::new();
    let mut status: Option<String> = None;
    let mut agent_id: Option<String> = None;
    let mut unread_only = false;
    let mut exclude_acl_pending = false;
    let mut event_id: Option<String> = None;

    if let Some(q) = raw_query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            match k.as_ref() {
                "limit" => {
                    let val = v.parse::<usize>().map_err(|_| {
                        ApiError::validation(vec![ValidationErrorItem {
                            error_type: "int_parsing".to_string(),
                            loc: vec![
                                Value::String("query".to_string()),
                                Value::String("limit".to_string()),
                            ],
                            msg: "Input should be a valid integer".to_string(),
                            input: Value::String(v.into_owned()),
                        }])
                    })?;
                    if !(1..=500).contains(&val) {
                        return Err(ApiError::validation(vec![ValidationErrorItem {
                            error_type: "value_error".to_string(),
                            loc: vec![
                                Value::String("query".to_string()),
                                Value::String("limit".to_string()),
                            ],
                            msg: "limit must be between 1 and 500".to_string(),
                            input: json!(val),
                        }]));
                    }
                    limit = val;
                }
                "offset" => {
                    offset = v.parse::<usize>().map_err(|_| {
                        ApiError::validation(vec![ValidationErrorItem {
                            error_type: "int_parsing".to_string(),
                            loc: vec![
                                Value::String("query".to_string()),
                                Value::String("offset".to_string()),
                            ],
                            msg: "Input should be a valid integer".to_string(),
                            input: Value::String(v.into_owned()),
                        }])
                    })?;
                }
                "source_type" | "source_types" => {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        source_types.insert(trimmed.to_string());
                    }
                }
                "status" if !v.is_empty() => {
                    status = Some(v.into_owned());
                }
                "agent_id" if !v.is_empty() => {
                    agent_id = Some(v.into_owned());
                }
                "unread_only" => {
                    unread_only = matches!(v.as_ref(), "1" | "true" | "True");
                }
                "exclude_acl_pending" => {
                    exclude_acl_pending = matches!(v.as_ref(), "1" | "true" | "True");
                }
                "event_id" if !v.is_empty() => {
                    event_id = Some(v.into_owned());
                }
                _ => {}
            }
        }
    }

    Ok(ParsedInboxQuery {
        limit,
        offset,
        source_types,
        status,
        agent_id,
        unread_only,
        exclude_acl_pending,
        event_id,
    })
}

/// `GET /api/console/inbox/events` & `GET /api/agents/{agentId}/console/inbox/events`
pub async fn get_inbox_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    RawQuery(raw_q): RawQuery,
) -> ApiResult<CompactJson<InboxEventsResponse>> {
    let q = parse_inbox_raw_query(raw_q.as_deref())?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;

    let store_query = InboxQuery {
        limit: 5000,
        offset: 0,
        source_types: if q.source_types.is_empty() {
            None
        } else {
            Some(q.source_types.clone())
        },
        status: q.status.clone(),
        agent_id: q.agent_id.clone(),
        unread_only: false,
    };

    let mut events: Vec<InboxEvent> = ws.inbox_store.query_events(&store_query)?;
    if ctx.path_agent_id.is_none() || ws.agent_id == "default" {
        let mut seen: HashSet<String> = events.iter().map(|e| e.id.clone()).collect();
        for ev in state.inbox.query_events(&store_query)? {
            if seen.insert(ev.id.clone()) {
                events.push(ev);
            }
        }
    }

    if let Some(ref eid) = q.event_id {
        events.retain(|e| &e.id == eid);
    }
    if q.exclude_acl_pending {
        events.retain(|e| e.payload.get("acl_status").and_then(Value::as_str) != Some("pending"));
    }

    events.sort_by(|a, b| b.created_at.total_cmp(&a.created_at));
    let unread_count = events.iter().filter(|e| !e.read).count();
    if q.unread_only {
        events.retain(|e| !e.read);
    }
    let total = events.len();
    let page: Vec<InboxEvent> = events.into_iter().skip(q.offset).take(q.limit).collect();

    Ok(CompactJson(InboxEventsResponse {
        events: page,
        total,
        unread_count,
    }))
}

/// `POST /api/console/inbox/read` & `POST /api/agents/{agentId}/console/inbox/read`
pub async fn post_mark_inbox_read(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(payload): JsonBody<MarkInboxReadRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut updated = 0usize;

    if payload.all {
        let sources: HashSet<String> = payload
            .source_types
            .unwrap_or_default()
            .into_iter()
            .collect();
        if sources.is_empty() && payload.agent_id.is_none() {
            updated += ws.inbox_store.mark_all_read(None)?;
            if ctx.path_agent_id.is_none() || ws.agent_id == "default" {
                updated += state.inbox.mark_all_read(None)?;
            }
        } else {
            let query = InboxQuery {
                limit: 5000,
                offset: 0,
                source_types: if sources.is_empty() {
                    None
                } else {
                    Some(sources)
                },
                status: None,
                agent_id: payload.agent_id.clone(),
                unread_only: true,
            };
            let ws_ids: Vec<String> = ws
                .inbox_store
                .query_events(&query)?
                .into_iter()
                .map(|e| e.id)
                .collect();
            if !ws_ids.is_empty() {
                updated += ws.inbox_store.mark_read(&ws_ids)?;
            }
            if ctx.path_agent_id.is_none() || ws.agent_id == "default" {
                let st_ids: Vec<String> = state
                    .inbox
                    .query_events(&query)?
                    .into_iter()
                    .map(|e| e.id)
                    .collect();
                if !st_ids.is_empty() {
                    updated += state.inbox.mark_read(&st_ids)?;
                }
            }
        }
    } else if !payload.event_ids.is_empty() {
        updated += ws.inbox_store.mark_read(&payload.event_ids)?;
        if ctx.path_agent_id.is_none() || ws.agent_id == "default" {
            updated += state.inbox.mark_read(&payload.event_ids)?;
        }
    }

    Ok(CompactJson(json!({ "updated": updated })))
}

fn find_event_run_id(events: &[InboxEvent], event_id: &str) -> Option<String> {
    events
        .iter()
        .find(|e| e.id == event_id)
        .and_then(|e| e.payload.get("run_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

fn is_run_id_referenced(events: &[InboxEvent], run_id: &str) -> bool {
    events
        .iter()
        .any(|e| e.payload.get("run_id").and_then(Value::as_str) == Some(run_id))
}

/// `DELETE /api/console/inbox/events/{event_id}`
pub async fn delete_inbox_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let event_id = params.require("event_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;

    let all_ws = ws.inbox_store.query_events(&InboxQuery {
        limit: 5000,
        ..InboxQuery::default()
    })?;
    let mut run_id = find_event_run_id(&all_ws, &event_id);
    let mut deleted = ws.inbox_store.delete_event(&event_id)?;

    if !deleted && (ctx.path_agent_id.is_none() || ws.agent_id == "default") {
        let all_st = state.inbox.query_events(&InboxQuery {
            limit: 5000,
            ..InboxQuery::default()
        })?;
        run_id = find_event_run_id(&all_st, &event_id);
        deleted = state.inbox.delete_event(&event_id)?;
    }

    if !deleted {
        return Err(ApiError::not_found_detail("event not found"));
    }

    let mut trace_deleted = false;
    if let Some(ref rid) = run_id {
        let rem_ws = ws.inbox_store.query_events(&InboxQuery {
            limit: 5000,
            ..InboxQuery::default()
        })?;
        let rem_st = state.inbox.query_events(&InboxQuery {
            limit: 5000,
            ..InboxQuery::default()
        })?;
        if !is_run_id_referenced(&rem_ws, rid) && !is_run_id_referenced(&rem_st, rid) {
            trace_deleted = ws.inbox_trace_store.delete_trace(rid).unwrap_or(false)
                || state.inbox_trace.delete_trace(rid).unwrap_or(false);
        }
    }

    Ok(CompactJson(json!({
        "deleted": true,
        "trace_deleted": trace_deleted,
        "run_id": run_id,
    })))
}

/// `GET /api/console/inbox/traces/{run_id}`
pub async fn get_inbox_trace(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let run_id = params.require("run_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let trace = ws
        .inbox_trace_store
        .get_trace(&run_id)?
        .or(state.inbox_trace.get_trace(&run_id)?)
        .ok_or_else(|| ApiError::not_found_detail("trace not found"))?;
    Ok(CompactJson(to_json_value(&trace)?))
}

// ---------------------------------------------------------------------------
// Handlers: Background Chat Tasks
// ---------------------------------------------------------------------------

/// `POST /api/console/chat/task` & `POST /api/agents/{agentId}/console/chat/task`
pub async fn post_console_chat_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let effective_timeout = parse_stream_task_timeout(raw.get("timeout"))?;
    let (mut req, session_id, user_id, channel, chat_id_override, _) =
        extract_agent_request_from_console_payload(&raw)?;

    let mut existing_chat = None;
    if let Some(ref cid) = chat_id_override {
        existing_chat = ws.chat_service.get_chat(cid).await?;
    }
    if existing_chat.is_none() {
        existing_chat = ws
            .chat_service
            .get_chat_by_session(&session_id, &channel, Some(&user_id))
            .await?;
    }
    let chat = if let Some(c) = existing_chat {
        c
    } else {
        let placeholder = req
            .input
            .first()
            .map(Message::text_content)
            .filter(|s| !s.trim().is_empty());
        ws.chat_service
            .get_or_create_chat(
                &session_id,
                &user_id,
                &channel,
                placeholder.as_deref(),
                SessionSource::Chat,
                None,
                None,
                None,
            )
            .await?
    };

    if ws.task_tracker.get_status(&chat.id).await == "running" {
        return Err(ApiError::conflict(
            "A task is already running for this chat. Wait for it to finish or use a different session_id.",
        ));
    }

    req.extra
        .insert("chat_id".to_string(), Value::String(chat.id.clone()));
    persist_pending_project_dirs(&ws, &chat.id, &raw).await?;

    let task_id = format!("task-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let started_at = unix_now_secs();
    {
        let mut tasks = state.console_bg_tasks.write().await;
        tasks.insert(
            task_id.clone(),
            ConsoleBackgroundTask {
                status: "running".to_string(),
                started_at: Some(started_at),
                finished_at: None,
                result: None,
            },
        );
    }

    let state_bg = Arc::clone(&state);
    let task_id_bg = task_id.clone();
    let chat_id_bg = chat.id.clone();
    tokio::spawn(async move {
        let fut = ws.run_query(req);
        let outcome = tokio::time::timeout(Duration::from_secs(effective_timeout), fut).await;
        let result_val = match outcome {
            Ok(Ok(events)) => {
                let text = extract_assistant_text_from_events(&events);
                let mut output = Vec::new();
                if !text.is_empty() {
                    output.push(json!({
                        "role": "assistant",
                        "content": [{ "type": "text", "text": text }],
                    }));
                }
                json!({
                    "status": "completed",
                    "session_id": session_id,
                    "output": output,
                })
            }
            Ok(Err(err)) => json!({
                "status": "failed",
                "error": { "message": err.to_string() },
            }),
            Err(_) => {
                let _ = ws.task_tracker.stop_run(&chat_id_bg).await;
                json!({
                    "status": "failed",
                    "error": {
                        "message": format!("Task timed out after {effective_timeout}s"),
                        "code": "timeout",
                    },
                })
            }
        };
        let mut tasks = state_bg.console_bg_tasks.write().await;
        if let Some(bg) = tasks.get_mut(&task_id_bg) {
            bg.status = "finished".to_string();
            bg.finished_at = Some(unix_now_secs());
            bg.result = Some(result_val);
        }
    });

    Ok(CompactJson(json!({
        "task_id": task_id,
        "timeout": effective_timeout,
    })))
}

/// `GET /api/console/chat/task/{task_id}` & `GET /api/agents/{agentId}/console/chat/task/{task_id}`
pub async fn get_console_chat_task(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let task_id = params.require("task_id")?.to_string();
    let tasks = state.console_bg_tasks.read().await;
    let Some(bg) = tasks.get(&task_id) else {
        return Err(ApiError::not_found_detail(format!(
            "Task not found: {task_id}"
        )));
    };
    let mut out = BTreeMap::new();
    out.insert("status".to_string(), Value::String(bg.status.clone()));
    if let Some(st) = bg.started_at {
        out.insert("started_at".to_string(), json!(st));
    }
    if bg.status == "finished" {
        if let Some(ref res) = bg.result {
            out.insert("result".to_string(), res.clone());
        }
    }
    Ok(CompactJson(Value::Object(out.into_iter().collect())))
}
