//! Chat CRUD, groups, archive, project-dir bindings, model/thinking settings,
//! message pagination, steer queue, and turn-fork routes.
//!
//! All handlers are shared across both `/api/chats/*` and `/api/agents/{agentId}/chats/*`
//! using [`PathParamMap`] and [`resolve_agent_workspace`].

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use qwenpaw_agent::chat_service::{
    DEFAULT_MESSAGE_PAGE_MAX_BYTES, MAX_BATCH_SIZE, MIN_MESSAGE_PAGE_MAX_BYTES,
};
use qwenpaw_agent::{
    resolve_chat_in_config, ChatSteerState, ForkCapabilityView, ProjectDirInput, ProjectDirsView,
    ThinkingView,
};
use qwenpaw_config::ModelSlotConfig;
use qwenpaw_providers::ThinkingControl;
use qwenpaw_storage::SteerEntry;
use qwenpaw_types::constants::normalize_resolved_path;
use qwenpaw_types::{
    BatchArchiveResult, ChatGroup, ChatGroupCreate, ChatGroupOrderUpdate, ChatGroupUpdate,
    ChatHistory, ChatMessagePage, ChatSpec, ChatUpdate, ChatUserMessagePage, QwenPawError,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{
    parse_json_body, validate_required_fields, JsonBody, PathParamMap, RequiredFields,
    ValidatedJson,
};
use crate::json::CompactJson;
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

// ---------------------------------------------------------------------------
// Query / Body DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct ListChatsQuery {
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub archived: Option<bool>,
    #[serde(default)]
    pub include_app_owned: bool,
}

#[derive(Debug, Deserialize)]
pub struct ResolveChatQuery {
    pub reference_id: String,
    #[serde(default)]
    pub current_agent_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BatchChatIdsRequest {
    pub chat_ids: Vec<String>,
}

impl RequiredFields for BatchChatIdsRequest {
    fn required_fields() -> &'static [&'static str] {
        &["chat_ids"]
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct ThinkingDefaultQuery {
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PutThinkingQuery {
    #[serde(default)]
    pub model_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GetChatQuery {
    #[serde(default = "default_true")]
    pub full_history: bool,
    #[serde(default = "default_true")]
    pub include_app_owned: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct ChatMessagesQuery {
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default = "default_msg_limit")]
    pub limit: usize,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default = "default_true")]
    pub include_app_owned: bool,
}

fn default_msg_limit() -> usize {
    5
}

#[derive(Debug, Deserialize)]
pub struct ChatUserMessagesQuery {
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default = "default_user_msg_limit")]
    pub limit: usize,
    #[serde(default = "default_true")]
    pub include_app_owned: bool,
}

fn default_user_msg_limit() -> usize {
    20
}

#[derive(Debug, Default, Deserialize)]
pub struct SteerQuery {
    #[serde(default)]
    pub turn_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SteerCreateRequest {
    pub turn_id: String,
    pub client_message_id: String,
    pub content: Vec<Value>,
}

impl RequiredFields for SteerCreateRequest {
    fn required_fields() -> &'static [&'static str] {
        &["turn_id", "client_message_id", "content"]
    }
}

#[derive(Debug, Deserialize)]
pub struct ForkCapabilityQuery {
    pub turn_id: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct ForkChatRequest {
    #[serde(default)]
    pub turn_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ProjectDirUpdateRequest {
    pub project_dir: String,
}

impl RequiredFields for ProjectDirUpdateRequest {
    fn required_fields() -> &'static [&'static str] {
        &["project_dir"]
    }
}

#[derive(Debug, Deserialize)]
pub struct ProjectDirsUpdateRequest {
    pub project_dirs: Vec<ProjectDirInput>,
}

impl RequiredFields for ProjectDirsUpdateRequest {
    fn required_fields() -> &'static [&'static str] {
        &["project_dirs"]
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectDirectoryResponse {
    pub project_dir: Option<String>,
    pub source: String,
    pub effective_project_dir: String,
    pub agent_project_dir: Option<String>,
    pub exists: bool,
    pub is_workspace: bool,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn build_single_project_dir_response(
    view: ProjectDirsView,
    ws_dir: &std::path::Path,
) -> ProjectDirectoryResponse {
    let ws_str =
        normalize_resolved_path(fs::canonicalize(ws_dir).unwrap_or_else(|_| ws_dir.to_path_buf()))
            .to_string_lossy()
            .into_owned();
    if let Some(first) = view.project_dirs.into_iter().next() {
        let project_dir = if view.source == "workspace_fallback" {
            None
        } else {
            Some(first.path.clone())
        };
        ProjectDirectoryResponse {
            project_dir,
            source: view.source,
            effective_project_dir: first.path,
            agent_project_dir: view.agent_project_dir,
            exists: first.exists,
            is_workspace: first.is_workspace,
        }
    } else {
        ProjectDirectoryResponse {
            project_dir: None,
            source: view.source,
            effective_project_dir: ws_str,
            agent_project_dir: view.agent_project_dir,
            exists: ws_dir.is_dir(),
            is_workspace: true,
        }
    }
}

fn map_chat_error(err: QwenPawError) -> ApiError {
    match err {
        QwenPawError::Validation(msg) => ApiError::bad_request(msg),
        QwenPawError::NotFound(msg) => ApiError::not_found_detail(msg),
        other => ApiError::from(other),
    }
}

// ---------------------------------------------------------------------------
// Handlers: Chats CRUD & Batch
// ---------------------------------------------------------------------------

/// `GET /api/chats` & `GET /api/agents/{agentId}/chats`
pub async fn list_chats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    Query(q): Query<ListChatsQuery>,
) -> ApiResult<CompactJson<Vec<ChatSpec>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let live_statuses = ws.task_tracker.active_chat_statuses().await;
    let chats = ws
        .chat_service
        .list_chats_with_status_map(
            q.user_id.as_deref(),
            q.channel.as_deref(),
            q.archived,
            q.include_app_owned,
            &live_statuses,
        )
        .await?;
    Ok(CompactJson(chats))
}

/// `POST /api/chats` & `POST /api/agents/{agentId}/chats`
pub async fn create_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<ChatSpec>> {
    validate_required_fields(&raw, &["session_id", "user_id"])?;
    let spec: ChatSpec = serde_json::from_value(raw.clone()).map_err(|err| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: err.to_string(),
            input: raw,
        }])
    })?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let created = ws
        .chat_service
        .create_chat(spec)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(created))
}

/// `GET /api/chats/resolve` & `GET /api/agents/{agentId}/chats/resolve`
pub async fn resolve_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    Query(q): Query<ResolveChatQuery>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = state.config_store.load_config()?;
    let current = q.current_agent_id.as_deref().or(Some(ws.agent_id.as_str()));
    match resolve_chat_in_config(&cfg, &q.reference_id, current).await {
        Ok(res) => Ok(CompactJson(json!({
            "agent_id": res.agent_id,
            "chat": res.chat,
        }))),
        Err(QwenPawError::Validation(msg)) => Err(ApiError::conflict(msg)),
        Err(err) => Err(map_chat_error(err)),
    }
}

/// `POST /api/chats/batch-delete` & `POST /api/agents/{agentId}/chats/batch-delete`
pub async fn batch_delete_chats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(chat_ids): JsonBody<Vec<String>>,
) -> ApiResult<CompactJson<Value>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    for cid in &chat_ids {
        let _ = ws.task_tracker.stop_run(cid).await;
    }
    let deleted = ws
        .chat_service
        .batch_delete_chats(&chat_ids)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(json!({ "deleted": deleted })))
}

/// `POST /api/chats/actions/batch-archive`
pub async fn batch_archive_chats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<BatchChatIdsRequest>,
) -> ApiResult<CompactJson<BatchArchiveResult>> {
    if body.chat_ids.len() > MAX_BATCH_SIZE {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "too_long".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("chat_ids".to_string()),
            ],
            msg: format!("List should have at most {MAX_BATCH_SIZE} items after validation"),
            input: json!(body.chat_ids),
        }]));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let live_statuses = ws.task_tracker.active_chat_statuses().await;
    let res = ws
        .chat_service
        .batch_archive_chats(&body.chat_ids, Some(&live_statuses))
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(res))
}

/// `POST /api/chats/actions/batch-unarchive`
pub async fn batch_unarchive_chats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<BatchChatIdsRequest>,
) -> ApiResult<CompactJson<BatchArchiveResult>> {
    if body.chat_ids.len() > MAX_BATCH_SIZE {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "too_long".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("chat_ids".to_string()),
            ],
            msg: format!("List should have at most {MAX_BATCH_SIZE} items after validation"),
            input: json!(body.chat_ids),
        }]));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let res = ws
        .chat_service
        .batch_unarchive_chats(&body.chat_ids)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(res))
}

// ---------------------------------------------------------------------------
// Handlers: Chat Groups
// ---------------------------------------------------------------------------

/// `GET /api/chats/groups`
pub async fn list_chat_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<ChatGroup>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let groups = ws.chat_service.list_groups().await?;
    Ok(CompactJson(groups))
}

/// `POST /api/chats/groups`
pub async fn create_chat_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<ChatGroupCreate>,
) -> ApiResult<CompactJson<ChatGroup>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let group = ws
        .chat_service
        .create_group(&body.name)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(group))
}

/// `PUT /api/chats/groups/order`
pub async fn reorder_chat_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<ChatGroupOrderUpdate>,
) -> ApiResult<CompactJson<Vec<ChatGroup>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let groups = ws
        .chat_service
        .reorder_groups(&body.group_ids)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(groups))
}

/// `PUT /api/chats/groups/{group_id}`
pub async fn update_chat_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<ChatGroupUpdate>,
) -> ApiResult<CompactJson<ChatGroup>> {
    let group_id = params.require("group_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let updated = ws
        .chat_service
        .update_group(&group_id, body)
        .await
        .map_err(map_chat_error)?
        .ok_or_else(|| ApiError::not_found_detail("Chat group not found"))?;
    Ok(CompactJson(updated))
}

/// `DELETE /api/chats/groups/{group_id}`
pub async fn delete_chat_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let group_id = params.require("group_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    match ws.chat_service.delete_group(&group_id).await {
        Ok(true) => Ok(CompactJson(json!({
            "success": true,
            "group_id": group_id,
        }))),
        Ok(false) => Err(ApiError::not_found_detail("Chat group not found")),
        Err(QwenPawError::Validation(msg)) => Err(ApiError::conflict(msg)),
        Err(err) => Err(map_chat_error(err)),
    }
}

// ---------------------------------------------------------------------------
// Handlers: Thinking & Model
// ---------------------------------------------------------------------------

/// `GET /api/chats/thinking-default`
pub async fn get_default_thinking(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    Query(q): Query<ThinkingDefaultQuery>,
) -> ApiResult<CompactJson<ThinkingView>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let selected = match (q.provider_id, q.model) {
        (Some(p), Some(m)) if !p.trim().is_empty() && !m.trim().is_empty() => {
            Some(ModelSlotConfig {
                provider_id: p,
                model: m,
            })
        }
        _ => None,
    };
    let view =
        ws.chat_service
            .thinking_view(&cfg, &state.provider_manager, None, selected.as_ref(), None);
    Ok(CompactJson(view))
}

/// `GET /api/chats/{chat_id}/thinking`
pub async fn get_chat_thinking(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ThinkingView>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let view = ws
        .chat_service
        .get_chat_thinking_view(&chat_id, &cfg, &state.provider_manager)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(view))
}

/// `PUT /api/chats/{chat_id}/thinking`
pub async fn put_chat_thinking(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<PutThinkingQuery>,
    JsonBody(pref): JsonBody<ThinkingControl>,
) -> ApiResult<CompactJson<ThinkingView>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    match ws
        .chat_service
        .put_chat_thinking(
            &chat_id,
            &cfg,
            &state.provider_manager,
            &pref,
            q.model_key.as_deref(),
        )
        .await
    {
        Ok(view) => Ok(CompactJson(view)),
        Err(QwenPawError::AgentState(msg)) => Err(ApiError::conflict(msg)),
        Err(QwenPawError::Validation(msg)) => {
            Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![Value::String("body".to_string())],
                msg,
                input: serde_json::to_value(&pref).unwrap_or(Value::Null),
            }]))
        }
        Err(err) => Err(map_chat_error(err)),
    }
}

/// `PUT /api/chats/{chat_id}/model`
pub async fn put_chat_model(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    bytes: Bytes,
) -> ApiResult<CompactJson<ThinkingView>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let slot: Option<ModelSlotConfig> = if bytes.is_empty() {
        None
    } else {
        parse_json_body::<Option<ModelSlotConfig>>(&bytes)?
    };
    match ws
        .chat_service
        .put_chat_model(&chat_id, &cfg, &state.provider_manager, slot.as_ref())
        .await
    {
        Ok(view) => Ok(CompactJson(view)),
        Err(QwenPawError::Validation(msg)) => {
            Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![Value::String("body".to_string())],
                msg,
                input: serde_json::to_value(&slot).unwrap_or(Value::Null),
            }]))
        }
        Err(err) => Err(map_chat_error(err)),
    }
}

// ---------------------------------------------------------------------------
// Handlers: Per-Chat Operations
// ---------------------------------------------------------------------------

/// `POST /api/chats/{chat_id}/archive`
pub async fn archive_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ChatSpec>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let live = ws.task_tracker.get_status(&chat_id).await;
    match ws.chat_service.archive_chat(&chat_id, Some(&live)).await {
        Ok(Some(chat)) => Ok(CompactJson(chat)),
        Ok(None) => Err(ApiError::chat_not_found(&chat_id)),
        Err(QwenPawError::AgentState(msg)) => Err(ApiError::conflict(msg)),
        Err(err) => Err(map_chat_error(err)),
    }
}

/// `POST /api/chats/{chat_id}/unarchive`
pub async fn unarchive_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ChatSpec>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let chat = ws
        .chat_service
        .unarchive_chat(&chat_id)
        .await
        .map_err(map_chat_error)?
        .ok_or_else(|| ApiError::chat_not_found(&chat_id))?;
    Ok(CompactJson(chat))
}

/// `GET /api/chats/{chat_id}/project-dir`
pub async fn get_chat_project_dir(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ProjectDirectoryResponse>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let view = ws
        .chat_service
        .get_project_dirs(&chat_id, &ws.workspace_dir, Some(&cfg))
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(build_single_project_dir_response(
        view,
        &ws.workspace_dir,
    )))
}

/// `PUT /api/chats/{chat_id}/project-dir`
pub async fn put_chat_project_dir(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    ValidatedJson(body): ValidatedJson<ProjectDirUpdateRequest>,
) -> ApiResult<CompactJson<ProjectDirectoryResponse>> {
    let chat_id = params.require("chat_id")?.to_string();
    let trimmed = body.project_dir.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("project_dir must be non-empty"));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_dir() {
        return Err(ApiError::bad_request(format!(
            "Project directory is unavailable: {trimmed}"
        )));
    }
    let canon = normalize_resolved_path(fs::canonicalize(&path).unwrap_or(path));
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let view = ws
        .chat_service
        .bind_project_dirs(
            &chat_id,
            &ws.workspace_dir,
            Some(&cfg),
            vec![ProjectDirInput {
                path: canon.to_string_lossy().into_owned(),
                label: None,
            }],
        )
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(build_single_project_dir_response(
        view,
        &ws.workspace_dir,
    )))
}

/// `DELETE /api/chats/{chat_id}/project-dir`
pub async fn delete_chat_project_dir(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ProjectDirectoryResponse>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let view = ws
        .chat_service
        .clear_project_dirs(&chat_id, &ws.workspace_dir, Some(&cfg))
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(build_single_project_dir_response(
        view,
        &ws.workspace_dir,
    )))
}

/// `GET /api/chats/{chat_id}/project-dirs`
pub async fn get_chat_project_dirs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ProjectDirsView>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let view = ws
        .chat_service
        .get_project_dirs(&chat_id, &ws.workspace_dir, Some(&cfg))
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(view))
}

/// `PUT /api/chats/{chat_id}/project-dirs`
pub async fn put_chat_project_dirs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    ValidatedJson(body): ValidatedJson<ProjectDirsUpdateRequest>,
) -> ApiResult<CompactJson<ProjectDirsView>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    match ws
        .chat_service
        .bind_project_dirs(&chat_id, &ws.workspace_dir, Some(&cfg), body.project_dirs)
        .await
    {
        Ok(view) => Ok(CompactJson(view)),
        Err(QwenPawError::Validation(msg)) => {
            Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("project_dirs".to_string()),
                ],
                msg,
                input: Value::Null,
            }]))
        }
        Err(err) => Err(map_chat_error(err)),
    }
}

/// `DELETE /api/chats/{chat_id}/project-dirs`
pub async fn delete_chat_project_dirs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ProjectDirsView>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let view = ws
        .chat_service
        .clear_project_dirs(&chat_id, &ws.workspace_dir, Some(&cfg))
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(view))
}

/// `GET /api/chats/{chat_id}/status`
pub async fn get_chat_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    if ws.chat_service.get_chat(&chat_id).await?.is_none() {
        return Err(ApiError::chat_not_found(&chat_id));
    }
    let status = ws.task_tracker.get_status(&chat_id).await;
    Ok(CompactJson(json!({ "status": status })))
}

/// `GET /api/chats/{chat_id}/messages`
pub async fn get_chat_messages(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<ChatMessagesQuery>,
) -> ApiResult<CompactJson<ChatMessagePage>> {
    if !(1..=100).contains(&q.limit) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("limit".to_string()),
            ],
            msg: "limit must be between 1 and 100".to_string(),
            input: json!(q.limit),
        }]));
    }
    let max_bytes = q.max_bytes.unwrap_or(DEFAULT_MESSAGE_PAGE_MAX_BYTES);
    if !(MIN_MESSAGE_PAGE_MAX_BYTES..=4 * 1024 * 1024).contains(&max_bytes) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("max_bytes".to_string()),
            ],
            msg: "max_bytes out of valid range".to_string(),
            input: json!(max_bytes),
        }]));
    }
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let page = ws
        .chat_service
        .get_chat_messages(
            &chat_id,
            q.before.as_deref(),
            q.limit,
            Some(max_bytes),
            q.include_app_owned,
        )
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(page))
}

/// `GET /api/chats/{chat_id}/user-messages`
pub async fn get_chat_user_messages(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<ChatUserMessagesQuery>,
) -> ApiResult<CompactJson<ChatUserMessagePage>> {
    if !(1..=1000).contains(&q.limit) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("limit".to_string()),
            ],
            msg: "limit must be between 1 and 1000".to_string(),
            input: json!(q.limit),
        }]));
    }
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let page = ws
        .chat_service
        .get_chat_user_messages(&chat_id, q.before.as_deref(), q.limit, q.include_app_owned)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(page))
}

/// `GET /api/chats/{chat_id}/user-messages/{message_id}`
pub async fn get_chat_user_message_text(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let chat_id = params.require("chat_id")?.to_string();
    let message_id = params.require("message_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let text = ws
        .chat_service
        .get_chat_user_message_text(&chat_id, &message_id)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(json!({ "text": text })))
}

/// `GET /api/chats/{chat_id}/steer`
pub async fn get_chat_steer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<SteerQuery>,
) -> ApiResult<CompactJson<ChatSteerState>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let steer_state = ws
        .chat_service
        .get_steer(&chat_id, q.turn_id.as_deref(), None)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(steer_state))
}

/// `POST /api/chats/{chat_id}/steer`
pub async fn post_chat_steer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    ValidatedJson(body): ValidatedJson<SteerCreateRequest>,
) -> ApiResult<CompactJson<SteerEntry>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    match ws
        .chat_service
        .accept_steer(
            &chat_id,
            &body.turn_id,
            &body.client_message_id,
            body.content,
            None,
        )
        .await
    {
        Ok(entry) => Ok(CompactJson(entry)),
        Err(QwenPawError::AgentState(code)) => match code.as_str() {
            "idempotency_conflict" => Err(ApiError::conflict_code(
                "idempotency_conflict",
                "client_message_id already used with different turn_id or content",
            )),
            "no_active_turn" => Err(ApiError::conflict_code(
                "no_active_turn",
                "Turn is not currently running",
            )),
            "capacity_exceeded" => Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "code": "capacity_exceeded",
                    "message": "Steer queue capacity exceeded",
                }),
            )),
            other => Err(ApiError::conflict(other)),
        },
        Err(err) => Err(map_chat_error(err)),
    }
}

/// `GET /api/chats/{chat_id}/fork-capability`
pub async fn get_fork_capability(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<ForkCapabilityQuery>,
) -> ApiResult<CompactJson<ForkCapabilityView>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cap = ws
        .chat_service
        .fork_capability(&chat_id, &q.turn_id)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(cap))
}

/// `POST /api/chats/{chat_id}/fork`
pub async fn post_fork_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    bytes: Bytes,
) -> ApiResult<CompactJson<ChatSpec>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    if ws.task_tracker.get_status(&chat_id).await == "running" {
        return Err(ApiError::conflict("Chat is currently running"));
    }
    let turn_id = if bytes.is_empty() {
        None
    } else {
        parse_json_body::<Option<ForkChatRequest>>(&bytes)?.and_then(|req| req.turn_id)
    };
    match ws
        .chat_service
        .fork_chat(&chat_id, turn_id.as_deref())
        .await
    {
        Ok(forked) => Ok(CompactJson(forked)),
        Err(QwenPawError::AgentState(msg)) => Err(ApiError::conflict(msg)),
        Err(err) => Err(map_chat_error(err)),
    }
}

/// `GET /api/chats/{chat_id}`
pub async fn get_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<GetChatQuery>,
) -> ApiResult<CompactJson<ChatHistory>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let live = ws.task_tracker.get_status(&chat_id).await;
    let hist = ws
        .chat_service
        .get_chat_history(&chat_id, q.full_history, Some(&live), q.include_app_owned)
        .await
        .map_err(map_chat_error)?;
    Ok(CompactJson(hist))
}

/// `PUT /api/chats/{chat_id}`
pub async fn update_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(patch): JsonBody<ChatUpdate>,
) -> ApiResult<CompactJson<ChatSpec>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let updated = ws
        .chat_service
        .patch_chat(&chat_id, patch)
        .await
        .map_err(map_chat_error)?
        .ok_or_else(|| ApiError::chat_not_found(&chat_id))?;
    Ok(CompactJson(updated))
}

/// `DELETE /api/chats/{chat_id}`
pub async fn delete_chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let chat_id = params.require("chat_id")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let _ = ws.task_tracker.stop_run(&chat_id).await;
    let deleted = ws
        .chat_service
        .delete_chat(&chat_id)
        .await
        .map_err(map_chat_error)?;
    if !deleted {
        return Err(ApiError::chat_not_found(&chat_id));
    }
    Ok(CompactJson(json!({ "deleted": true })))
}
