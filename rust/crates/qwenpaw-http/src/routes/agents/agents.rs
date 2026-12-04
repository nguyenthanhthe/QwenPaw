//! Agent CRUD, ordering, pinning, lifecycle, backend/model settings, and memory endpoints.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use qwenpaw_agent::{
    AgentMemoryBackendCatalog, AgentRuntimeStatus, CreateAgentInput, MultiAgentManager, Workspace,
};
use qwenpaw_config::{
    AgentMailConfig, AgentProfileConfig, AgentProfileRef, EmbeddingModelConfig,
    FallbackPolicyConfig, ModelSlotConfig, ThinkingLevel,
};
use qwenpaw_memory::{normalize_tag, MemoryConfig, ReMeMemoryStore};
use qwenpaw_types::QwenPawError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{parse_json_body, JsonBody, PathParamMap, RequiredFields, ValidatedJson};
use crate::json::CompactJson;
use crate::middleware::RequestAgentContext;
use crate::state::AppState;

use super::{
    redact_agent_profile_json, schedule_agent_reload, sync_qwenpawmail_driver_card,
    validate_model_slot_http,
};

// ---------------------------------------------------------------------------
// Request / Response DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ReorderAgentsRequest {
    pub agent_ids: Vec<String>,
}

impl RequiredFields for ReorderAgentsRequest {
    fn required_fields() -> &'static [&'static str] {
        &["agent_ids"]
    }
}

#[derive(Debug, Deserialize)]
pub struct PinAgentRequest {
    pub pinned: bool,
}

impl RequiredFields for PinAgentRequest {
    fn required_fields() -> &'static [&'static str] {
        &["pinned"]
    }
}

#[derive(Debug, Deserialize)]
pub struct ToggleAgentRequest {
    pub enabled: bool,
}

impl RequiredFields for ToggleAgentRequest {
    fn required_fields() -> &'static [&'static str] {
        &["enabled"]
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateAgentRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub workspace_dir: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub skill_names: Option<Vec<String>>,
    #[serde(default)]
    pub active_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub fallback_models: Vec<ModelSlotConfig>,
    #[serde(default)]
    pub fallback_policy: FallbackPolicyConfig,
    #[serde(default)]
    pub subagent_model: Option<ModelSlotConfig>,
    #[serde(default)]
    pub thinking_level: ThinkingLevel,
    #[serde(default)]
    pub thinking_budget: Option<u32>,
    #[serde(default)]
    pub mail: Option<AgentMailConfig>,
    #[serde(default = "default_qwenpaw_backend")]
    pub backend: String,
    #[serde(default)]
    pub backend_settings: BTreeMap<String, Value>,
}

impl RequiredFields for CreateAgentRequest {
    fn required_fields() -> &'static [&'static str] {
        &["name"]
    }
}

fn default_qwenpaw_backend() -> String {
    "qwenpaw".to_string()
}

#[derive(Debug, Deserialize)]
pub struct CopyAgentRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_true")]
    pub copy_agent_json: bool,
    #[serde(default = "default_true")]
    pub copy_md_files: bool,
    #[serde(default)]
    pub copy_skills: bool,
    #[serde(default)]
    pub copy_jobs: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
pub struct ReindexQuery {
    #[serde(default = "default_scope_all")]
    pub scope: String,
}

fn default_scope_all() -> String {
    "all".to_string()
}

#[derive(Debug, Default, Deserialize)]
pub struct TagsQuery {
    #[serde(default = "default_page_one")]
    pub page: usize,
    #[serde(default = "default_page_size")]
    pub page_size: usize,
}

#[derive(Debug, Deserialize)]
pub struct TagFilesQuery {
    pub tag: String,
    #[serde(default = "default_page_one")]
    pub page: usize,
    #[serde(default = "default_page_size")]
    pub page_size: usize,
}

fn default_page_one() -> usize {
    1
}

fn default_page_size() -> usize {
    50
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryComponentUsageView {
    pub bytes: u64,
    pub human: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryWorkerRuntimeStatusView {
    pub status: String,
    pub queue_pending: usize,
    pub tasks_running: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoMemoryRuntimeStatusView {
    pub enabled: bool,
    pub interval: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentMemoryRuntimeStatusView {
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryRuntimeStatusView {
    pub worker: MemoryWorkerRuntimeStatusView,
    pub auto_memory: AutoMemoryRuntimeStatusView,
    pub tasks: Vec<Value>,
    pub recent: RecentMemoryRuntimeStatusView,
    pub reindexing: bool,
    pub embedding_reindex_required: bool,
    pub embedding_reindex_undo_available: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReMeMemoryStatusResponseView {
    pub components: BTreeMap<String, BTreeMap<String, MemoryComponentUsageView>>,
    pub components_total: String,
    pub process_rss: String,
    pub runtime: MemoryRuntimeStatusView,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryTagItemView {
    pub tag: String,
    pub file_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryTagPageView {
    pub items: Vec<MemoryTagItemView>,
    pub total_tags: usize,
    pub page: usize,
    pub page_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryTagFileView {
    pub path: String,
    pub source: String,
    pub relative_path: String,
    pub name: String,
    pub description: String,
    pub modified_at: f64,
    pub memory_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryTagFilePageView {
    pub tag: String,
    pub items: Vec<MemoryTagFileView>,
    pub total_files: usize,
    pub page: usize,
    pub page_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryGraphNodeView {
    pub id: String,
    pub path: String,
    pub name: String,
    pub description: String,
    pub indexed: bool,
    #[serde(rename = "virtual")]
    pub is_virtual: bool,
    pub section: Option<String>,
    pub relative_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryGraphEdgeView {
    pub source: String,
    pub target: String,
    pub target_anchor: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryGraphSnapshotView {
    pub version: u32,
    pub nodes: Vec<MemoryGraphNodeView>,
    pub edges: Vec<MemoryGraphEdgeView>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn scoped_agent_id(params: &PathParamMap, ctx: &RequestAgentContext) -> ApiResult<String> {
    params
        .get("agentId")
        .map(str::to_string)
        .or_else(|| ctx.path_agent_id.clone())
        .ok_or_else(|| ApiError::bad_request("agentId is required"))
}

fn load_profile_ref(state: &AppState, agent_id: &str) -> ApiResult<AgentProfileRef> {
    let cfg = state.config_store.load_config()?;
    cfg.agents
        .profiles
        .get(agent_id)
        .cloned()
        .ok_or_else(|| ApiError::agent_not_found(agent_id))
}

fn validate_mail_backend_compatibility(
    backend: &str,
    mail: Option<&AgentMailConfig>,
) -> ApiResult<()> {
    if mail.is_some() && backend != "qwenpaw" {
        return Err(ApiError::bad_request(
            "Mail configuration is only supported for qwenpaw backend",
        ));
    }
    Ok(())
}

fn validate_mail_config(mail: &AgentMailConfig) -> ApiResult<()> {
    if mail.is_new_account {
        return Ok(());
    }
    let cred = &mail.credential;
    let provider = cred.provider.trim();
    if !provider.is_empty() {
        const ENTERPRISE_PROVIDERS: &[&str] = &[
            "163_enterprise",
            "qq_enterprise",
            "feishu_mail",
            "aliyun",
            "zoho",
            "custom",
        ];
        if !ENTERPRISE_PROVIDERS.contains(&provider) {
            return Err(ApiError::bad_request(format!(
                "Unsupported enterprise mail provider: {provider}"
            )));
        }
    } else {
        const PERSONAL_DOMAINS: &[&str] = &[
            "163.com",
            "126.com",
            "yeah.net",
            "qq.com",
            "gmail.com",
            "outlook.com",
            "hotmail.com",
            "live.com",
        ];
        let domain = cred.domain.trim().to_ascii_lowercase();
        if !domain.is_empty() && !PERSONAL_DOMAINS.contains(&domain.as_str()) {
            return Err(ApiError::bad_request(format!(
                "Unsupported mail domain: {}",
                cred.domain
            )));
        }
    }
    if let Some(ref push) = mail.push {
        if push.rules.len() > 50 {
            return Err(ApiError::bad_request(
                "At most 50 mail push rules are allowed",
            ));
        }
        for rule in &push.rules {
            if rule.action == "move" && rule.param.trim().is_empty() {
                return Err(ApiError::bad_request(
                    "Move action requires a target folder parameter",
                ));
            }
        }
    }
    Ok(())
}

fn merge_mail_secrets(
    incoming: Option<AgentMailConfig>,
    existing: Option<&AgentMailConfig>,
) -> Option<AgentMailConfig> {
    let mut next = incoming?;
    if let Some(prev) = existing {
        if next.credential.auth_code.is_empty() {
            next.credential.auth_code = prev.credential.auth_code.clone();
        }
        if next.credential.password.is_empty() {
            next.credential.password = prev.credential.password.clone();
        }
        if next.credential.phone_number.is_empty() {
            next.credential.phone_number = prev.credential.phone_number.clone();
        }
    }
    Some(next)
}

fn check_backend_available(mgr: &MultiAgentManager, backend: &str) -> ApiResult<()> {
    if backend == "qwenpaw" {
        return Ok(());
    }
    let catalog = mgr.list_backends();
    let entry = catalog.backends.into_iter().find(|b| b.id == backend);
    let status = entry
        .map(|b| b.status)
        .unwrap_or_else(|| "missing".to_string());
    if status != "available" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            json!({
                "code": "backend_unavailable",
                "backend_id": backend,
                "status": status,
            }),
        ));
    }
    Ok(())
}

fn build_memory_config_for_agent(cfg: &AgentProfileConfig, ws_dir: &Path) -> MemoryConfig {
    let reme = &cfg.running.reme_light_memory_config;
    let mut mem_cfg = MemoryConfig::new(ws_dir);
    if !reme.daily_dir.trim().is_empty() {
        mem_cfg.daily_dir = reme.daily_dir.trim().to_string();
    } else if !cfg.running.daily_memory_dir.trim().is_empty() {
        mem_cfg.daily_dir = cfg.running.daily_memory_dir.trim().to_string();
    }
    if !reme.digest_dir.trim().is_empty() {
        mem_cfg.digest_dir = reme.digest_dir.trim().to_string();
    }
    mem_cfg.language = cfg.language.clone();
    mem_cfg.memory_search_enabled = reme.memory_search_enabled;
    mem_cfg
}

fn require_remelight_agent(
    state: &AppState,
    agent_id: &str,
) -> ApiResult<(AgentProfileRef, AgentProfileConfig)> {
    let profile = load_profile_ref(state, agent_id)?;
    let ws_dir = PathBuf::from(&profile.workspace_dir);
    let agent_cfg = state.config_store.load_agent_config(agent_id, &ws_dir)?;
    let backend = agent_cfg
        .running
        .memory_manager_backend
        .trim()
        .to_ascii_lowercase();
    if backend != "remelight" {
        return Err(ApiError::bad_request(
            "Memory operations require the 'remelight' memory backend",
        ));
    }
    Ok((profile, agent_cfg))
}

async fn require_running_memory_workspace(
    state: &AppState,
    agent_id: &str,
) -> ApiResult<(
    AgentProfileConfig,
    Arc<Workspace>,
    Arc<dyn qwenpaw_memory::MemoryStore>,
)> {
    let (profile, agent_cfg) = require_remelight_agent(state, agent_id)?;
    if !profile.enabled {
        return Err(ApiError::service_unavailable("Agent is not running"));
    }
    let ws = state
        .multi_agent_manager
        .get_loaded_agent(agent_id)
        .await
        .ok_or_else(|| ApiError::service_unavailable("Agent is not running"))?;
    let store = ws
        .memory_store
        .read()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| ApiError::service_unavailable("Memory store is unavailable"))?;
    Ok((agent_cfg, ws, store))
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn read_process_rss_bytes() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(0);
            return kb * 1024;
        }
    }
    0
}

fn build_memory_runtime_status(agent_cfg: &AgentProfileConfig) -> MemoryRuntimeStatusView {
    let reme = &agent_cfg.running.reme_light_memory_config;
    let interval = u64::from(reme.auto_memory_interval.unwrap_or(0));
    MemoryRuntimeStatusView {
        worker: MemoryWorkerRuntimeStatusView {
            status: "idle".to_string(),
            queue_pending: 0,
            tasks_running: 0,
        },
        auto_memory: AutoMemoryRuntimeStatusView {
            enabled: interval > 0,
            interval,
        },
        tasks: Vec::new(),
        recent: RecentMemoryRuntimeStatusView { last_error: None },
        reindexing: false,
        embedding_reindex_required: reme.needs_reindex,
        embedding_reindex_undo_available: reme.needs_reindex
            && reme.pending_reindex_embedding_config.is_some(),
    }
}

fn classify_memory_section(
    agent_cfg: &AgentProfileConfig,
    path: &str,
) -> (Option<String>, Option<String>) {
    let reme = &agent_cfg.running.reme_light_memory_config;
    let daily = if !reme.daily_dir.trim().is_empty() {
        reme.daily_dir.trim_matches('/')
    } else if !agent_cfg.running.daily_memory_dir.trim().is_empty() {
        agent_cfg.running.daily_memory_dir.trim_matches('/')
    } else {
        "memory"
    };
    let digest = if !reme.digest_dir.trim().is_empty() {
        reme.digest_dir.trim_matches('/')
    } else {
        "digest"
    };
    let daily_prefix = format!("{daily}/");
    let digest_prefix = format!("{digest}/");
    if let Some(rest) = path.strip_prefix(&daily_prefix) {
        (Some("daily".to_string()), Some(rest.to_string()))
    } else if let Some(rest) = path.strip_prefix(&digest_prefix) {
        (Some("digest".to_string()), Some(rest.to_string()))
    } else {
        (None, Some(path.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Handlers: Catalog & List
// ---------------------------------------------------------------------------

/// `GET /api/agents/backends`
pub async fn list_backends(
    State(state): State<Arc<AppState>>,
) -> CompactJson<qwenpaw_agent::BackendCatalogResponse> {
    CompactJson(state.multi_agent_manager.list_backends())
}

/// `GET /api/agents/memory/backends`
pub async fn list_memory_backends() -> CompactJson<Vec<qwenpaw_memory::MemoryBackendInfo>> {
    CompactJson(AgentMemoryBackendCatalog::with_defaults().describe())
}

/// `GET /api/agents`
pub async fn list_agents(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<qwenpaw_agent::AgentListResponse>> {
    let resp = state.multi_agent_manager.list_agents_summary()?;
    Ok(CompactJson(resp))
}

/// `PUT /api/agents/order`
pub async fn reorder_agents(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<ReorderAgentsRequest>,
) -> ApiResult<CompactJson<Value>> {
    let ordered = state.multi_agent_manager.reorder_agents(body.agent_ids)?;
    Ok(CompactJson(json!({
        "success": true,
        "agent_ids": ordered,
    })))
}

/// `POST /api/agents`
pub async fn create_agent(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<CreateAgentRequest>,
) -> ApiResult<(StatusCode, CompactJson<AgentProfileRef>)> {
    if (body.thinking_level == ThinkingLevel::Budget) != body.thinking_budget.is_some() {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Value error, Budget mode requires thinking_budget".to_string(),
            input: json!({
                "thinking_level": body.thinking_level,
                "thinking_budget": body.thinking_budget,
            }),
        }]));
    }
    if matches!(body.thinking_budget, Some(0)) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "greater_than_equal".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("thinking_budget".to_string()),
            ],
            msg: "Input should be greater than or equal to 1".to_string(),
            input: json!(0),
        }]));
    }

    let backend = if body.backend.trim().is_empty() {
        "qwenpaw".to_string()
    } else {
        body.backend.clone()
    };
    validate_mail_backend_compatibility(&backend, body.mail.as_ref())?;
    check_backend_available(&state.multi_agent_manager, &backend)?;
    if let Some(ref mail) = body.mail {
        validate_mail_config(mail)?;
    }

    let sanitized_id = body
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let input = CreateAgentInput {
        id: sanitized_id,
        name: body.name,
        description: body.description,
        workspace_dir: body.workspace_dir,
        language: body.language,
        backend: backend.clone(),
        backend_settings: body.backend_settings,
        active_model: body.active_model,
        subagent_model: body.subagent_model,
        thinking_level: body.thinking_level,
        thinking_budget: body.thinking_budget,
        skill_names: body.skill_names.clone().unwrap_or_default(),
    };

    let agent_ref = state.multi_agent_manager.create_agent(input)?;
    let ws_dir = PathBuf::from(&agent_ref.workspace_dir);

    if !body.fallback_models.is_empty()
        || body.fallback_policy != FallbackPolicyConfig::default()
        || body.mail.is_some()
    {
        let fallback_models = body.fallback_models;
        let fallback_policy = body.fallback_policy;
        let mail = body.mail;
        state
            .config_store
            .mutate_agent_config(&agent_ref.id, &ws_dir, |cfg| {
                cfg.fallback_models = fallback_models;
                cfg.fallback_policy = fallback_policy;
                cfg.mail = mail;
                Ok(())
            })?;
    }

    let saved = state
        .config_store
        .load_agent_config(&agent_ref.id, &ws_dir)?;
    if saved.mail.is_some() && !sync_qwenpawmail_driver_card(&ws_dir, saved.mail.as_ref(), &backend)
    {
        let _ = state
            .multi_agent_manager
            .delete_agent(&agent_ref.id, false)
            .await;
        return Err(ApiError::internal(
            "Failed to generate qwenpawmail driver card",
        ));
    }

    let mgr = Arc::clone(&state.multi_agent_manager);
    let new_id = agent_ref.id.clone();
    tokio::spawn(async move {
        let _ = mgr.get_agent(&new_id).await;
    });

    Ok((StatusCode::CREATED, CompactJson(agent_ref)))
}

/// `GET /api/agents/{agentId}`
pub async fn get_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(agent_id): AxumPath<String>,
) -> ApiResult<CompactJson<Value>> {
    let cfg = state.config_store.load_config()?;
    let Some(agent_ref) = cfg.agents.profiles.get(&agent_id) else {
        return Err(ApiError::agent_not_found_in_config(&agent_id));
    };
    let ws_dir = PathBuf::from(&agent_ref.workspace_dir);
    let agent_cfg = state.config_store.load_agent_config(&agent_id, &ws_dir)?;
    Ok(CompactJson(redact_agent_profile_json(&agent_cfg)?))
}

/// `PUT /api/agents/{agentId}`
pub async fn update_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(agent_id): AxumPath<String>,
    JsonBody(raw_body): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let Some(body_obj) = raw_body.as_object() else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "model_attributes_type".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Input should be a valid dictionary or object to extract fields from".to_string(),
            input: raw_body,
        }]));
    };

    let profile = load_profile_ref(&state, &agent_id)?;
    let ws_dir = PathBuf::from(&profile.workspace_dir);
    let existing = state.config_store.load_agent_config(&agent_id, &ws_dir)?;

    let incoming_cfg: AgentProfileConfig = serde_json::from_value(Value::Object(body_obj.clone()))
        .map_err(|e| {
            ApiError::validation(vec![ValidationErrorItem {
                error_type: "validation_error".to_string(),
                loc: vec![Value::String("body".to_string())],
                msg: e.to_string(),
                input: Value::Object(body_obj.clone()),
            }])
        })?;

    if incoming_cfg
        .running
        .reme_light_memory_config
        .embedding_model_config
        != existing
            .running
            .reme_light_memory_config
            .embedding_model_config
    {
        return Err(ApiError::conflict(
            "Embedding configuration must be updated through /workspace/running-config so the live ReMe runtime can be changed transactionally",
        ));
    }

    let next_backend = if incoming_cfg.backend.trim().is_empty() {
        "qwenpaw".to_string()
    } else {
        incoming_cfg.backend.clone()
    };
    if next_backend != existing.backend && next_backend != "qwenpaw" {
        check_backend_available(&state.multi_agent_manager, &next_backend)?;
    }

    let merged_mail = merge_mail_secrets(incoming_cfg.mail.clone(), existing.mail.as_ref());
    validate_mail_backend_compatibility(&next_backend, merged_mail.as_ref())?;
    if let Some(ref m) = merged_mail {
        validate_mail_config(m)?;
    }

    let mut next_cfg = incoming_cfg;
    next_cfg.id = agent_id.clone();
    next_cfg.workspace_dir = profile.workspace_dir.clone();
    next_cfg.backend = next_backend.clone();
    next_cfg.mail = merged_mail;
    if (next_cfg.thinking_level == ThinkingLevel::Budget) != next_cfg.thinking_budget.is_some() {
        return Err(ApiError::bad_request(
            "Budget mode requires thinking_budget",
        ));
    }

    let saved = state
        .multi_agent_manager
        .update_agent(&agent_id, next_cfg)?;
    if !sync_qwenpawmail_driver_card(&ws_dir, saved.mail.as_ref(), &saved.backend) {
        let _ = state.multi_agent_manager.update_agent(&agent_id, existing);
        return Err(ApiError::internal(
            "Failed to synchronize qwenpawmail driver card",
        ));
    }

    schedule_agent_reload(&state, agent_id);
    Ok(CompactJson(redact_agent_profile_json(&saved)?))
}

/// `DELETE /api/agents/{agentId}`
pub async fn delete_agent(
    State(state): State<Arc<AppState>>,
    AxumPath(agent_id): AxumPath<String>,
) -> ApiResult<CompactJson<Value>> {
    if agent_id == "default" {
        return Err(ApiError::bad_request("Cannot delete the default agent"));
    }
    let cfg = state.config_store.load_config()?;
    if !cfg.agents.profiles.contains_key(&agent_id) {
        return Err(ApiError::agent_not_found(&agent_id));
    }
    state
        .multi_agent_manager
        .delete_agent(&agent_id, false)
        .await?;
    Ok(CompactJson(json!({
        "success": true,
        "agent_id": agent_id,
    })))
}

// ---------------------------------------------------------------------------
// Handlers: Agent-Scoped Lifecycle, Settings, Memory
// ---------------------------------------------------------------------------

/// `GET /api/agents/{agentId}/agent-status`
pub async fn get_agent_status(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<AgentRuntimeStatus>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let profile = load_profile_ref(&state, &agent_id)?;
    if !profile.enabled {
        return Ok(CompactJson(AgentRuntimeStatus::disabled()));
    }
    let ws = state.multi_agent_manager.get_agent(&agent_id).await?;
    let status = ws.task_tracker.get_global_status().await;
    Ok(CompactJson(status))
}

/// `PATCH /api/agents/{agentId}/pin`
pub async fn pin_agent(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    ValidatedJson(body): ValidatedJson<PinAgentRequest>,
) -> ApiResult<CompactJson<Value>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let _ = load_profile_ref(&state, &agent_id)?;
    state
        .multi_agent_manager
        .pin_agent(&agent_id, body.pinned)?;
    let effective_pinned = if agent_id == "default" {
        true
    } else {
        body.pinned
    };
    Ok(CompactJson(json!({
        "success": true,
        "agent_id": agent_id,
        "pinned": effective_pinned,
    })))
}

/// `POST /api/agents/{agentId}/copy`
pub async fn copy_agent(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    bytes: Bytes,
) -> ApiResult<(StatusCode, CompactJson<AgentProfileRef>)> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let _ = load_profile_ref(&state, &agent_id)?;
    let req = if bytes.is_empty() {
        CopyAgentRequest {
            name: None,
            copy_agent_json: true,
            copy_md_files: true,
            copy_skills: false,
            copy_jobs: false,
        }
    } else {
        parse_json_body::<CopyAgentRequest>(&bytes)?
    };
    if !req.copy_agent_json {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "literal_error".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("copy_agent_json".to_string()),
            ],
            msg: "Input should be true".to_string(),
            input: json!(false),
        }]));
    }

    let copied = state.multi_agent_manager.copy_agent(
        &agent_id,
        req.name,
        req.copy_md_files,
        req.copy_skills,
        req.copy_jobs,
    )?;

    let mgr = Arc::clone(&state.multi_agent_manager);
    let new_id = copied.id.clone();
    tokio::spawn(async move {
        let _ = mgr.get_agent(&new_id).await;
    });

    Ok((StatusCode::CREATED, CompactJson(copied)))
}

/// `PATCH /api/agents/{agentId}/toggle`
pub async fn toggle_agent(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    ValidatedJson(body): ValidatedJson<ToggleAgentRequest>,
) -> ApiResult<CompactJson<Value>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let _ = load_profile_ref(&state, &agent_id)?;
    let enabled = state
        .multi_agent_manager
        .toggle_agent(&agent_id, body.enabled)
        .await?;
    if enabled {
        let mgr = Arc::clone(&state.multi_agent_manager);
        let aid = agent_id.clone();
        tokio::spawn(async move {
            let _ = mgr.get_agent(&aid).await;
        });
    }
    Ok(CompactJson(json!({
        "success": true,
        "agent_id": agent_id,
        "enabled": enabled,
    })))
}

/// `PATCH /api/agents/{agentId}/backend-settings`
pub async fn update_backend_settings(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "model_attributes_type".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Input should be a valid dictionary or object to extract fields from".to_string(),
            input: raw,
        }]));
    };

    let profile = load_profile_ref(&state, &agent_id)?;
    let ws_dir = PathBuf::from(&profile.workspace_dir);
    let mut agent_cfg = state.config_store.load_agent_config(&agent_id, &ws_dir)?;
    if agent_cfg.backend == "qwenpaw" {
        return Err(ApiError::conflict(
            "Backend settings are only editable for non-qwenpaw backends",
        ));
    }

    for key in ["model", "reasoning_effort"] {
        if let Some(val) = obj.get(key) {
            match val {
                Value::Null => {
                    agent_cfg.backend_settings.remove(key);
                }
                Value::String(s) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        agent_cfg.backend_settings.remove(key);
                    } else {
                        agent_cfg
                            .backend_settings
                            .insert(key.to_string(), Value::String(trimmed.to_string()));
                    }
                }
                other => {
                    return Err(ApiError::validation(vec![ValidationErrorItem {
                        error_type: "string_type".to_string(),
                        loc: vec![
                            Value::String("body".to_string()),
                            Value::String(key.to_string()),
                        ],
                        msg: "Input should be a valid string".to_string(),
                        input: other.clone(),
                    }]));
                }
            }
        }
    }

    let saved = state
        .multi_agent_manager
        .update_agent(&agent_id, agent_cfg)?;
    if let Some(ws) = state.multi_agent_manager.get_loaded_agent(&agent_id).await {
        if let Ok(mut guard) = ws.config.write() {
            *guard = saved.clone();
        }
    }
    schedule_agent_reload(&state, agent_id);
    Ok(CompactJson(redact_agent_profile_json(&saved)?))
}

/// `PATCH /api/agents/{agentId}/model-settings`
pub async fn update_model_settings(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "model_attributes_type".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Input should be a valid dictionary or object to extract fields from".to_string(),
            input: raw,
        }]));
    };

    let mut null_fields = Vec::new();
    for field in ["fallback_models", "fallback_policy", "thinking_level"] {
        if obj.get(field).is_some_and(Value::is_null) {
            null_fields.push(field);
        }
    }
    if !null_fields.is_empty() {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: format!(
                "Value error, Fields cannot be null: {}",
                null_fields.join(", ")
            ),
            input: Value::Object(obj.clone()),
        }]));
    }

    let profile = load_profile_ref(&state, &agent_id)?;
    let ws_dir = PathBuf::from(&profile.workspace_dir);
    let mut agent_cfg = state.config_store.load_agent_config(&agent_id, &ws_dir)?;

    if let Some(val) = obj.get("active_model") {
        if val.is_null() {
            agent_cfg.active_model = None;
        } else {
            let slot: ModelSlotConfig = parse_model_slot_field(val, "active_model")?;
            validate_model_slot_http(
                &state.provider_manager,
                &slot.provider_id,
                &slot.model,
                "chat",
            )?;
            agent_cfg.active_model = Some(slot);
        }
    }

    if let Some(val) = obj.get("decision_model") {
        if val.is_null() {
            agent_cfg.decision_model = None;
        } else {
            let slot: ModelSlotConfig = parse_model_slot_field(val, "decision_model")?;
            validate_model_slot_http(
                &state.provider_manager,
                &slot.provider_id,
                &slot.model,
                "decision",
            )?;
            agent_cfg.decision_model = Some(slot);
        }
    }

    if let Some(val) = obj.get("subagent_model") {
        if val.is_null() {
            agent_cfg.subagent_model = None;
        } else {
            let slot: ModelSlotConfig = parse_model_slot_field(val, "subagent_model")?;
            validate_model_slot_http(
                &state.provider_manager,
                &slot.provider_id,
                &slot.model,
                "chat",
            )?;
            agent_cfg.subagent_model = Some(slot);
        }
    }

    if let Some(val) = obj.get("fallback_models") {
        let slots: Vec<ModelSlotConfig> = serde_json::from_value(val.clone()).map_err(|e| {
            ApiError::validation(vec![ValidationErrorItem {
                error_type: "list_type".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("fallback_models".to_string()),
                ],
                msg: e.to_string(),
                input: val.clone(),
            }])
        })?;
        for slot in &slots {
            validate_model_slot_http(
                &state.provider_manager,
                &slot.provider_id,
                &slot.model,
                "chat",
            )?;
        }
        agent_cfg.fallback_models = slots;
    }

    if let Some(val) = obj.get("fallback_policy") {
        let policy: FallbackPolicyConfig = serde_json::from_value(val.clone()).map_err(|e| {
            ApiError::validation(vec![ValidationErrorItem {
                error_type: "validation_error".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("fallback_policy".to_string()),
                ],
                msg: e.to_string(),
                input: val.clone(),
            }])
        })?;
        agent_cfg.fallback_policy = policy;
    }

    if let Some(val) = obj.get("thinking_level") {
        let lvl: ThinkingLevel = serde_json::from_value(val.clone()).map_err(|_| {
            ApiError::validation(vec![ValidationErrorItem {
                error_type: "literal_error".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("thinking_level".to_string()),
                ],
                msg: "Input should be 'inherit', 'off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max' or 'budget'".to_string(),
                input: val.clone(),
            }])
        })?;
        agent_cfg.thinking_level = lvl;
    }

    if let Some(val) = obj.get("thinking_budget") {
        if val.is_null() {
            agent_cfg.thinking_budget = None;
        } else if let Some(n) = val.as_u64() {
            if n < 1 {
                return Err(ApiError::validation(vec![ValidationErrorItem {
                    error_type: "greater_than_equal".to_string(),
                    loc: vec![
                        Value::String("body".to_string()),
                        Value::String("thinking_budget".to_string()),
                    ],
                    msg: "Input should be greater than or equal to 1".to_string(),
                    input: val.clone(),
                }]));
            }
            agent_cfg.thinking_budget = u32::try_from(n).ok();
        } else {
            return Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "int_type".to_string(),
                loc: vec![
                    Value::String("body".to_string()),
                    Value::String("thinking_budget".to_string()),
                ],
                msg: "Input should be a valid integer".to_string(),
                input: val.clone(),
            }]));
        }
    }

    if (agent_cfg.thinking_level == ThinkingLevel::Budget) != agent_cfg.thinking_budget.is_some() {
        return Err(ApiError::bad_request(
            "Budget mode requires thinking_budget",
        ));
    }

    let saved = state
        .multi_agent_manager
        .update_agent(&agent_id, agent_cfg)?;
    if let Some(ws) = state.multi_agent_manager.get_loaded_agent(&agent_id).await {
        if let Ok(mut guard) = ws.config.write() {
            *guard = saved.clone();
        }
    }
    schedule_agent_reload(&state, agent_id);
    Ok(CompactJson(redact_agent_profile_json(&saved)?))
}

fn parse_model_slot_field(val: &Value, field: &str) -> ApiResult<ModelSlotConfig> {
    serde_json::from_value::<ModelSlotConfig>(val.clone()).map_err(|e| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "validation_error".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String(field.to_string()),
            ],
            msg: e.to_string(),
            input: val.clone(),
        }])
    })
}

// ---------------------------------------------------------------------------
// Handlers: Agent-Scoped Memory
// ---------------------------------------------------------------------------

/// `POST /api/agents/{agentId}/memory/reindex`
pub async fn reindex_memory(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<ReindexQuery>,
) -> ApiResult<CompactJson<Value>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let scope = q.scope.trim().to_ascii_lowercase();
    if !matches!(scope.as_str(), "all" | "bm25" | "embedding") {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "literal_error".to_string(),
            loc: vec![
                Value::String("query".to_string()),
                Value::String("scope".to_string()),
            ],
            msg: "Input should be 'all', 'bm25' or 'embedding'".to_string(),
            input: Value::String(q.scope),
        }]));
    }
    let (_, ws, store) = require_running_memory_workspace(&state, &agent_id).await?;
    let full = matches!(scope.as_str(), "all" | "bm25");
    let _status = store.reindex(full).await?;

    if matches!(scope.as_str(), "all" | "embedding") {
        let ws_dir = ws.workspace_dir.clone();
        let _ = state
            .config_store
            .mutate_agent_config(&agent_id, &ws_dir, |cfg| {
                cfg.running.reme_light_memory_config.needs_reindex = false;
                cfg.running
                    .reme_light_memory_config
                    .pending_reindex_embedding_config = None;
                Ok(())
            });
        if let Ok(mut guard) = ws.config.write() {
            guard.running.reme_light_memory_config.needs_reindex = false;
            guard
                .running
                .reme_light_memory_config
                .pending_reindex_embedding_config = None;
        }
    }

    Ok(CompactJson(json!({
        "status": "completed",
        "scope": scope,
    })))
}

/// `POST /api/agents/{agentId}/memory/reindex/undo`
pub async fn undo_memory_reindex(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<EmbeddingModelConfig>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let (agent_cfg, ws, store) = require_running_memory_workspace(&state, &agent_id).await?;
    if let Err(err) = store.undo_reindex().await {
        return match err {
            QwenPawError::Storage(msg) if msg.contains("No previous memory index snapshot") => {
                Err(ApiError::conflict(msg))
            }
            other => Err(ApiError::from(other)),
        };
    }

    let restored = agent_cfg
        .running
        .reme_light_memory_config
        .pending_reindex_embedding_config
        .clone()
        .unwrap_or_else(|| {
            agent_cfg
                .running
                .reme_light_memory_config
                .embedding_model_config
                .clone()
        });

    let restored_clone = restored.clone();
    let _ = state
        .config_store
        .mutate_agent_config(&agent_id, &ws.workspace_dir, |cfg| {
            cfg.running.reme_light_memory_config.embedding_model_config = restored_clone.clone();
            cfg.running.reme_light_memory_config.needs_reindex = false;
            cfg.running
                .reme_light_memory_config
                .pending_reindex_embedding_config = None;
            Ok(())
        });

    Ok(CompactJson(restored))
}

/// `GET /api/agents/{agentId}/memory/runtime-status`
pub async fn memory_runtime_status(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<MemoryRuntimeStatusView>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let (agent_cfg, _, _) = require_running_memory_workspace(&state, &agent_id).await?;
    Ok(CompactJson(build_memory_runtime_status(&agent_cfg)))
}

/// `GET /api/agents/{agentId}/memory/status`
pub async fn memory_status(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ReMeMemoryStatusResponseView>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let (agent_cfg, ws, store) = require_running_memory_workspace(&state, &agent_id).await?;
    let mem_status = store.status().await?;
    let mem_cfg = build_memory_config_for_agent(&agent_cfg, &ws.workspace_dir);
    let idx_bytes = fs::metadata(mem_cfg.resolved_index_path())
        .map(|m| m.len())
        .unwrap_or(0);
    let rss_bytes = read_process_rss_bytes();

    let mut store_map = BTreeMap::new();
    store_map.insert(
        "sqlite_index".to_string(),
        MemoryComponentUsageView {
            bytes: idx_bytes,
            human: format_bytes_human(idx_bytes),
        },
    );
    store_map.insert(
        "indexed_chunks".to_string(),
        MemoryComponentUsageView {
            bytes: (mem_status.total_chunks as u64) * 512,
            human: format_bytes_human((mem_status.total_chunks as u64) * 512),
        },
    );
    let mut components = BTreeMap::new();
    components.insert("memory_store".to_string(), store_map);

    Ok(CompactJson(ReMeMemoryStatusResponseView {
        components,
        components_total: format_bytes_human(idx_bytes + (mem_status.total_chunks as u64) * 512),
        process_rss: format_bytes_human(rss_bytes),
        runtime: build_memory_runtime_status(&agent_cfg),
    }))
}

/// `GET /api/agents/{agentId}/memory/tags`
pub async fn memory_tags(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<TagsQuery>,
) -> ApiResult<CompactJson<MemoryTagPageView>> {
    if q.page < 1 || !(1..=100).contains(&q.page_size) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("query".to_string())],
            msg: "page must be >= 1 and page_size must be between 1 and 100".to_string(),
            input: json!({"page": q.page, "page_size": q.page_size}),
        }]));
    }
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let (profile, agent_cfg) = require_remelight_agent(&state, &agent_id)?;
    let ws_dir = PathBuf::from(&profile.workspace_dir);
    let mem_cfg = build_memory_config_for_agent(&agent_cfg, &ws_dir);
    let store = ReMeMemoryStore::new(mem_cfg)?;
    let counts = store.list_tag_counts()?;
    let total_tags = counts.len();
    let start = (q.page - 1).saturating_mul(q.page_size);
    let items = counts
        .into_iter()
        .skip(start)
        .take(q.page_size)
        .map(|t| MemoryTagItemView {
            tag: t.tag,
            file_count: t.file_count,
        })
        .collect();

    Ok(CompactJson(MemoryTagPageView {
        items,
        total_tags,
        page: q.page,
        page_size: q.page_size,
    }))
}

/// `GET /api/agents/{agentId}/memory/tag-files`
pub async fn memory_tag_files(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(q): Query<TagFilesQuery>,
) -> ApiResult<CompactJson<MemoryTagFilePageView>> {
    if q.page < 1 || !(1..=100).contains(&q.page_size) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("query".to_string())],
            msg: "page must be >= 1 and page_size must be between 1 and 100".to_string(),
            input: json!({"page": q.page, "page_size": q.page_size}),
        }]));
    }
    let Some(canonical_tag) = normalize_tag(&q.tag) else {
        return Err(ApiError::bad_request("Tag must contain a valid memory tag"));
    };
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let (profile, agent_cfg) = require_remelight_agent(&state, &agent_id)?;
    let ws_dir = PathBuf::from(&profile.workspace_dir);
    let mem_cfg = build_memory_config_for_agent(&agent_cfg, &ws_dir);
    let store = ReMeMemoryStore::new(mem_cfg)?;
    let details = store.list_tag_file_details(&q.tag)?;
    let total_files = details.len();
    let start = (q.page - 1).saturating_mul(q.page_size);
    let items = details
        .into_iter()
        .skip(start)
        .take(q.page_size)
        .map(|f| MemoryTagFileView {
            path: f.path,
            source: f.source,
            relative_path: f.relative_path,
            name: f.name.unwrap_or_default(),
            description: f.description.unwrap_or_default(),
            modified_at: f.modified_at.timestamp() as f64,
            memory_tags: f.memory_tags,
        })
        .collect();

    Ok(CompactJson(MemoryTagFilePageView {
        tag: canonical_tag,
        items,
        total_files,
        page: q.page,
        page_size: q.page_size,
    }))
}

/// `GET /api/agents/{agentId}/memory/graph`
pub async fn memory_graph(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<MemoryGraphSnapshotView>> {
    let agent_id = scoped_agent_id(&params, &ctx)?;
    let (agent_cfg, _, store) = require_running_memory_workspace(&state, &agent_id).await?;
    let graph = store.graph().await?;

    let mut nodes = Vec::new();
    let mut file_ids = HashSet::new();
    for node in graph.nodes {
        if node.kind == "file" {
            let is_virtual = node.path.is_none() || node.id.starts_with("target:");
            let path = node.path.unwrap_or_else(|| node.id.clone());
            let (section, relative_path) = if is_virtual {
                (None, None)
            } else {
                classify_memory_section(&agent_cfg, &path)
            };
            file_ids.insert(node.id.clone());
            nodes.push(MemoryGraphNodeView {
                id: node.id,
                path,
                name: node.label,
                description: String::new(),
                indexed: !is_virtual,
                is_virtual,
                section,
                relative_path,
            });
        }
    }

    let edges = graph
        .edges
        .into_iter()
        .filter(|e| {
            matches!(e.kind.as_str(), "wikilink" | "markdown_link")
                && file_ids.contains(&e.source)
                && file_ids.contains(&e.target)
        })
        .map(|e| MemoryGraphEdgeView {
            source: e.source,
            target: e.target,
            target_anchor: None,
        })
        .collect();

    Ok(CompactJson(MemoryGraphSnapshotView {
        version: 1,
        nodes,
        edges,
    }))
}
