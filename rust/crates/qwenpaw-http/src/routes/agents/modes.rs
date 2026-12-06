//! Loop discovery/custom modes, coding mode, advisor mode, internal fork, and send message routes.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Extension, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use indexmap::IndexMap;
use qwenpaw_agent::{
    compile_loop_mode, provider_slot_to_config, AdvisorModeService, AdvisorModeState, AgentMode,
    CodingModeState, GateCatalog, LoopModeInfo, LoopModeStatus, ModeState, Workspace,
};
use qwenpaw_channels::{ChannelTarget, ConsoleChannel, ConsoleChannelConfig};
use qwenpaw_config::{CustomLoopModeConfig, ModelSlotConfig};
use qwenpaw_sandbox::SpawnSpec;
use qwenpaw_security::{is_loopback_ip, normalize_ip};
use qwenpaw_storage::TurnStatus;
use qwenpaw_types::constants::normalize_resolved_path;
use qwenpaw_types::schemas::{ContentBlock, Message};
use qwenpaw_types::{QwenPawError, RuntimeSnapshot, DEFAULT_CHANNEL};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{JsonBody, RequiredFields, ValidatedJson};
use crate::json::CompactJson;
use crate::middleware::{extract_direct_peer, RequestAgentContext};
use crate::state::{resolve_agent_workspace, AppState};

use super::schedule_agent_reload;

// ---------------------------------------------------------------------------
// Query / Request / Response DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct LoopStatusQuery {
    #[serde(default)]
    pub chat_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CodingModeToggleRequest {
    pub enabled: bool,
}

impl RequiredFields for CodingModeToggleRequest {
    fn required_fields() -> &'static [&'static str] {
        &["enabled"]
    }
}

#[derive(Debug, Deserialize)]
pub struct AdvisorSessionExitRequest {
    pub chat_id: String,
}

impl RequiredFields for AdvisorSessionExitRequest {
    fn required_fields() -> &'static [&'static str] {
        &["chat_id"]
    }
}

#[derive(Debug, Deserialize)]
pub struct ForkAgentRequest {
    pub agent_id: String,
    pub parent_session_id: String,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
}

impl RequiredFields for ForkAgentRequest {
    fn required_fields() -> &'static [&'static str] {
        &["agent_id", "parent_session_id"]
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ForkAgentResponse {
    pub fork_session_id: String,
    pub worktree_path: String,
    pub worktree_branch: String,
}

#[derive(Debug, Deserialize)]
pub struct SendMessageRequest {
    pub channel: String,
    pub target_user: String,
    pub target_session: String,
    pub text: String,
}

impl RequiredFields for SendMessageRequest {
    fn required_fields() -> &'static [&'static str] {
        &["channel", "target_user", "target_session", "text"]
    }
}

// ---------------------------------------------------------------------------
// Helpers: Loops
// ---------------------------------------------------------------------------

fn normalize_custom_loop_mode_name(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn unique_value(
    base: &str,
    existing: &HashSet<String>,
    max_len: usize,
    normalize: fn(&str) -> String,
) -> String {
    let mut candidate: String = base.chars().take(max_len).collect();
    let mut suffix = 2usize;
    while existing.contains(&normalize(&candidate)) {
        let suffix_text = format!("-{suffix}");
        let prefix_len = max_len.saturating_sub(suffix_text.chars().count());
        let prefix: String = base.chars().take(prefix_len).collect();
        candidate = format!("{prefix}{suffix_text}");
        suffix += 1;
    }
    candidate
}

async fn validate_custom_mode(
    mode: &CustomLoopModeConfig,
    ws: &Workspace,
    other_modes: &[CustomLoopModeConfig],
    ignored_mode: Option<&CustomLoopModeConfig>,
) -> ApiResult<()> {
    if let Err(err) = compile_loop_mode(mode, &ws.gate_catalog) {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: err.to_string(),
            input: serde_json::to_value(mode).unwrap_or(Value::Null),
        }]));
    }
    if other_modes
        .iter()
        .any(|m| m.slash_command == mode.slash_command)
    {
        return Err(ApiError::conflict("Slash command exists"));
    }
    let norm_name = normalize_custom_loop_mode_name(&mode.name);
    if other_modes
        .iter()
        .any(|m| normalize_custom_loop_mode_name(&m.name) == norm_name)
    {
        return Err(ApiError::conflict("Mode name exists"));
    }
    let reg_names: HashSet<String> = {
        let reg = ws.commands.read().await;
        reg.available_commands()
            .into_iter()
            .map(|c| c.name)
            .collect()
    };
    let is_ignored = ignored_mode.is_some_and(|ig| ig.slash_command == mode.slash_command);
    if !is_ignored && reg_names.contains(&mode.slash_command) {
        return Err(ApiError::conflict("Slash command exists"));
    }
    Ok(())
}

fn persist_custom_modes(
    state: &AppState,
    ws: &Workspace,
    modes: Vec<CustomLoopModeConfig>,
) -> ApiResult<()> {
    let saved = state
        .config_store
        .mutate_agent_config(&ws.agent_id, &ws.workspace_dir, |cfg| {
            cfg.running.loop_config.custom_modes = modes.clone();
            Ok(cfg.clone())
        })?;
    if let Ok(mut guard) = ws.config.write() {
        *guard = saved;
    }
    schedule_agent_reload(state, ws.agent_id.clone());
    Ok(())
}

// ---------------------------------------------------------------------------
// Handlers: Loops (`/api/loops*`)
// ---------------------------------------------------------------------------

/// `GET /api/loops`
pub async fn list_loops(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<LoopModeInfo>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    Ok(CompactJson(ws.get_loop_catalog()))
}

/// `GET /api/loops/status`
pub async fn get_loop_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    Query(q): Query<LoopStatusQuery>,
) -> ApiResult<CompactJson<LoopModeStatus>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    match ws
        .get_loop_status(q.chat_id.as_deref(), q.session_id.as_deref())
        .await
    {
        Ok(status) => Ok(CompactJson(status)),
        Err(QwenPawError::NotFound(msg)) => {
            if let Some(ref sid) = q.session_id {
                let status = ws.get_loop_status(None, Some(sid)).await?;
                Ok(CompactJson(status))
            } else {
                Err(ApiError::not_found_detail(msg))
            }
        }
        Err(err) => Err(ApiError::from(err)),
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum OrderedSchemaValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<OrderedSchemaValue>),
    Object(IndexMap<String, OrderedSchemaValue>),
}

#[derive(Debug, Clone, Serialize)]
pub struct OrderedGateCatalogEntry {
    #[serde(rename = "type")]
    pub gate_type: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub schema: OrderedSchemaValue,
    pub cost: String,
    pub exclusive_group: Option<String>,
}

fn gate_property_order(gate_type: &str) -> Option<&'static [&'static str]> {
    match gate_type {
        "doom_loop" => Some(&["window_size", "similarity_threshold", "stages"]),
        "token_budget" => Some(&[
            "max_total_tokens",
            "max_prompt_tokens",
            "max_completion_tokens",
        ]),
        "tool_call_budget" => Some(&["max_calls", "per_tool"]),
        "qualitative_rubric" => Some(&["use_decision_model", "rubric", "max_evaluations"]),
        "completion_rubric" => Some(&["prompt", "completion_signal", "max_evaluations"]),
        _ => None,
    }
}

fn def_property_order(def_name: &str) -> Option<&'static [&'static str]> {
    match def_name {
        "DoomLoopStageConfig" => Some(&["after", "action", "prompt"]),
        _ => None,
    }
}

fn to_ordered_schema_value(val: &Value, prop_order: Option<&[&str]>) -> OrderedSchemaValue {
    match val {
        Value::Null => OrderedSchemaValue::Null,
        Value::Bool(b) => OrderedSchemaValue::Bool(*b),
        Value::Number(n) => OrderedSchemaValue::Number(n.clone()),
        Value::String(s) => OrderedSchemaValue::String(s.clone()),
        Value::Array(arr) => OrderedSchemaValue::Array(
            arr.iter()
                .map(|item| to_ordered_schema_value(item, None))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = IndexMap::with_capacity(map.len());
            for (k, v) in map {
                let converted = if k == "properties" {
                    convert_properties_map(v, prop_order)
                } else if k == "$defs" {
                    convert_defs_map(v)
                } else {
                    to_ordered_schema_value(v, None)
                };
                out.insert(k.clone(), converted);
            }
            OrderedSchemaValue::Object(out)
        }
    }
}

fn convert_properties_map(val: &Value, order: Option<&[&str]>) -> OrderedSchemaValue {
    let Some(map) = val.as_object() else {
        return to_ordered_schema_value(val, None);
    };
    let mut out = IndexMap::with_capacity(map.len());
    if let Some(ordered_keys) = order {
        for &key in ordered_keys {
            if let Some(prop_val) = map.get(key) {
                out.insert(key.to_string(), to_ordered_schema_value(prop_val, None));
            }
        }
    }
    for (k, v) in map {
        if !out.contains_key(k) {
            out.insert(k.clone(), to_ordered_schema_value(v, None));
        }
    }
    OrderedSchemaValue::Object(out)
}

fn convert_defs_map(val: &Value) -> OrderedSchemaValue {
    let Some(map) = val.as_object() else {
        return to_ordered_schema_value(val, None);
    };
    let mut out = IndexMap::with_capacity(map.len());
    for (def_name, def_val) in map {
        out.insert(
            def_name.clone(),
            to_ordered_schema_value(def_val, def_property_order(def_name)),
        );
    }
    OrderedSchemaValue::Object(out)
}

/// `GET /api/loops/gates/catalog`
pub async fn list_gate_catalog() -> CompactJson<Vec<OrderedGateCatalogEntry>> {
    let entries = GateCatalog::with_defaults()
        .describe()
        .iter()
        .map(|entry| OrderedGateCatalogEntry {
            gate_type: entry.gate_type.clone(),
            title: entry.title.clone(),
            description: entry.description.clone(),
            category: entry.category.clone(),
            schema: to_ordered_schema_value(&entry.schema, gate_property_order(&entry.gate_type)),
            cost: entry.cost.clone(),
            exclusive_group: entry.exclusive_group.clone(),
        })
        .collect();
    CompactJson(entries)
}

/// `GET /api/loops/custom`
pub async fn list_custom_modes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<CustomLoopModeConfig>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    Ok(CompactJson(cfg.running.loop_config.custom_modes))
}

/// `POST /api/loops/custom`
pub async fn create_custom_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(mode): JsonBody<CustomLoopModeConfig>,
) -> ApiResult<(StatusCode, CompactJson<CustomLoopModeConfig>)> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut modes = ws.config_snapshot().running.loop_config.custom_modes;
    if modes.iter().any(|m| m.id == mode.id) {
        return Err(ApiError::conflict("Mode ID already exists"));
    }
    validate_custom_mode(&mode, &ws, &modes, None).await?;
    modes.push(mode.clone());
    persist_custom_modes(&state, &ws, modes)?;
    Ok((StatusCode::CREATED, CompactJson(mode)))
}

/// `PUT /api/loops/custom/{mode_id}`
pub async fn update_custom_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    AxumPath(mode_id): AxumPath<String>,
    JsonBody(mode): JsonBody<CustomLoopModeConfig>,
) -> ApiResult<CompactJson<CustomLoopModeConfig>> {
    if mode.id != mode_id {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("id".to_string()),
            ],
            msg: "Mode ID cannot change".to_string(),
            input: Value::String(mode.id),
        }]));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut modes = ws.config_snapshot().running.loop_config.custom_modes;
    let Some(idx) = modes.iter().position(|m| m.id == mode_id) else {
        return Err(ApiError::not_found_detail("Custom mode not found"));
    };
    let others: Vec<CustomLoopModeConfig> =
        modes.iter().filter(|m| m.id != mode_id).cloned().collect();
    validate_custom_mode(&mode, &ws, &others, Some(&modes[idx])).await?;
    modes[idx] = mode.clone();
    persist_custom_modes(&state, &ws, modes)?;
    Ok(CompactJson(mode))
}

/// `DELETE /api/loops/custom/{mode_id}`
pub async fn delete_custom_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    AxumPath(mode_id): AxumPath<String>,
) -> ApiResult<StatusCode> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut modes = ws.config_snapshot().running.loop_config.custom_modes;
    let Some(idx) = modes.iter().position(|m| m.id == mode_id) else {
        return Err(ApiError::not_found_detail("Custom mode not found"));
    };
    modes.remove(idx);
    persist_custom_modes(&state, &ws, modes)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/loops/custom/{mode_id}/duplicate`
pub async fn duplicate_custom_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    AxumPath(mode_id): AxumPath<String>,
) -> ApiResult<(StatusCode, CompactJson<CustomLoopModeConfig>)> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let mut modes = ws.config_snapshot().running.loop_config.custom_modes;
    let Some(source) = modes.iter().find(|m| m.id == mode_id).cloned() else {
        return Err(ApiError::not_found_detail("Custom mode not found"));
    };

    let existing_ids: HashSet<String> = modes.iter().map(|m| m.id.clone()).collect();
    let existing_names: HashSet<String> = modes
        .iter()
        .map(|m| normalize_custom_loop_mode_name(&m.name))
        .collect();
    let existing_cmds: HashSet<String> = modes.iter().map(|m| m.slash_command.clone()).collect();

    let copy = CustomLoopModeConfig {
        id: unique_value(&format!("{}-copy", source.id), &existing_ids, 64, |s| {
            s.to_string()
        }),
        name: unique_value(
            &format!("{} Copy", source.name),
            &existing_names,
            80,
            normalize_custom_loop_mode_name,
        ),
        description: source.description.clone(),
        slash_command: unique_value(
            &format!("{}-copy", source.slash_command),
            &existing_cmds,
            64,
            |s| s.to_string(),
        ),
        enabled: source.gates.iter().any(|g| g.enabled),
        gates: source.gates,
    };

    validate_custom_mode(&copy, &ws, &modes, None).await?;
    modes.push(copy.clone());
    persist_custom_modes(&state, &ws, modes)?;
    Ok((StatusCode::CREATED, CompactJson(copy)))
}

// ---------------------------------------------------------------------------
// Handlers: Coding Mode (`/api/coding-mode`)
// ---------------------------------------------------------------------------

/// `GET /api/coding-mode`
pub async fn get_coding_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<CodingModeState>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    Ok(CompactJson(ws.get_coding_mode()))
}

/// `POST /api/coding-mode`
pub async fn post_coding_mode_toggle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<CodingModeToggleRequest>,
) -> ApiResult<CompactJson<CodingModeState>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let next = ws.set_coding_mode(body.enabled)?;
    schedule_agent_reload(&state, ws.agent_id.clone());
    Ok(CompactJson(next))
}

// ---------------------------------------------------------------------------
// Handlers: Advisor Mode (`/api/advisor-mode*`)
// ---------------------------------------------------------------------------

fn build_advisor_mode_state(state: &AppState, ws: &Workspace) -> AdvisorModeState {
    let cfg = ws.config_snapshot();
    let global_slot = state
        .provider_manager
        .active_models()
        .active_llm
        .map(|s| provider_slot_to_config(&s));
    AdvisorModeService::build_state(&cfg, global_slot.as_ref())
}

/// `GET /api/advisor-mode`
pub async fn get_advisor_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<AdvisorModeState>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    Ok(CompactJson(build_advisor_mode_state(&state, &ws)))
}

/// `POST /api/advisor-mode`
pub async fn post_advisor_mode_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(raw): JsonBody<Value>,
) -> ApiResult<CompactJson<AdvisorModeState>> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "model_attributes_type".to_string(),
            loc: vec![Value::String("body".to_string())],
            msg: "Input should be a valid dictionary or object to extract fields from".to_string(),
            input: raw,
        }]));
    };

    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let updated_cfg = state
        .config_store
        .mutate_agent_config(&ws.agent_id, &ws.workspace_dir, |cfg| {
            let am = &mut cfg.advisor_mode;
            if let Some(v) = obj.get("enabled").and_then(Value::as_bool) {
                am.enabled = v;
            }
            if let Some(v) = obj.get("plan_enabled").and_then(Value::as_bool) {
                am.plan_enabled = v;
            }
            if let Some(v) = obj.get("followup_enabled").and_then(Value::as_bool) {
                am.followup_enabled = v;
            }
            if let Some(v) = obj.get("on_demand_enabled").and_then(Value::as_bool) {
                am.on_demand_enabled = v;
            }
            if let Some(v) = obj.get("max_consults").and_then(Value::as_u64) {
                am.max_consults = u32::try_from(v).unwrap_or(u32::MAX);
            }
            if let Some(v) = obj.get("recent_messages").and_then(Value::as_u64) {
                if v < 1 {
                    return Err(QwenPawError::Validation(
                        "recent_messages must be >= 1".to_string(),
                    ));
                }
                am.recent_messages = u32::try_from(v).unwrap_or(u32::MAX);
            }
            if let Some(iv) = obj.get("intervention").and_then(Value::as_object) {
                if let Some(n) = iv.get("consecutive_failures").and_then(Value::as_u64) {
                    if n < 1 {
                        return Err(QwenPawError::Validation(
                            "consecutive_failures must be >= 1".to_string(),
                        ));
                    }
                    am.intervention.consecutive_failures = n as u32;
                }
                if let Some(n) = iv.get("window_size").and_then(Value::as_u64) {
                    if n < 1 {
                        return Err(QwenPawError::Validation(
                            "window_size must be >= 1".to_string(),
                        ));
                    }
                    am.intervention.window_size = n as u32;
                }
                if let Some(n) = iv.get("window_failures").and_then(Value::as_u64) {
                    if n < 1 {
                        return Err(QwenPawError::Validation(
                            "window_failures must be >= 1".to_string(),
                        ));
                    }
                    am.intervention.window_failures = n as u32;
                }
                if let Some(n) = iv.get("cooldown_steps").and_then(Value::as_u64) {
                    am.intervention.cooldown_steps = n as u32;
                }
                if let Some(n) = iv.get("max_interventions").and_then(Value::as_u64) {
                    am.intervention.max_interventions = n as u32;
                }
            }
            if let Some(thinking) = obj.get("advisor_thinking").and_then(Value::as_str) {
                if !matches!(
                    thinking,
                    "off" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max"
                ) {
                    return Err(QwenPawError::Validation(format!(
                        "Invalid advisor_thinking: {thinking}"
                    )));
                }
                am.advisor_thinking = thinking.to_string();
            }
            if let Some(val) = obj.get("advisor_model") {
                if val.is_null() {
                    am.advisor_model = None;
                } else {
                    let slot: ModelSlotConfig = serde_json::from_value(val.clone())?;
                    if slot.provider_id.trim().is_empty() || slot.model.trim().is_empty() {
                        return Err(QwenPawError::Validation(
                            "advisor_model requires non-empty provider_id and model".to_string(),
                        ));
                    }
                    am.advisor_model = Some(slot);
                }
            }
            if let Some(val) = obj.get("worker_model") {
                if val.is_null() {
                    am.worker_model = None;
                } else {
                    let slot: ModelSlotConfig = serde_json::from_value(val.clone())?;
                    if slot.provider_id.trim().is_empty() || slot.model.trim().is_empty() {
                        return Err(QwenPawError::Validation(
                            "worker_model requires non-empty provider_id and model".to_string(),
                        ));
                    }
                    am.worker_model = Some(slot);
                }
            }
            Ok(cfg.clone())
        })
        .map_err(|err| match err {
            QwenPawError::Validation(msg) => ApiError::validation(vec![ValidationErrorItem {
                error_type: "value_error".to_string(),
                loc: vec![Value::String("body".to_string())],
                msg,
                input: raw.clone(),
            }]),
            other => ApiError::from(other),
        })?;

    if let Ok(mut guard) = ws.config.write() {
        *guard = updated_cfg;
    }
    Ok(CompactJson(build_advisor_mode_state(&state, &ws)))
}

/// `POST /api/advisor-mode/session/exit`
pub async fn exit_advisor_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<AdvisorSessionExitRequest>,
) -> ApiResult<StatusCode> {
    if body.chat_id.trim().is_empty() {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "string_too_short".to_string(),
            loc: vec![
                Value::String("body".to_string()),
                Value::String("chat_id".to_string()),
            ],
            msg: "String should have at least 1 character".to_string(),
            input: Value::String(body.chat_id),
        }]));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let Some(chat) = ws.chat_service.get_chat(&body.chat_id).await? else {
        return Err(ApiError::not_found_detail("Chat not found"));
    };
    if ws.task_tracker.get_status(&chat.id).await == "running" {
        return Err(ApiError::conflict("Chat is still running"));
    }
    ws.advisor_mode.end_session(&chat.session_id);
    if let Ok(Some(mut snap)) = ws.transcript_store.load_runtime_snapshot(&chat.session_id) {
        if let Some(ms_val) = snap.state.get("mode_state").cloned() {
            if let Ok(mut ms) = serde_json::from_value::<ModeState>(ms_val) {
                if ms.active_mode.as_deref() == Some("advisor") {
                    ms.active_mode = None;
                }
                ms.remove("advisor");
                if let Ok(v) = serde_json::to_value(&ms) {
                    snap.state.insert("mode_state".to_string(), v);
                    let _ = ws
                        .transcript_store
                        .save_runtime_snapshot(&chat.session_id, &snap);
                }
            }
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Handler: Internal Fork (`POST /api/fork/agent`)
// ---------------------------------------------------------------------------

fn enforce_localhost(req: &Request) -> ApiResult<()> {
    let direct_peer = extract_direct_peer(req);
    if !direct_peer.is_empty() {
        let allowed = normalize_ip(&direct_peer).is_some_and(|ip| is_loopback_ip(&ip));
        if !allowed {
            return Err(ApiError::forbidden("Fork endpoint is localhost-only"));
        }
        return Ok(());
    }
    if let Some(host) = req.headers().get("host").and_then(|v| v.to_str().ok()) {
        let host_only = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim()
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        if !host_only.is_empty()
            && !matches!(
                host_only.as_str(),
                "localhost" | "127.0.0.1" | "::1" | "testserver"
            )
        {
            return Err(ApiError::forbidden("Fork endpoint is localhost-only"));
        }
    }
    Ok(())
}

fn copy_worktreeinclude_files(src: &Path, dst: &Path) {
    let include_file = src.join(".worktreeinclude");
    let Ok(content) = fs::read_to_string(&include_file) else {
        return;
    };
    let Ok(src_resolved) = fs::canonicalize(src) else {
        return;
    };
    let Ok(dst_resolved) = fs::canonicalize(dst) else {
        return;
    };

    for raw_line in content.lines() {
        let name = raw_line.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        let rel = Path::new(name);
        if rel.is_absolute() || rel.components().any(|c| matches!(c, Component::ParentDir)) {
            continue;
        }
        let Ok(src_file) = fs::canonicalize(src.join(rel)) else {
            continue;
        };
        if !src_file.starts_with(&src_resolved) || !src_file.is_file() {
            continue;
        }
        let dst_file = dst_resolved.join(rel);
        if !dst_file.starts_with(&dst_resolved) {
            continue;
        }
        if let Some(parent) = dst_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::copy(&src_file, &dst_file);
    }
}

/// `POST /api/fork/agent`
pub async fn fork_agent(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> ApiResult<CompactJson<ForkAgentResponse>> {
    enforce_localhost(&req)?;
    let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to read body: {e}")))?;
    let body: ForkAgentRequest = crate::extract::parse_json_body(&bytes)?;

    let cfg = state.config_store.load_config()?;
    let Some(profile) = cfg.agents.profiles.get(&body.agent_id) else {
        return Err(ApiError::not_found_detail(format!(
            "Agent '{}' not found",
            body.agent_id
        )));
    };
    let ws_dir = PathBuf::from(&profile.workspace_dir);
    let agent_cfg = state
        .config_store
        .load_agent_config(&body.agent_id, &ws_dir)?;
    let git_candidate = agent_cfg
        .project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| ws_dir.clone());
    let project_dir = if git_candidate.is_dir() && git_candidate.join(".git").exists() {
        Some(normalize_resolved_path(
            fs::canonicalize(&git_candidate).unwrap_or(git_candidate),
        ))
    } else {
        None
    };

    let ws = state
        .multi_agent_manager
        .get_agent(&body.agent_id)
        .await
        .map_err(|e| {
            ApiError::not_found_detail(format!("Agent '{}' not found: {e}", body.agent_id))
        })?;

    let fork_id = Uuid::new_v4().simple().to_string()[..8].to_string();
    let fork_session_id = format!("sub-{fork_id}");
    let user_id = body.user_id.unwrap_or_default();
    let channel = body.channel.unwrap_or_default();

    // Clone parent transcript messages + runtime snapshot (without process-local mode_state).
    ws.transcript_store
        .ensure_session(&fork_session_id, &fork_session_id, &user_id, &channel)?;

    let mut all_msgs: Vec<Message> = Vec::new();
    let mut cursor = None;
    loop {
        let page =
            ws.transcript_store
                .page_messages(&body.parent_session_id, cursor.as_ref(), 100)?;
        let mut combined = page.messages;
        combined.append(&mut all_msgs);
        all_msgs = combined;
        if !page.has_more || page.next_before.is_none() {
            break;
        }
        cursor = page.next_before;
    }

    if !all_msgs.is_empty() {
        let turn_id = Uuid::new_v4().to_string();
        ws.transcript_store
            .begin_turn(&fork_session_id, &turn_id, None)?;
        for msg in &all_msgs {
            ws.transcript_store
                .append_message(&fork_session_id, &turn_id, msg, None)?;
        }
        ws.transcript_store
            .finish_turn(&fork_session_id, &turn_id, TurnStatus::Completed, None)?;
    }

    let mut cloned_snap = ws
        .transcript_store
        .load_runtime_snapshot(&body.parent_session_id)?
        .unwrap_or(RuntimeSnapshot {
            state: std::collections::BTreeMap::new(),
            context_generation: 0,
            current_usage: None,
        });
    cloned_snap.state.remove("mode_state");
    ws.transcript_store
        .save_runtime_snapshot(&fork_session_id, &cloned_snap)?;

    let mut worktree_path = String::new();
    let mut worktree_branch = String::new();

    if let Some(ref proj_dir) = project_dir {
        let branch = format!("fork/{fork_id}");
        let wt_path = proj_dir.join(".qwenpaw/worktrees").join(&fork_id);
        if let Some(parent) = wt_path.parent() {
            fs::create_dir_all(parent).map_err(QwenPawError::from)?;
        }
        let spec = SpawnSpec::new(
            "git",
            ["worktree", "add", &wt_path.to_string_lossy(), "-b", &branch],
        )
        .with_cwd(proj_dir)
        .with_timeout_ms(60_000);
        let res = ws.process_spawner.execute(spec).await?;
        if res.timed_out {
            return Err(ApiError::internal("git worktree add timed out (60s)"));
        }
        if res.exit_code != 0 {
            return Err(ApiError::internal(format!(
                "git worktree add failed: {}",
                res.stderr.trim()
            )));
        }
        copy_worktreeinclude_files(proj_dir, &wt_path);
        worktree_path = wt_path.to_string_lossy().into_owned();
        worktree_branch = branch;
    }

    Ok(CompactJson(ForkAgentResponse {
        fork_session_id,
        worktree_path,
        worktree_branch,
    }))
}

// ---------------------------------------------------------------------------
// Handler: Send Message (`POST /api/messages/send`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SendMessageResponse {
    pub success: bool,
    pub message: String,
}

/// `POST /api/messages/send`
pub async fn send_message(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ValidatedJson(body): ValidatedJson<SendMessageRequest>,
) -> ApiResult<CompactJson<SendMessageResponse>> {
    let header_agent_id = headers
        .get("x-agent-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let agent_id = header_agent_id.unwrap_or("default");

    let ws = state
        .multi_agent_manager
        .get_agent(agent_id)
        .await
        .map_err(|e| ApiError::not_found_detail(format!("Agent not found: {agent_id} ({e})")))?;

    if body.channel == DEFAULT_CHANNEL && ws.channel_manager.get(DEFAULT_CHANNEL).await.is_none() {
        let console_ch = Arc::new(ConsoleChannel::new(
            ConsoleChannelConfig::default(),
            Arc::clone(&ws.console_push),
            None,
        ));
        ws.channel_manager.register(console_ch).await;
    }

    if ws.channel_manager.get(&body.channel).await.is_none() {
        return Err(ApiError::not_found_detail(format!(
            "Channel not found: {}",
            body.channel
        )));
    }

    let mut meta_map = serde_json::Map::new();
    meta_map.insert("_api_send".to_string(), Value::Bool(true));
    if let Some(aid) = header_agent_id {
        meta_map.insert("agent_id".to_string(), Value::String(aid.to_string()));
    }

    let target = ChannelTarget {
        user_id: body.target_user,
        session_id: body.target_session,
        ..ChannelTarget::default()
    };
    ws.channel_manager
        .send_to_channel(
            &body.channel,
            &target,
            &[ContentBlock::text(body.text)],
            &Value::Object(meta_map),
        )
        .await?;

    Ok(CompactJson(SendMessageResponse {
        success: true,
        message: format!("Message sent successfully to {}", body.channel),
    }))
}
