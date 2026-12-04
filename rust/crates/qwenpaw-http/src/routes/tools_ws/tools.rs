//! Built-in tools management (`/api/tools/*`) and tool-call lifecycle (`/api/tool-calls/*`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, OnceLock};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, Sse};
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::Router;
use chrono::Utc;
use indexmap::IndexMap;
use qwenpaw_config::{BuiltinToolConfig, ToolsConfig};
use qwenpaw_tools::{ToolCallRecord, ToolCallState};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{JsonBody, PathParamMap, RequiredFields, ValidatedJson};
use crate::json::{compact_json_response, sse_from_mpsc, CompactJson};
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

const EMBEDDED_BUILTIN_TOOLS_JSON: &str = include_str!("builtin_tools.json");

pub fn agent_and_api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/tools", get(list_tools))
        .route("/tools/{tool_name}/toggle", patch(toggle_tool))
        .route(
            "/tools/{tool_name}/async-execution",
            patch(update_tool_async_execution),
        )
        .route(
            "/tools/{tool_name}/config",
            get(get_tool_config).post(update_tool_config),
        )
}

pub fn api_only_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/tool-calls/{session_id}", get(list_calls))
        .route("/tool-calls/{session_id}/{tool_call_id}", get(get_call))
        .route(
            "/tool-calls/{session_id}/{tool_call_id}/offload",
            post(offload_call),
        )
        .route(
            "/tool-calls/{session_id}/{tool_call_id}/cancel",
            post(cancel_call),
        )
        .route(
            "/tool-calls/{session_id}/{tool_call_id}/extend-deadline",
            post(extend_deadline),
        )
        .route(
            "/tool-calls/{session_id}/{tool_call_id}/output",
            get(get_output),
        )
        .route(
            "/tool-calls/{session_id}/{tool_call_id}/stream",
            get(stream_output),
        )
}

// ---------------------------------------------------------------------------
// Built-in Tools Schema & Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ToolConfigField {
    name: String,
    label: String,
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    placeholder: Option<String>,
    #[serde(default)]
    help: Option<String>,
    #[serde(default)]
    options: Option<Vec<String>>,
    #[serde(default)]
    default: Option<Value>,
    #[serde(default)]
    min: Option<f64>,
    #[serde(default)]
    max: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApiToolInfo {
    name: String,
    enabled: bool,
    source_plugin_id: Option<String>,
    source_plugin_name: Option<String>,
    category: Option<String>,
    description: String,
    async_execution: bool,
    icon: String,
    requires_config: bool,
    config_fields: Option<Vec<ToolConfigField>>,
    config_values: Option<IndexMap<String, Value>>,
}

fn default_builtin_tools() -> &'static Vec<ApiToolInfo> {
    static TOOLS: OnceLock<Vec<ApiToolInfo>> = OnceLock::new();
    TOOLS.get_or_init(|| serde_json::from_str(EMBEDDED_BUILTIN_TOOLS_JSON).unwrap_or_default())
}

fn ensure_agent_tools_config<'a>(
    tools_opt: &'a mut Option<ToolsConfig>,
    _defaults: &[ApiToolInfo],
) -> &'a mut ToolsConfig {
    let tools = tools_opt.get_or_insert_with(ToolsConfig::default);
    if tools.builtin_tools.is_empty() {
        for d in default_builtin_tools() {
            let mut cfg_map = BTreeMap::new();
            if let Some(ref vals) = d.config_values {
                for (k, v) in vals {
                    cfg_map.insert(k.clone(), v.clone());
                }
            }
            tools.builtin_tools.insert(
                d.name.clone(),
                BuiltinToolConfig {
                    name: d.name.clone(),
                    enabled: d.enabled,
                    description: d.description.clone(),
                    display_to_user: true,
                    async_execution: d.async_execution,
                    icon: Some(d.icon.clone()),
                    config: cfg_map,
                },
            );
        }
    }
    tools
}

fn mask_secret_value(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "*".repeat(chars.len());
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}****{suffix}")
}

fn restore_masked_secret(incoming: &str, old_key: &str) -> String {
    if incoming == "***" || (!old_key.is_empty() && incoming == mask_secret_value(old_key)) {
        old_key.to_string()
    } else {
        incoming.to_string()
    }
}

fn build_tool_info_for_agent(
    base: &ApiToolInfo,
    persisted: Option<&BuiltinToolConfig>,
    browser_experimental: bool,
) -> ApiToolInfo {
    let mut info = base.clone();
    if let Some(p) = persisted {
        info.enabled = p.enabled;
        info.async_execution = p.async_execution;
        if !p.description.is_empty() {
            info.description = p.description.clone();
        }
        if let Some(ref icon) = p.icon {
            info.icon = icon.clone();
        }
        if !p.config.is_empty() && info.name != "browser" {
            let mut vals = IndexMap::new();
            for (k, v) in &p.config {
                vals.insert(k.clone(), v.clone());
            }
            info.config_values = Some(vals);
        }
    }
    if info.name == "browser" {
        let mut vals = IndexMap::new();
        vals.insert("experimental".to_string(), json!(browser_experimental));
        vals.insert(
            "experimental_effective".to_string(),
            json!(browser_experimental),
        );
        info.config_values = Some(vals);
    }
    info
}

async fn list_tools(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<ApiToolInfo>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let agent_cfg = ws.config_snapshot();
    let app_cfg = state.config_store.load_config().unwrap_or_default();
    let persisted_map = agent_cfg.tools.as_ref().map(|t| &t.builtin_tools);

    let out: Vec<ApiToolInfo> = default_builtin_tools()
        .iter()
        .map(|base| {
            let persisted = persisted_map.and_then(|m| m.get(&base.name));
            build_tool_info_for_agent(base, persisted, app_cfg.browser.experimental)
        })
        .collect();
    Ok(CompactJson(out))
}

async fn toggle_tool(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ApiToolInfo>> {
    let tool_name = params.require("tool_name")?.to_string();
    let base = default_builtin_tools()
        .iter()
        .find(|t| t.name == tool_name)
        .ok_or_else(|| ApiError::not_found_detail(format!("Tool '{tool_name}' not found")))?;

    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let updated_entry = {
        let mut guard = ws
            .config
            .write()
            .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
        let tools = ensure_agent_tools_config(&mut guard.tools, default_builtin_tools());
        let entry = tools
            .builtin_tools
            .get_mut(&tool_name)
            .ok_or_else(|| ApiError::not_found_detail(format!("Tool '{tool_name}' not found")))?;
        entry.enabled = !entry.enabled;
        let cloned = entry.clone();
        ws.config_store
            .save_agent_config(&ws.workspace_dir, &guard)
            .map_err(ApiError::from)?;
        cloned
    };

    ws.toolkit.set_enabled(&tool_name, updated_entry.enabled);
    let browser_exp = state
        .config_store
        .load_config()
        .map(|c| c.browser.experimental)
        .unwrap_or(true);
    Ok(CompactJson(build_tool_info_for_agent(
        base,
        Some(&updated_entry),
        browser_exp,
    )))
}

#[derive(Debug, Deserialize)]
struct AsyncExecutionBody {
    async_execution: bool,
}

impl RequiredFields for AsyncExecutionBody {
    fn required_fields() -> &'static [&'static str] {
        &["async_execution"]
    }
}

async fn update_tool_async_execution(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    ValidatedJson(body): ValidatedJson<AsyncExecutionBody>,
) -> ApiResult<CompactJson<ApiToolInfo>> {
    let tool_name = params.require("tool_name")?.to_string();
    let base = default_builtin_tools()
        .iter()
        .find(|t| t.name == tool_name)
        .ok_or_else(|| ApiError::not_found_detail(format!("Tool '{tool_name}' not found")))?;

    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let updated_entry = {
        let mut guard = ws
            .config
            .write()
            .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
        let tools = ensure_agent_tools_config(&mut guard.tools, default_builtin_tools());
        let entry = tools
            .builtin_tools
            .get_mut(&tool_name)
            .ok_or_else(|| ApiError::not_found_detail(format!("Tool '{tool_name}' not found")))?;
        entry.async_execution = body.async_execution;
        let cloned = entry.clone();
        ws.config_store
            .save_agent_config(&ws.workspace_dir, &guard)
            .map_err(ApiError::from)?;
        cloned
    };

    ws.toolkit
        .set_async_execution(&tool_name, updated_entry.async_execution);
    let browser_exp = state
        .config_store
        .load_config()
        .map(|c| c.browser.experimental)
        .unwrap_or(true);
    Ok(CompactJson(build_tool_info_for_agent(
        base,
        Some(&updated_entry),
        browser_exp,
    )))
}

#[derive(Debug, Default, Deserialize)]
struct GetToolConfigQuery {
    #[serde(default)]
    provider: Option<String>,
}

async fn get_tool_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    Query(query): Query<GetToolConfigQuery>,
) -> ApiResult<CompactJson<BTreeMap<String, Value>>> {
    let tool_name = params.require("tool_name")?.to_string();
    if !default_builtin_tools().iter().any(|t| t.name == tool_name) {
        return Err(ApiError::not_found_detail(format!(
            "Tool '{tool_name}' not found"
        )));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let mut out = cfg
        .tools
        .as_ref()
        .and_then(|t| t.builtin_tools.get(&tool_name))
        .map(|b| b.config.clone())
        .unwrap_or_default();

    if tool_name == "web_search" {
        let ref_provider = query
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                out.get("provider")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "anysearch".to_string());
        out.insert("provider".to_string(), json!(ref_provider));
        let secret_key = format!("tool/web_search/{ref_provider}");
        if let Some(raw_secret) = read_tool_secret(&state, &secret_key) {
            if !raw_secret.is_empty() {
                out.insert("api_key".to_string(), json!(mask_secret_value(&raw_secret)));
            }
        }
    } else if tool_name == "browser" {
        let exp = state
            .config_store
            .load_config()
            .map(|c| c.browser.experimental)
            .unwrap_or(true);
        out.insert("experimental".to_string(), json!(exp));
        out.insert("experimental_effective".to_string(), json!(exp));
    }

    Ok(CompactJson(out))
}

fn read_tool_secret(state: &AppState, key: &str) -> Option<String> {
    let path = state.secret_dir.join("tool_credentials.json");
    let raw = std::fs::read_to_string(&path).ok()?;
    let map: BTreeMap<String, String> = serde_json::from_str(&raw).ok()?;
    let enc = map.get(key)?;
    Some(state.secret_store.decrypt(enc))
}

fn write_tool_secret(state: &AppState, key: &str, value: Option<&str>) -> ApiResult<()> {
    let path = state.secret_dir.join("tool_credentials.json");
    let mut map: BTreeMap<String, String> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    match value {
        Some(v) if !v.is_empty() => {
            map.insert(key.to_string(), state.secret_store.encrypt(v));
        }
        _ => {
            map.remove(key);
        }
    }
    qwenpaw_utils::write_json_atomic(&path, &map, Some(0o600)).map_err(ApiError::from)
}

#[derive(Debug, Default, Deserialize)]
struct ToolConfigUpdate {
    #[serde(default)]
    config: BTreeMap<String, Value>,
}

async fn update_tool_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(body): JsonBody<ToolConfigUpdate>,
) -> ApiResult<CompactJson<Value>> {
    let tool_name = params.require("tool_name")?.to_string();
    if !default_builtin_tools().iter().any(|t| t.name == tool_name) {
        return Err(ApiError::not_found_detail(format!(
            "Tool '{tool_name}' not found"
        )));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;

    let mut requested = body.config;
    if tool_name == "web_search" {
        if let Some(incoming_val) = requested.remove("api_key") {
            let incoming = incoming_val.as_str().unwrap_or("");
            let provider = requested
                .get("provider")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if !provider.is_empty() {
                let secret_key = format!("tool/web_search/{provider}");
                let old_key = read_tool_secret(&state, &secret_key).unwrap_or_default();
                let new_key = restore_masked_secret(incoming, &old_key);
                if new_key.is_empty() {
                    let _ = write_tool_secret(&state, &secret_key, None);
                } else {
                    write_tool_secret(&state, &secret_key, Some(&new_key))?;
                }
            }
        }
    }

    {
        let mut guard = ws
            .config
            .write()
            .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
        let tools = ensure_agent_tools_config(&mut guard.tools, default_builtin_tools());
        let entry = tools
            .builtin_tools
            .get_mut(&tool_name)
            .ok_or_else(|| ApiError::not_found_detail(format!("Tool '{tool_name}' not found")))?;
        entry.config = requested.clone();
        ws.config_store
            .save_agent_config(&ws.workspace_dir, &guard)
            .map_err(ApiError::from)?;
    }

    if tool_name == "browser" {
        if let Some(exp) = requested.get("experimental").and_then(Value::as_bool) {
            let mut app_cfg = state.config_store.load_config().unwrap_or_default();
            app_cfg.browser.experimental = exp;
            state
                .config_store
                .save_config(&app_cfg)
                .map_err(ApiError::from)?;
        }
    }

    Ok(CompactJson(json!({
        "status": "success",
        "message": "Configuration updated",
    })))
}

// ---------------------------------------------------------------------------
// Tool Calls Lifecycle Endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ToolCallInfo {
    tool_call_id: String,
    tool_name: String,
    session_id: String,
    agent_id: String,
    status: String,
    started_at: f64,
    elapsed: f64,
    offload_remaining: Option<f64>,
    kill_remaining: Option<f64>,
    extra: Value,
    end_state: Option<String>,
    force_cancelled: bool,
    max_internal_timeout_secs: Option<f64>,
    offload_reason: Option<String>,
}

fn record_to_info(rec: &ToolCallRecord, agent_id: &str) -> ToolCallInfo {
    let now = Utc::now();
    let started_at = rec.created_at.timestamp_millis() as f64 / 1000.0;
    let elapsed = ((now - rec.created_at).num_milliseconds().max(0) as f64) / 1000.0;
    let kill_remaining = rec.deadline_epoch_ms.map(|dl| {
        let rem_ms = (dl - now.timestamp_millis()).max(0);
        rem_ms as f64 / 1000.0
    });
    ToolCallInfo {
        tool_call_id: rec.tool_call_id.clone(),
        tool_name: rec.tool_name.clone(),
        session_id: rec.session_id.clone(),
        agent_id: agent_id.to_string(),
        status: match rec.state {
            ToolCallState::Running => "running",
            ToolCallState::Offloaded => "offloaded",
            ToolCallState::Completed => "completed",
            ToolCallState::Failed => "failed",
            ToolCallState::Cancelled => "cancelled",
        }
        .to_string(),
        started_at,
        elapsed,
        offload_remaining: None,
        kill_remaining,
        extra: json!({}),
        end_state: rec.end_state.clone(),
        force_cancelled: rec.force_cancelled,
        max_internal_timeout_secs: None,
        offload_reason: rec.offload_path.as_ref().map(|_| "offloaded".to_string()),
    }
}

async fn find_tool_call_record(
    state: &AppState,
    session_id: &str,
    tool_call_id: &str,
) -> Option<(ToolCallRecord, String)> {
    if let Ok(Some(rec)) = state.tool_call_tracker.get(session_id, tool_call_id) {
        return Some((rec, "default".to_string()));
    }
    if let Ok(list) = state.multi_agent_manager.list_agents_summary() {
        for agent in list.agents {
            if let Some(ws) = state.multi_agent_manager.get_loaded_agent(&agent.id).await {
                if let Ok(Some(rec)) = ws.tool_call_tracker.get(session_id, tool_call_id) {
                    return Some((rec, agent.id));
                }
            }
        }
    }
    None
}

async fn list_calls(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Path(session_id): Path<String>,
) -> ApiResult<CompactJson<Value>> {
    let mut items = Vec::new();
    if let Ok(ws) = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await {
        if let Ok(recs) = ws.tool_call_tracker.list(&session_id) {
            for r in &recs {
                items.push(record_to_info(r, &ws.agent_id));
            }
        }
    }
    if let Ok(recs) = state.tool_call_tracker.list(&session_id) {
        for r in &recs {
            if !items.iter().any(|x| x.tool_call_id == r.tool_call_id) {
                items.push(record_to_info(r, "default"));
            }
        }
    }
    let total = items.len();
    Ok(CompactJson(json!({ "items": items, "total": total })))
}

async fn get_call(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Path((session_id, tool_call_id)): Path<(String, String)>,
) -> ApiResult<CompactJson<ToolCallInfo>> {
    if let Ok(ws) = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await {
        if let Ok(Some(rec)) = ws.tool_call_tracker.get(&session_id, &tool_call_id) {
            return Ok(CompactJson(record_to_info(&rec, &ws.agent_id)));
        }
    }
    if let Some((rec, aid)) = find_tool_call_record(&state, &session_id, &tool_call_id).await {
        return Ok(CompactJson(record_to_info(&rec, &aid)));
    }
    Err(ApiError::not_found_detail("Tool call not found"))
}

async fn offload_call(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Path((session_id, tool_call_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    if let Ok(ws) = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await {
        if let Ok(Some(rec)) = ws.tool_call_tracker.get(&session_id, &tool_call_id) {
            if rec.state != ToolCallState::Running {
                return Err(ApiError::conflict(
                    "Cannot offload (not running, or kill window too short; extend timeout first)",
                ));
            }
            ws.tool_call_tracker
                .offload(&session_id, &tool_call_id, None)
                .map_err(ApiError::from)?;
            return Ok(compact_json_response(
                StatusCode::ACCEPTED,
                &json!({"status": "accepted", "tool_call_id": tool_call_id}),
            ));
        }
    }
    if let Some((rec, _)) = find_tool_call_record(&state, &session_id, &tool_call_id).await {
        if rec.state != ToolCallState::Running {
            return Err(ApiError::conflict(
                "Cannot offload (not running, or kill window too short; extend timeout first)",
            ));
        }
        state
            .tool_call_tracker
            .offload(&session_id, &tool_call_id, None)
            .map_err(ApiError::from)?;
        return Ok(compact_json_response(
            StatusCode::ACCEPTED,
            &json!({"status": "accepted", "tool_call_id": tool_call_id}),
        ));
    }
    Err(ApiError::not_found_detail("Tool call not found"))
}

#[derive(Debug, Default, Deserialize)]
struct CancelRequest {
    #[serde(default)]
    #[allow(dead_code)]
    force: bool,
}

async fn cancel_call(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Path((session_id, tool_call_id)): Path<(String, String)>,
    body_bytes: axum::body::Bytes,
) -> ApiResult<Response> {
    if !body_bytes.is_empty() {
        let _parsed: CancelRequest = crate::extract::parse_json_body(&body_bytes)?;
    }
    if let Ok(ws) = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await {
        if let Ok(Some(rec)) = ws.tool_call_tracker.get(&session_id, &tool_call_id) {
            if matches!(
                rec.state,
                ToolCallState::Completed | ToolCallState::Failed | ToolCallState::Cancelled
            ) {
                return Err(ApiError::conflict("Cannot cancel"));
            }
            ws.tool_call_tracker
                .cancel(&session_id, &tool_call_id)
                .map_err(ApiError::from)?;
            return Ok(compact_json_response(
                StatusCode::ACCEPTED,
                &json!({"status": "accepted", "tool_call_id": tool_call_id}),
            ));
        }
    }
    if let Some((rec, _)) = find_tool_call_record(&state, &session_id, &tool_call_id).await {
        if matches!(
            rec.state,
            ToolCallState::Completed | ToolCallState::Failed | ToolCallState::Cancelled
        ) {
            return Err(ApiError::conflict("Cannot cancel"));
        }
        state
            .tool_call_tracker
            .cancel(&session_id, &tool_call_id)
            .map_err(ApiError::from)?;
        return Ok(compact_json_response(
            StatusCode::ACCEPTED,
            &json!({"status": "accepted", "tool_call_id": tool_call_id}),
        ));
    }
    Err(ApiError::not_found_detail("Tool call not found"))
}

#[derive(Debug, Deserialize)]
struct ExtendRequest {
    #[serde(default)]
    seconds: Option<f64>,
    #[serde(default)]
    no_deadline: bool,
    #[serde(default = "default_offload")]
    target: String,
}

fn default_offload() -> String {
    "offload".to_string()
}

async fn extend_deadline(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Path((session_id, tool_call_id)): Path<(String, String)>,
    JsonBody(body): JsonBody<ExtendRequest>,
) -> ApiResult<Response> {
    if body.target != "offload" && body.target != "kill" {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "string_pattern_mismatch".to_string(),
            loc: vec![json!("body"), json!("target")],
            msg: "String should match pattern '^(offload|kill)$'".to_string(),
            input: json!(body.target),
        }]));
    }
    if let Some(secs) = body.seconds {
        if secs <= 0.0 {
            return Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "greater_than".to_string(),
                loc: vec![json!("body"), json!("seconds")],
                msg: "Input should be greater than 0".to_string(),
                input: json!(secs),
            }]));
        }
    }
    let extra = if body.no_deadline {
        3600.0
    } else {
        body.seconds.unwrap_or(60.0)
    };

    if let Ok(ws) = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await {
        if let Ok(Some(_)) = ws.tool_call_tracker.get(&session_id, &tool_call_id) {
            let rec = ws
                .tool_call_tracker
                .extend_deadline(&session_id, &tool_call_id, extra)
                .map_err(|_| ApiError::conflict("Cannot extend deadline (capped or invalid)"))?;
            let info = record_to_info(&rec, &ws.agent_id);
            return Ok(compact_json_response(
                StatusCode::ACCEPTED,
                &json!({
                    "status": "accepted",
                    "tool_call_id": tool_call_id,
                    "offload_remaining": info.offload_remaining,
                    "kill_remaining": info.kill_remaining,
                }),
            ));
        }
    }
    if find_tool_call_record(&state, &session_id, &tool_call_id)
        .await
        .is_some()
    {
        let rec = state
            .tool_call_tracker
            .extend_deadline(&session_id, &tool_call_id, extra)
            .map_err(|_| ApiError::conflict("Cannot extend deadline (capped or invalid)"))?;
        let info = record_to_info(&rec, "default");
        return Ok(compact_json_response(
            StatusCode::ACCEPTED,
            &json!({
                "status": "accepted",
                "tool_call_id": tool_call_id,
                "offload_remaining": info.offload_remaining,
                "kill_remaining": info.kill_remaining,
            }),
        ));
    }
    Err(ApiError::not_found_detail("Tool call not found"))
}

async fn get_output(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Path((session_id, tool_call_id)): Path<(String, String)>,
) -> ApiResult<CompactJson<Value>> {
    let rec = if let Ok(ws) =
        resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await
    {
        if let Ok(Some(r)) = ws.tool_call_tracker.get(&session_id, &tool_call_id) {
            Some(r)
        } else {
            find_tool_call_record(&state, &session_id, &tool_call_id)
                .await
                .map(|(r, _)| r)
        }
    } else {
        find_tool_call_record(&state, &session_id, &tool_call_id)
            .await
            .map(|(r, _)| r)
    };

    let Some(rec) = rec else {
        return Err(ApiError::not_found_detail("Tool call not found"));
    };
    let is_closed = matches!(
        rec.state,
        ToolCallState::Completed | ToolCallState::Failed | ToolCallState::Cancelled
    );
    let content = if rec.output.is_empty() {
        vec![]
    } else {
        vec![json!({"type": "text", "text": rec.output})]
    };
    Ok(CompactJson(json!({
        "tool_call_id": rec.tool_call_id,
        "is_closed": is_closed,
        "final_state": rec.end_state,
        "content": content,
    })))
}

async fn stream_output(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Path((session_id, tool_call_id)): Path<(String, String)>,
) -> ApiResult<Sse<ReceiverStream<Result<SseEvent, Infallible>>>> {
    let mut rx_opt = None;
    if let Ok(ws) = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await {
        if let Ok(rx) = ws.tool_call_tracker.subscribe(&session_id, &tool_call_id) {
            rx_opt = Some(rx);
        }
    }
    if rx_opt.is_none() {
        if let Ok(rx) = state
            .tool_call_tracker
            .subscribe(&session_id, &tool_call_id)
        {
            rx_opt = Some(rx);
        }
    }
    let Some(mut b_rx) = rx_opt else {
        return Err(ApiError::not_found_detail("Tool call not found"));
    };

    let (tx, rx) = mpsc::channel::<Result<SseEvent, Infallible>>(32);
    tokio::spawn(async move {
        loop {
            match b_rx.recv().await {
                Ok(chunk) => {
                    if chunk.done {
                        let _ = tx
                            .send(Ok(SseEvent::default().data(r#"{"type":"done"}"#)))
                            .await;
                        break;
                    }
                    let payload = json!({
                        "type": "chunk",
                        "data": chunk.text,
                    });
                    if tx
                        .send(Ok(SseEvent::default().data(payload.to_string())))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    let _ = tx
                        .send(Ok(SseEvent::default().data(r#"{"type":"done"}"#)))
                        .await;
                    break;
                }
            }
        }
    });
    Ok(sse_from_mpsc(rx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::build_app;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[tokio::test]
    async fn tools_list_matches_case_48_and_toggle_persists() {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap();
        let app = build_app(state);

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/tools")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        let expected = include_str!("builtin_tools.json");
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), expected);

        let r_tog = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/tools/read_file/toggle")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tog.status(), StatusCode::OK);
        let toggled: Value =
            serde_json::from_slice(&r_tog.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(toggled["enabled"], false);

        // Agent-scoped async-execution + web_search secret masking
        let r_async = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/agents/default/tools/read_file/async-execution")
                    .body(Body::from(r#"{"async_execution":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_async.status(), StatusCode::OK);
        let async_val: Value =
            serde_json::from_slice(&r_async.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(async_val["async_execution"], false);

        let r_cfg_post = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tools/web_search/config")
                    .body(Body::from(
                        r#"{"config":{"provider":"tavily","api_key":"tvly-secret-123456"}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cfg_post.status(), StatusCode::OK);

        let r_cfg_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/tools/web_search/config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cfg_get.status(), StatusCode::OK);
        let cfg_val: Value =
            serde_json::from_slice(&r_cfg_get.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(cfg_val["api_key"], "tvly****3456");

        // Tool calls list on empty session
        let r_tc = app
            .oneshot(
                Request::builder()
                    .uri("/api/tool-calls/sess-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tc.status(), StatusCode::OK);
        let tc_val: Value =
            serde_json::from_slice(&r_tc.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(tc_val["total"], 0);
    }
}
