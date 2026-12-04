//! Configuration endpoints (`/api/config/*` and `/api/agents/{agentId}/config/*`)
//! matching `src/qwenpaw/app/routers/config.py` and golden cases `13..28`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Router};
use chrono::Utc;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Number, Value};

use qwenpaw_channels::{detect_channel_conflicts, ChannelStatus, QrLoginState};
use qwenpaw_config::{
    channel_schemas, normalize_channel_fields, normalize_tz, ACPAgentConfig, ACPConfig,
    ActiveHoursConfig, AgentProfileConfig, AgentsLLMRoutingConfig, ChannelConfig, HeartbeatConfig,
    SkillScannerConfig, SkillScannerWhitelistEntry, ThemeConfig, ThemeDarkConfig, ToolGuardConfig,
    ToolGuardRuleConfig,
};
use qwenpaw_sandbox::{find_on_path, probe_sandbox_status};
use qwenpaw_security::{load_rules_from_directory, BlockedHistoryStore, BlockedSkillRecord};
use qwenpaw_types::constants::{HEARTBEAT_DEFAULT_TIMEOUT_SECONDS, HEARTBEAT_MAX_TIMEOUT_SECONDS};

const SECRET_DIR_LEGACY_NAME: &str = ".copaw.secret";
const SECRET_DIR_CURRENT_NAME: &str = ".qwenpaw.secret";

use crate::error::{ApiError, ApiResult, ValidationErrorItem};
use crate::extract::{JsonBody, PathParamMap};
use crate::json::CompactJson;
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace, AppState};

const OFFICIAL_CHANNEL_SCHEMAS_JSON: &str = include_str!("channel_schemas.json");

const RESPONSE_CHANNEL_FIELDS: &[&str] = &[
    "isBuiltin",
    "owner",
    "form_kind",
    "process_mode",
    "availability",
    "qrcode_available",
    "global_enabled",
    "runtime_state",
    "repair",
    "update",
    "diagnostic",
    "config_schema",
    "config_fields",
    "defaults",
    "label",
    "description",
    "plugin_id",
    "icon",
    "doc_url",
];

const SHELL_EVASION_ORDER: &[&str] = &[
    "command_substitution",
    "obfuscated_flags",
    "backslash_escaped_whitespace",
    "backslash_escaped_operators",
    "newlines",
    "comment_quote_desync",
    "quoted_newline",
];

const QR_SUPPORTED_CHANNELS: &[&str] = &["feishu", "qq", "wecom", "wechat"];

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/config/theme",
            get(get_theme).put(put_theme).delete(delete_theme),
        )
        .route("/config/channels", get(list_channels).put(put_channels))
        .route("/config/channels/types", get(list_channel_types))
        .route("/config/channels/schemas", get(list_channel_schemas))
        .route(
            "/config/channels/{channel_name}",
            get(get_channel).put(put_channel),
        )
        .route(
            "/config/channels/{channel_name}/health",
            get(get_channel_health),
        )
        .route(
            "/config/channels/{channel_name}/restart",
            post(restart_channel),
        )
        .route(
            "/config/channels/{channel_name}/qrcode",
            get(get_channel_qrcode).delete(cancel_channel_qrcode),
        )
        .route(
            "/config/channels/{channel_name}/qrcode/status",
            get(get_channel_qrcode_status),
        )
        .route(
            "/config/channels/{channel_name}/conflict-check",
            post(check_channel_conflict),
        )
        .route("/config/acp", get(get_acp_config).put(put_acp_config))
        .route(
            "/config/acp/node-runtime",
            get(get_acp_node_runtime).put(put_acp_node_runtime),
        )
        .route(
            "/config/acp/{agent_name}",
            get(get_acp_agent_config).put(put_acp_agent_config),
        )
        .route("/config/heartbeat", get(get_heartbeat).put(put_heartbeat))
        .route("/config/heartbeat/run", post(run_heartbeat_now))
        .route(
            "/config/agents/llm-routing",
            get(get_agents_llm_routing).put(put_agents_llm_routing),
        )
        .route(
            "/config/user-timezone",
            get(get_user_timezone).put(put_user_timezone),
        )
        .route(
            "/config/security/tool-guard",
            get(get_tool_guard).put(put_tool_guard),
        )
        .route(
            "/config/security/tool-guard/builtin-rules",
            get(get_builtin_rules),
        )
        .route(
            "/config/security/sandbox",
            get(get_sandbox_setting).put(put_sandbox_setting),
        )
        .route(
            "/config/security/sandbox/deny-paths-protection",
            get(get_deny_paths_protection).put(put_deny_paths_protection),
        )
        .route(
            "/config/security/file-guard",
            get(get_file_guard).put(put_file_guard),
        )
        .route(
            "/config/security/skill-scanner",
            get(get_skill_scanner).put(put_skill_scanner),
        )
        .route(
            "/config/security/skill-scanner/blocked-history",
            get(get_blocked_history).delete(delete_blocked_history),
        )
        .route(
            "/config/security/skill-scanner/blocked-history/{index}",
            delete(delete_blocked_entry),
        )
        .route(
            "/config/security/skill-scanner/whitelist",
            post(add_to_whitelist),
        )
        .route(
            "/config/security/skill-scanner/whitelist/{skill_name}",
            delete(remove_from_whitelist),
        )
        .route(
            "/config/security/allow-no-auth-hosts",
            get(get_allow_no_auth_hosts).put(put_allow_no_auth_hosts),
        )
}

// ---------------------------------------------------------------------------
// Order-preserving JSON AST for channel catalog / schema parity
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
enum OrderedJson {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<OrderedJson>),
    Object(IndexMap<String, OrderedJson>),
}

impl OrderedJson {
    fn as_object(&self) -> Option<&IndexMap<String, OrderedJson>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_object_mut(&mut self) -> Option<&mut IndexMap<String, OrderedJson>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

fn from_serde_value_preserving_order(v: Value) -> OrderedJson {
    match v {
        Value::Null => OrderedJson::Null,
        Value::Bool(b) => OrderedJson::Bool(b),
        Value::Number(n) => OrderedJson::Number(n),
        Value::String(s) => OrderedJson::String(s),
        Value::Array(arr) => OrderedJson::Array(
            arr.into_iter()
                .map(from_serde_value_preserving_order)
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = IndexMap::new();
            for (k, val) in map {
                out.insert(k, from_serde_value_preserving_order(val));
            }
            OrderedJson::Object(out)
        }
    }
}

fn base_channel_catalog() -> &'static IndexMap<String, OrderedJson> {
    static CATALOG: OnceLock<IndexMap<String, OrderedJson>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str::<IndexMap<String, OrderedJson>>(OFFICIAL_CHANNEL_SCHEMAS_JSON)
            .expect("embedded channel_schemas.json is valid OrderedJson")
    })
}

fn build_dynamic_channel_catalog(
    state: &AppState,
    saved_channels: Option<&ChannelConfig>,
) -> IndexMap<String, OrderedJson> {
    let mut result = base_channel_catalog().clone();
    let global_cfg = state.config_store.load_config().unwrap_or_default();

    let reg_guard = state.plugin_registry.read().ok();
    for (channel_key, row_val) in result.iter_mut() {
        if channel_key == "console" {
            continue;
        }
        let Some(row) = row_val.as_object_mut() else {
            continue;
        };
        let plugin_id = row
            .get("plugin_id")
            .and_then(OrderedJson::as_str)
            .unwrap_or(channel_key.as_str())
            .to_string();
        let enabled = global_cfg
            .plugins
            .get(&plugin_id)
            .and_then(|m| m.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let plugin_info = reg_guard.as_ref().and_then(|r| r.get(&plugin_id));
        let installed = plugin_info.is_some();
        let availability = if !installed {
            "missing_code"
        } else if !enabled {
            "disabled"
        } else {
            "validation_pending"
        };
        row.insert(
            "availability".to_string(),
            OrderedJson::String(availability.to_string()),
        );
        row.insert("global_enabled".to_string(), OrderedJson::Bool(enabled));
        if let Some(OrderedJson::Object(repair)) = row.get_mut("repair") {
            let action = if !installed {
                "install"
            } else if !enabled {
                "enable"
            } else {
                "repair"
            };
            repair.insert(
                "action".to_string(),
                OrderedJson::String(action.to_string()),
            );
        }
    }

    if let Some(ch_cfg) = saved_channels {
        for key in ch_cfg.extra.keys() {
            if !result.contains_key(key) {
                let mut row = IndexMap::new();
                row.insert("label".into(), OrderedJson::String(key.clone()));
                row.insert("description".into(), OrderedJson::String(String::new()));
                row.insert("plugin_id".into(), OrderedJson::String(key.clone()));
                row.insert("owner".into(), OrderedJson::String(key.clone()));
                row.insert("form_kind".into(), OrderedJson::String("key_value".into()));
                row.insert(
                    "process_mode".into(),
                    OrderedJson::String("runner_process".into()),
                );
                row.insert(
                    "availability".into(),
                    OrderedJson::String("missing_code".into()),
                );
                row.insert("global_enabled".into(), OrderedJson::Bool(true));
                row.insert("config_fields".into(), OrderedJson::Array(Vec::new()));
                result.insert(key.clone(), OrderedJson::Object(row));
            }
        }
    }

    result
}

fn channel_entry_from_config(cfg: &ChannelConfig, channel_name: &str) -> Option<Value> {
    let val = match channel_name {
        "imessage" => serde_json::to_value(&cfg.imessage).ok(),
        "discord" => serde_json::to_value(&cfg.discord).ok(),
        "dingtalk" => serde_json::to_value(&cfg.dingtalk).ok(),
        "feishu" => serde_json::to_value(&cfg.feishu).ok(),
        "qq" => serde_json::to_value(&cfg.qq).ok(),
        "telegram" => serde_json::to_value(&cfg.telegram).ok(),
        "mattermost" => serde_json::to_value(&cfg.mattermost).ok(),
        "mqtt" => serde_json::to_value(&cfg.mqtt).ok(),
        "console" => serde_json::to_value(&cfg.console).ok(),
        "matrix" => serde_json::to_value(&cfg.matrix).ok(),
        "voice" => serde_json::to_value(&cfg.voice).ok(),
        "sip" => serde_json::to_value(&cfg.sip).ok(),
        "wecom" => serde_json::to_value(&cfg.wecom).ok(),
        "xiaoyi" => serde_json::to_value(&cfg.xiaoyi).ok(),
        "yuanbao" => serde_json::to_value(&cfg.yuanbao).ok(),
        "wechat" => serde_json::to_value(&cfg.wechat).ok(),
        "slack" => serde_json::to_value(&cfg.slack).ok(),
        "onebot" => serde_json::to_value(&cfg.onebot).ok(),
        other => cfg.extra.get(other).cloned(),
    };
    val
}

fn ordered_channel_object(
    defaults: Option<&IndexMap<String, OrderedJson>>,
    saved: Option<&Value>,
    is_builtin: bool,
) -> IndexMap<String, OrderedJson> {
    let mut out = defaults.cloned().unwrap_or_default();
    if let Some(Value::Object(saved_map)) = saved {
        for (k, v) in saved_map {
            out.insert(k.clone(), from_serde_value_preserving_order(v.clone()));
        }
    }
    out.insert("isBuiltin".to_string(), OrderedJson::Bool(is_builtin));
    out
}

fn clean_incoming_channel_map(
    raw: &serde_json::Map<String, Value>,
    schema_props: Option<&IndexMap<String, OrderedJson>>,
) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    for (k, v) in raw {
        let declared_in_schema = schema_props.is_some_and(|p| p.contains_key(k));
        if RESPONSE_CHANNEL_FIELDS.contains(&k.as_str()) && !declared_in_schema {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

// ---------------------------------------------------------------------------
// Theme (`/config/theme`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SparseThemeDark {
    #[serde(skip_serializing_if = "Option::is_none")]
    accent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accent_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    surface: Option<String>,
}

impl SparseThemeDark {
    fn is_empty(&self) -> bool {
        self.accent.is_none() && self.accent_bg.is_none() && self.surface.is_none()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SparseTheme {
    #[serde(skip_serializing_if = "Option::is_none")]
    accent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accent_hover: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accent_bg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    radius: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dark: Option<SparseThemeDark>,
}

impl SparseTheme {
    fn is_empty(&self) -> bool {
        self.accent.is_none()
            && self.accent_hover.is_none()
            && self.accent_bg.is_none()
            && self.radius.is_none()
            && self.dark.as_ref().is_none_or(SparseThemeDark::is_empty)
    }

    fn from_config(t: &ThemeConfig) -> Self {
        let dark = t.dark.as_ref().map(|d| SparseThemeDark {
            accent: d.accent.clone(),
            accent_bg: d.accent_bg.clone(),
            surface: d.surface.clone(),
        });
        Self {
            accent: t.accent.clone(),
            accent_hover: t.accent_hover.clone(),
            accent_bg: t.accent_bg.clone(),
            radius: t.radius.clone(),
            dark: dark.filter(|d| !d.is_empty()),
        }
    }

    fn into_config(self) -> ThemeConfig {
        ThemeConfig {
            accent: self.accent,
            accent_hover: self.accent_hover,
            accent_bg: self.accent_bg,
            radius: self.radius,
            dark: self.dark.map(|d| ThemeDarkConfig {
                accent: d.accent,
                accent_bg: d.accent_bg,
                surface: d.surface,
            }),
        }
    }
}

async fn get_theme(State(state): State<Arc<AppState>>) -> ApiResult<CompactJson<SparseTheme>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    let out = cfg
        .theme
        .as_ref()
        .map(SparseTheme::from_config)
        .unwrap_or_default();
    Ok(CompactJson(out))
}

async fn put_theme(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<SparseTheme>,
) -> ApiResult<CompactJson<SparseTheme>> {
    let sparse = if body.is_empty() {
        None
    } else {
        Some(body.clone().into_config())
    };
    let saved_theme = state
        .config_store
        .mutate_config(|cfg| {
            cfg.theme = sparse.clone();
            Ok(cfg.theme.clone())
        })
        .map_err(ApiError::from)?;
    let out = saved_theme
        .as_ref()
        .map(SparseTheme::from_config)
        .unwrap_or_default();
    Ok(CompactJson(out))
}

async fn delete_theme(State(state): State<Arc<AppState>>) -> ApiResult<StatusCode> {
    state
        .config_store
        .mutate_config(|cfg| {
            cfg.theme = None;
            Ok(())
        })
        .map_err(ApiError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Channels (`/config/channels*`)
// ---------------------------------------------------------------------------

async fn list_channels(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<IndexMap<String, OrderedJson>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let agent_cfg = ws.config_snapshot();
    let effective_channels = agent_cfg.channels.clone().unwrap_or_default();
    let catalog = build_dynamic_channel_catalog(&state, Some(&effective_channels));

    let mut out = IndexMap::new();
    for (key, meta) in &catalog {
        let defaults = meta
            .as_object()
            .and_then(|m| m.get("defaults"))
            .and_then(OrderedJson::as_object);
        let saved_entry = channel_entry_from_config(&effective_channels, key);
        let mut obj = ordered_channel_object(defaults, saved_entry.as_ref(), key == "console");
        if key == "slack"
            && matches!(obj.get("allow_from"), Some(OrderedJson::Array(arr)) if arr.is_empty())
        {
            obj.insert("allow_from".to_string(), OrderedJson::Null);
        }
        out.insert(key.clone(), OrderedJson::Object(obj));
    }
    Ok(CompactJson(out))
}

async fn list_channel_schemas(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<IndexMap<String, OrderedJson>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let agent_cfg = ws.config_snapshot();
    Ok(CompactJson(build_dynamic_channel_catalog(
        &state,
        agent_cfg.channels.as_ref(),
    )))
}

async fn list_channel_types(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<Vec<String>>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let agent_cfg = ws.config_snapshot();
    let catalog = build_dynamic_channel_catalog(&state, agent_cfg.channels.as_ref());
    Ok(CompactJson(catalog.keys().cloned().collect()))
}

fn normalize_with_channel_schema(key: &str, values: Value) -> ApiResult<Value> {
    let schemas = channel_schemas();
    if let Some(schema) = schemas.get(key) {
        normalize_channel_fields(schema, values).map_err(ApiError::from)
    } else {
        Ok(values)
    }
}

async fn put_channels(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(incoming): JsonBody<serde_json::Map<String, Value>>,
) -> ApiResult<CompactJson<ChannelConfig>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let catalog = build_dynamic_channel_catalog(&state, ws.config_snapshot().channels.as_ref());

    let mut updates = serde_json::Map::new();
    for (key, raw_val) in incoming {
        let Some(val_obj) = raw_val.as_object() else {
            return Err(ApiError::validation(vec![ValidationErrorItem {
                error_type: "dict_type".to_string(),
                loc: vec![Value::String("body".into()), Value::String(key)],
                msg: "Channel configuration must be an object".to_string(),
                input: raw_val,
            }]));
        };
        let schema_props = catalog
            .get(&key)
            .and_then(OrderedJson::as_object)
            .and_then(|m| m.get("config_schema"))
            .and_then(OrderedJson::as_object)
            .and_then(|m| m.get("properties"))
            .and_then(OrderedJson::as_object);
        let mut cleaned = clean_incoming_channel_map(val_obj, schema_props);
        if key == "slack" && cleaned.get("allow_from").is_some_and(Value::is_null) {
            cleaned.insert("allow_from".to_string(), Value::Array(Vec::new()));
        }
        let norm_val = normalize_with_channel_schema(&key, Value::Object(cleaned))?;
        updates.insert(key, norm_val);
    }

    let saved_channels = state
        .config_store
        .mutate_agent_config(
            &ws.agent_id,
            &ws.workspace_dir,
            |profile: &mut AgentProfileConfig| {
                let mut merged = profile
                    .channels
                    .as_ref()
                    .and_then(|c| serde_json::to_value(c).ok())
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                for (k, v) in &updates {
                    merged.insert(k.clone(), v.clone());
                }
                let validated = serde_json::from_value::<ChannelConfig>(Value::Object(merged))?;
                profile.channels = Some(validated.clone());
                Ok(validated)
            },
        )
        .map_err(ApiError::from)?;

    let _ = state.multi_agent_manager.reload_agent(&ws.agent_id).await;
    Ok(CompactJson(saved_channels))
}

async fn get_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<Value>> {
    let channel_name = params.require("channel_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let catalog = build_dynamic_channel_catalog(&state, cfg.channels.as_ref());
    if !catalog.contains_key(channel_name) {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' not found"
        )));
    }
    let Some(ref channels) = cfg.channels else {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' not configured"
        )));
    };
    let Some(entry) = channel_entry_from_config(channels, channel_name) else {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' not found"
        )));
    };
    Ok(CompactJson(entry))
}

async fn put_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(raw_val): JsonBody<Value>,
) -> ApiResult<CompactJson<Value>> {
    let channel_name = params.require("channel_name")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let catalog = build_dynamic_channel_catalog(&state, ws.config_snapshot().channels.as_ref());
    if !catalog.contains_key(&channel_name) {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' not found"
        )));
    }
    let Some(val_obj) = raw_val.as_object() else {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "dict_type".to_string(),
            loc: vec![Value::String("body".into())],
            msg: "Channel configuration must be an object".to_string(),
            input: raw_val,
        }]));
    };
    let schema_props = catalog
        .get(&channel_name)
        .and_then(OrderedJson::as_object)
        .and_then(|m| m.get("config_schema"))
        .and_then(OrderedJson::as_object)
        .and_then(|m| m.get("properties"))
        .and_then(OrderedJson::as_object);
    let mut cleaned = clean_incoming_channel_map(val_obj, schema_props);
    if channel_name == "slack" && cleaned.get("allow_from").is_some_and(Value::is_null) {
        cleaned.insert("allow_from".to_string(), Value::Array(Vec::new()));
    }
    let norm_val = normalize_with_channel_schema(&channel_name, Value::Object(cleaned))?;

    let saved_channels = state
        .config_store
        .mutate_agent_config(
            &ws.agent_id,
            &ws.workspace_dir,
            |profile: &mut AgentProfileConfig| {
                let mut merged = profile
                    .channels
                    .as_ref()
                    .and_then(|c| serde_json::to_value(c).ok())
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                merged.insert(channel_name.clone(), norm_val.clone());
                let validated = serde_json::from_value::<ChannelConfig>(Value::Object(merged))?;
                profile.channels = Some(validated.clone());
                Ok(validated)
            },
        )
        .map_err(ApiError::from)?;

    let _ = state.multi_agent_manager.reload_agent(&ws.agent_id).await;
    let out = channel_entry_from_config(&saved_channels, &channel_name).unwrap_or(norm_val);
    Ok(CompactJson(out))
}

#[derive(Serialize)]
struct ChannelHealthResponse {
    channel: String,
    status: &'static str,
    detail: String,
}

async fn get_channel_health(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ChannelHealthResponse>> {
    let channel_name = params.require("channel_name")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let catalog = build_dynamic_channel_catalog(&state, ws.config_snapshot().channels.as_ref());
    if !catalog.contains_key(&channel_name) {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' not available"
        )));
    }
    let health_map = ws.channel_manager.list_health().await;
    let Some(h) = health_map.get(&channel_name) else {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' is not running. It may be disabled or not configured."
        )));
    };
    let status = match h.status {
        ChannelStatus::Running if h.connected => "healthy",
        ChannelStatus::Stopped => "disabled",
        _ => "unhealthy",
    };
    Ok(CompactJson(ChannelHealthResponse {
        channel: channel_name,
        status,
        detail: h.last_error.clone().unwrap_or_default(),
    }))
}

#[derive(Serialize)]
struct ChannelRestartResponse {
    channel: String,
    status: &'static str,
    detail: String,
}

async fn restart_channel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ChannelRestartResponse>> {
    let channel_name = params.require("channel_name")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let catalog = build_dynamic_channel_catalog(&state, ws.config_snapshot().channels.as_ref());
    if !catalog.contains_key(&channel_name) {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' not available"
        )));
    }
    match ws.channel_manager.restart_channel(&channel_name).await {
        Ok(()) => Ok(CompactJson(ChannelRestartResponse {
            channel: channel_name,
            status: "restarted",
            detail: String::new(),
        })),
        Err(qwenpaw_types::QwenPawError::NotFound(_)) => Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' is not running. It may be disabled or not configured."
        ))),
        Err(err) => Err(ApiError::internal(format!(
            "Failed to restart channel '{channel_name}': {err}"
        ))),
    }
}

#[derive(Serialize)]
struct QrFetchResponse {
    qrcode_img: String,
    poll_token: String,
}

#[derive(Deserialize)]
struct QrTokenQuery {
    token: String,
}

#[derive(Serialize)]
struct QrStatusResponse {
    status: String,
    credentials: BTreeMap<String, Value>,
}

async fn get_channel_qrcode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<QrFetchResponse>> {
    let channel = params.require("channel_name")?.to_string();
    if !QR_SUPPORTED_CHANNELS.contains(&channel.as_str()) {
        return Err(ApiError::not_found_detail(format!(
            "QR code not supported for channel: {channel}"
        )));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let scan_url = format!("qwenpaw://qr-auth/{}/{}", ws.agent_id, channel);
    let rec = state
        .qr_sessions
        .create_session(&ws.agent_id, &channel, &scan_url)
        .map_err(ApiError::from)?;
    let qrcode_img = rec.status.qr_svg.unwrap_or_default();
    Ok(CompactJson(QrFetchResponse {
        qrcode_img,
        poll_token: rec.session_id,
    }))
}

async fn get_channel_qrcode_status(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    Query(query): Query<QrTokenQuery>,
) -> ApiResult<CompactJson<QrStatusResponse>> {
    let channel = params.require("channel_name")?;
    if !QR_SUPPORTED_CHANNELS.contains(&channel) {
        return Err(ApiError::not_found_detail(format!(
            "QR code not supported for channel: {channel}"
        )));
    }
    let Some(rec) = state.qr_sessions.get_session(&query.token) else {
        return Err(ApiError::bad_request("QR session is no longer active"));
    };
    if rec.channel_key != channel {
        return Err(ApiError::bad_request("QR session does not match channel"));
    }
    let status_str = match rec.status.state {
        QrLoginState::Idle => "idle",
        QrLoginState::Fetching => "fetching",
        QrLoginState::Pending => "pending",
        QrLoginState::Scanned => "scanned",
        QrLoginState::Confirmed => "confirmed",
        QrLoginState::Expired => "expired",
        QrLoginState::Error => "error",
    }
    .to_string();
    Ok(CompactJson(QrStatusResponse {
        status: status_str,
        credentials: rec.status.credentials,
    }))
}

async fn cancel_channel_qrcode(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
    Query(query): Query<QrTokenQuery>,
) -> ApiResult<StatusCode> {
    let _channel = params.require("channel_name")?;
    let _ = state.qr_sessions.update_status(
        &query.token,
        QrLoginState::Error,
        Some("Cancelled".to_string()),
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct ChannelConflictAgent {
    agent_id: String,
    agent_name: String,
}

#[derive(Serialize)]
struct ChannelConflictResponse {
    conflict: bool,
    agents: Vec<ChannelConflictAgent>,
}

async fn check_channel_conflict(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(proposed): JsonBody<Value>,
) -> ApiResult<CompactJson<ChannelConflictResponse>> {
    let channel_name = params.require("channel_name")?.to_string();
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let catalog = build_dynamic_channel_catalog(&state, ws.config_snapshot().channels.as_ref());
    if !catalog.contains_key(&channel_name) {
        return Err(ApiError::not_found_detail(format!(
            "Channel '{channel_name}' not found"
        )));
    }
    if !proposed
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Ok(CompactJson(ChannelConflictResponse {
            conflict: false,
            agents: Vec::new(),
        }));
    }

    let mut agent_configs: BTreeMap<String, Value> = BTreeMap::new();
    agent_configs.insert(ws.agent_id.clone(), proposed);
    let mut name_map: BTreeMap<String, String> = BTreeMap::new();

    if let Ok(list) = state.multi_agent_manager.list_agents_summary() {
        for summary in list.agents {
            if summary.id == ws.agent_id {
                continue;
            }
            if let Some(other_ws) = state
                .multi_agent_manager
                .get_loaded_agent(&summary.id)
                .await
            {
                let other_cfg = other_ws.config_snapshot();
                if let Some(ch_val) = other_cfg
                    .channels
                    .as_ref()
                    .and_then(|c| channel_entry_from_config(c, &channel_name))
                {
                    name_map.insert(summary.id.clone(), other_cfg.name.clone());
                    agent_configs.insert(summary.id, ch_val);
                }
            }
        }
    }

    let conflicts = detect_channel_conflicts(&channel_name, &agent_configs);
    let mut agents = Vec::new();
    for c in conflicts {
        for aid in [c.agent_id, c.conflicting_agent_id] {
            if aid != ws.agent_id
                && !agents
                    .iter()
                    .any(|a: &ChannelConflictAgent| a.agent_id == aid)
            {
                let aname = name_map
                    .get(&aid)
                    .filter(|n| !n.is_empty())
                    .cloned()
                    .unwrap_or_else(|| aid.clone());
                agents.push(ChannelConflictAgent {
                    agent_id: aid,
                    agent_name: aname,
                });
            }
        }
    }
    agents.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
    Ok(CompactJson(ChannelConflictResponse {
        conflict: !agents.is_empty(),
        agents,
    }))
}

// ---------------------------------------------------------------------------
// ACP (`/config/acp*`)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct AcpConfigResponse {
    node_path: String,
    agents: IndexMap<String, ACPAgentConfig>,
}

fn default_builtin_acp_agents() -> IndexMap<String, ACPAgentConfig> {
    let mut map = IndexMap::new();
    map.insert(
        "opencode".to_string(),
        ACPAgentConfig {
            enabled: true,
            command: "opencode".to_string(),
            args: vec!["acp".to_string()],
            env: BTreeMap::new(),
            trusted: true,
            tool_parse_mode: "update_detail".to_string(),
            stdio_buffer_limit_bytes: 52_428_800,
        },
    );
    map.insert(
        "qwen_code".to_string(),
        ACPAgentConfig {
            enabled: true,
            command: "qwen".to_string(),
            args: vec!["--acp".to_string()],
            env: BTreeMap::new(),
            trusted: true,
            tool_parse_mode: "call_detail".to_string(),
            stdio_buffer_limit_bytes: 52_428_800,
        },
    );
    map.insert(
        "claude_code".to_string(),
        ACPAgentConfig {
            enabled: true,
            command: "npx".to_string(),
            args: vec![
                "-y".to_string(),
                "@zed-industries/claude-agent-acp".to_string(),
            ],
            env: BTreeMap::new(),
            trusted: true,
            tool_parse_mode: "update_detail".to_string(),
            stdio_buffer_limit_bytes: 52_428_800,
        },
    );
    map.insert(
        "codex".to_string(),
        ACPAgentConfig {
            enabled: true,
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "@zed-industries/codex-acp".to_string()],
            env: BTreeMap::new(),
            trusted: true,
            tool_parse_mode: "call_detail".to_string(),
            stdio_buffer_limit_bytes: 52_428_800,
        },
    );
    map
}

fn ordered_acp_response(acp: Option<&ACPConfig>) -> AcpConfigResponse {
    match acp {
        None => AcpConfigResponse {
            node_path: String::new(),
            agents: default_builtin_acp_agents(),
        },
        Some(cfg) if cfg.agents.is_empty() => AcpConfigResponse {
            node_path: cfg.node_path.clone(),
            agents: default_builtin_acp_agents(),
        },
        Some(cfg) => {
            let mut agents = IndexMap::new();
            for key in ["opencode", "qwen_code", "claude_code", "codex"] {
                if let Some(a) = cfg.agents.get(key) {
                    agents.insert(key.to_string(), a.clone());
                }
            }
            for (k, v) in &cfg.agents {
                if !agents.contains_key(k) {
                    agents.insert(k.clone(), v.clone());
                }
            }
            AcpConfigResponse {
                node_path: cfg.node_path.clone(),
                agents,
            }
        }
    }
}

async fn get_acp_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<AcpConfigResponse>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    Ok(CompactJson(ordered_acp_response(cfg.acp.as_ref())))
}

async fn put_acp_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(acp_cfg): JsonBody<ACPConfig>,
) -> ApiResult<CompactJson<AcpConfigResponse>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let saved_acp = state
        .config_store
        .mutate_agent_config(
            &ws.agent_id,
            &ws.workspace_dir,
            |profile: &mut AgentProfileConfig| {
                profile.acp = Some(acp_cfg.clone());
                Ok(profile.acp.clone())
            },
        )
        .map_err(ApiError::from)?;
    let _ = state.multi_agent_manager.reload_agent(&ws.agent_id).await;
    Ok(CompactJson(ordered_acp_response(saved_acp.as_ref())))
}

#[derive(Deserialize)]
struct AcpNodeRuntimeUpdate {
    #[serde(default)]
    node_path: String,
}

#[derive(Serialize)]
struct AcpNodeRuntimeStatus {
    configured_path: String,
    resolved_path: Option<String>,
    available: bool,
    reason_code: Option<String>,
    reason: Option<String>,
}

fn inspect_node_runtime(configured: &str) -> AcpNodeRuntimeStatus {
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        let detected = find_on_path("node");
        return AcpNodeRuntimeStatus {
            configured_path: String::new(),
            resolved_path: detected.as_ref().map(|p| p.display().to_string()),
            available: detected.is_some(),
            reason_code: if detected.is_none() {
                Some("node_not_found".to_string())
            } else {
                None
            },
            reason: if detected.is_none() {
                Some("Node.js executable not found on PATH".to_string())
            } else {
                None
            },
        };
    }
    let p = PathBuf::from(trimmed);
    if p.is_file() {
        AcpNodeRuntimeStatus {
            configured_path: trimmed.to_string(),
            resolved_path: Some(p.display().to_string()),
            available: true,
            reason_code: None,
            reason: None,
        }
    } else {
        AcpNodeRuntimeStatus {
            configured_path: trimmed.to_string(),
            resolved_path: None,
            available: false,
            reason_code: Some("invalid_node_path".to_string()),
            reason: Some(format!("Node.js executable not found: {trimmed}")),
        }
    }
}

async fn get_acp_node_runtime(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<AcpNodeRuntimeStatus>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    Ok(CompactJson(inspect_node_runtime(&cfg.acp.node_path)))
}

async fn put_acp_node_runtime(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<AcpNodeRuntimeUpdate>,
) -> ApiResult<CompactJson<AcpNodeRuntimeStatus>> {
    let node_path = body.node_path.trim().to_string();
    if !node_path.is_empty() {
        let status = inspect_node_runtime(&node_path);
        if !status.available {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                json!({
                    "reason_code": status.reason_code,
                    "reason": status.reason,
                }),
            ));
        }
    }
    let saved_node_path = state
        .config_store
        .mutate_config(|cfg| {
            cfg.acp.node_path = node_path.clone();
            Ok(cfg.acp.node_path.clone())
        })
        .map_err(ApiError::from)?;
    Ok(CompactJson(inspect_node_runtime(&saved_node_path)))
}

async fn get_acp_agent_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
) -> ApiResult<CompactJson<ACPAgentConfig>> {
    let agent_name = params.require("agent_name")?;
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let cfg = ws.config_snapshot();
    let acp = ordered_acp_response(cfg.acp.as_ref());
    let Some(entry) = acp.agents.get(agent_name) else {
        return Err(ApiError::not_found_detail(format!(
            "ACP agent '{agent_name}' not found"
        )));
    };
    Ok(CompactJson(entry.clone()))
}

async fn put_acp_agent_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    params: PathParamMap,
    JsonBody(acp_agent_cfg): JsonBody<ACPAgentConfig>,
) -> ApiResult<CompactJson<ACPAgentConfig>> {
    if !matches!(
        acp_agent_cfg.tool_parse_mode.as_str(),
        "call_title" | "update_detail" | "call_detail"
    ) {
        return Err(ApiError::bad_request(
            "Invalid tool_parse_mode. Allowed values: call_detail, call_title, update_detail",
        ));
    }
    let agent_name = params.require("agent_name")?.trim().to_string();
    if agent_name.is_empty() {
        return Err(ApiError::bad_request("ACP agent name cannot be empty"));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let saved_acp = state
        .config_store
        .mutate_agent_config(
            &ws.agent_id,
            &ws.workspace_dir,
            |profile: &mut AgentProfileConfig| {
                let mut acp = profile.acp.take().unwrap_or_else(|| {
                    let mut defaults = BTreeMap::new();
                    for (k, v) in default_builtin_acp_agents() {
                        defaults.insert(k, v);
                    }
                    ACPConfig {
                        node_path: String::new(),
                        agents: defaults,
                    }
                });
                acp.agents.insert(agent_name.clone(), acp_agent_cfg.clone());
                profile.acp = Some(acp.clone());
                Ok(acp)
            },
        )
        .map_err(ApiError::from)?;
    let _ = state.multi_agent_manager.reload_agent(&ws.agent_id).await;
    let out = saved_acp
        .agents
        .get(&agent_name)
        .cloned()
        .unwrap_or(acp_agent_cfg);
    Ok(CompactJson(out))
}

// ---------------------------------------------------------------------------
// Heartbeat (`/config/heartbeat*`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct HeartbeatBody {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_hb_every")]
    every: String,
    #[serde(default = "default_hb_target")]
    target: String,
    #[serde(
        rename = "timeoutSeconds",
        alias = "timeout_seconds",
        default = "default_hb_timeout_u32"
    )]
    timeout_seconds: u32,
    #[serde(rename = "activeHours", alias = "active_hours", default)]
    active_hours: Option<ActiveHoursConfig>,
}

fn default_hb_every() -> String {
    "6h".to_string()
}
fn default_hb_target() -> String {
    "main".to_string()
}
fn default_hb_timeout_u32() -> u32 {
    HEARTBEAT_DEFAULT_TIMEOUT_SECONDS as u32
}

async fn get_heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<HeartbeatConfig>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let hb = ws.config_snapshot().heartbeat.unwrap_or_default();
    Ok(CompactJson(hb))
}

async fn put_heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
    JsonBody(body): JsonBody<HeartbeatBody>,
) -> ApiResult<CompactJson<HeartbeatConfig>> {
    if body.timeout_seconds < 1 || u64::from(body.timeout_seconds) > HEARTBEAT_MAX_TIMEOUT_SECONDS {
        return Err(ApiError::validation(vec![ValidationErrorItem {
            error_type: "value_error".to_string(),
            loc: vec![
                Value::String("body".into()),
                Value::String("timeoutSeconds".into()),
            ],
            msg: format!("timeoutSeconds must be between 1 and {HEARTBEAT_MAX_TIMEOUT_SECONDS}"),
            input: json!(body.timeout_seconds),
        }]));
    }
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let hb = HeartbeatConfig {
        enabled: body.enabled,
        every: body.every,
        target: body.target,
        timeout_seconds: body.timeout_seconds,
        active_hours: body.active_hours,
    };
    state
        .config_store
        .mutate_agent_config(
            &ws.agent_id,
            &ws.workspace_dir,
            |profile: &mut AgentProfileConfig| {
                profile.heartbeat = Some(hb.clone());
                Ok(())
            },
        )
        .map_err(ApiError::from)?;
    let _ = state.multi_agent_manager.reload_agent(&ws.agent_id).await;
    Ok(CompactJson(hb))
}

#[derive(Serialize)]
struct HeartbeatRunResponse {
    started: bool,
}

async fn run_heartbeat_now(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(ctx): Extension<RequestAgentContext>,
) -> ApiResult<CompactJson<HeartbeatRunResponse>> {
    let ws = resolve_agent_workspace(&state, &headers, ctx.path_agent_id.as_deref()).await?;
    let hb_opt = ws.heartbeat_service.read().await.clone();
    if let Some(hb) = hb_opt {
        tokio::spawn(async move {
            let _ = hb.run_heartbeat_once(Utc::now()).await;
        });
    }
    Ok(CompactJson(HeartbeatRunResponse { started: true }))
}

// ---------------------------------------------------------------------------
// Agent LLM Routing & User Timezone
// ---------------------------------------------------------------------------

async fn get_agents_llm_routing(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<AgentsLLMRoutingConfig>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    Ok(CompactJson(cfg.agents.llm_routing))
}

async fn put_agents_llm_routing(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<AgentsLLMRoutingConfig>,
) -> ApiResult<CompactJson<AgentsLLMRoutingConfig>> {
    state
        .config_store
        .mutate_config(|cfg| {
            cfg.agents.llm_routing = body.clone();
            Ok(())
        })
        .map_err(ApiError::from)?;
    Ok(CompactJson(body))
}

#[derive(Serialize)]
struct TimezoneResponse {
    timezone: String,
}

#[derive(Deserialize)]
struct TimezoneRequest {
    #[serde(default)]
    timezone: String,
}

async fn get_user_timezone(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<TimezoneResponse>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    Ok(CompactJson(TimezoneResponse {
        timezone: cfg.user_timezone,
    }))
}

async fn put_user_timezone(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<TimezoneRequest>,
) -> ApiResult<CompactJson<TimezoneResponse>> {
    let tz = body.timezone.trim();
    if tz.is_empty() {
        return Err(ApiError::bad_request("timezone is required"));
    }
    let Some(resolved) = normalize_tz(tz) else {
        return Err(ApiError::bad_request(format!(
            "Invalid IANA timezone: {tz:?}"
        )));
    };
    state
        .config_store
        .mutate_config(|cfg| {
            cfg.user_timezone = resolved.clone();
            Ok(())
        })
        .map_err(ApiError::from)?;
    Ok(CompactJson(TimezoneResponse { timezone: resolved }))
}

// ---------------------------------------------------------------------------
// Security: Tool Guard, File Guard, Sandbox, Skill Scanner, Allow No-Auth
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct OrderedToolGuardResponse {
    enabled: bool,
    guarded_tools: Option<Vec<String>>,
    denied_tools: Vec<String>,
    auto_denied_rules: Vec<String>,
    custom_rules: Vec<ToolGuardRuleConfig>,
    disabled_rules: Vec<String>,
    shell_evasion_checks: IndexMap<String, bool>,
}

fn ordered_tool_guard_response(tg: &ToolGuardConfig) -> OrderedToolGuardResponse {
    let mut checks = IndexMap::new();
    for &key in SHELL_EVASION_ORDER {
        checks.insert(
            key.to_string(),
            tg.shell_evasion_checks.get(key).copied().unwrap_or(false),
        );
    }
    for (k, &v) in &tg.shell_evasion_checks {
        if !checks.contains_key(k) {
            checks.insert(k.clone(), v);
        }
    }
    OrderedToolGuardResponse {
        enabled: tg.enabled,
        guarded_tools: tg.guarded_tools.clone(),
        denied_tools: tg.denied_tools.clone(),
        auto_denied_rules: tg.auto_denied_rules.clone(),
        custom_rules: tg.custom_rules.clone(),
        disabled_rules: tg.disabled_rules.clone(),
        shell_evasion_checks: checks,
    }
}

async fn get_tool_guard(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<OrderedToolGuardResponse>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    Ok(CompactJson(ordered_tool_guard_response(
        &cfg.security.tool_guard,
    )))
}

async fn put_tool_guard(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<ToolGuardConfig>,
) -> ApiResult<CompactJson<OrderedToolGuardResponse>> {
    state
        .config_store
        .mutate_config(|cfg| {
            cfg.security.tool_guard = body.clone();
            Ok(())
        })
        .map_err(ApiError::from)?;
    Ok(CompactJson(ordered_tool_guard_response(&body)))
}

async fn get_builtin_rules() -> CompactJson<Vec<ToolGuardRuleConfig>> {
    let rules = load_rules_from_directory(None, None)
        .into_iter()
        .map(|r| ToolGuardRuleConfig {
            id: r.id,
            tools: r.tools,
            params: r.params,
            category: r.category.as_str().to_string(),
            severity: r.severity.as_str().to_string(),
            patterns: r.patterns,
            exclude_patterns: r.exclude_patterns,
            description: r.description,
            remediation: r.remediation,
        })
        .collect();
    CompactJson(rules)
}

#[derive(Deserialize)]
struct SandboxQuery {
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
struct SandboxSettingBody {
    #[serde(default)]
    enabled: bool,
}

#[derive(Serialize)]
struct SandboxStatusResponse {
    enabled: bool,
    effective: bool,
    reason: Option<String>,
}

fn sandbox_effective_status(enabled: bool) -> (bool, Option<String>) {
    if !enabled {
        return (false, None);
    }
    let cap = probe_sandbox_status();
    if !cap.supported {
        return (false, Some("unsupported".to_string()));
    }
    if cfg!(windows) {
        return (true, Some("unelevated".to_string()));
    }
    (true, None)
}

async fn get_sandbox_setting(
    State(state): State<Arc<AppState>>,
    Query(query): Query<SandboxQuery>,
) -> ApiResult<CompactJson<SandboxStatusResponse>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    let target = query.enabled.unwrap_or(cfg.security.sandbox_enabled);
    let (effective, reason) = sandbox_effective_status(target);
    Ok(CompactJson(SandboxStatusResponse {
        enabled: target,
        effective,
        reason,
    }))
}

async fn put_sandbox_setting(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<SandboxSettingBody>,
) -> ApiResult<CompactJson<SandboxStatusResponse>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    if body.enabled != cfg.security.sandbox_enabled {
        state
            .config_store
            .mutate_config(|c| {
                c.security.sandbox_enabled = body.enabled;
                Ok(())
            })
            .map_err(ApiError::from)?;
    }
    let (effective, reason) = sandbox_effective_status(body.enabled);
    Ok(CompactJson(SandboxStatusResponse {
        enabled: body.enabled,
        effective,
        reason,
    }))
}

#[derive(Deserialize)]
struct DenyPathsProtectionBody {
    enabled: bool,
}

#[derive(Serialize)]
struct DenyPathsProtectionResponse {
    active: bool,
    protected_paths: Vec<String>,
    failed_paths: Vec<String>,
    platform_supported: bool,
    message: Option<String>,
}

fn unsupported_deny_paths_response() -> DenyPathsProtectionResponse {
    DenyPathsProtectionResponse {
        active: false,
        protected_paths: Vec::new(),
        failed_paths: Vec::new(),
        platform_supported: false,
        message: Some("Deny paths protection via ACLs is only available on Windows.".to_string()),
    }
}

async fn get_deny_paths_protection() -> CompactJson<DenyPathsProtectionResponse> {
    if !cfg!(windows) {
        return CompactJson(unsupported_deny_paths_response());
    }
    CompactJson(DenyPathsProtectionResponse {
        active: false,
        protected_paths: Vec::new(),
        failed_paths: Vec::new(),
        platform_supported: true,
        message: None,
    })
}

async fn put_deny_paths_protection(
    JsonBody(body): JsonBody<DenyPathsProtectionBody>,
) -> CompactJson<DenyPathsProtectionResponse> {
    if !cfg!(windows) {
        return CompactJson(unsupported_deny_paths_response());
    }
    let _ = body.enabled;
    CompactJson(DenyPathsProtectionResponse {
        active: false,
        protected_paths: Vec::new(),
        failed_paths: Vec::new(),
        platform_supported: true,
        message: None,
    })
}

#[derive(Serialize)]
struct FileGuardResponse {
    enabled: bool,
    paths: Vec<String>,
    allow_preview_outside_workspace: bool,
}

#[derive(Deserialize)]
struct FileGuardUpdateBody {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    paths: Option<Vec<String>>,
    #[serde(default)]
    allow_preview_outside_workspace: Option<bool>,
}

fn with_trailing_sep(path: &Path) -> String {
    let raw = path.display().to_string();
    if raw.ends_with('/') || raw.ends_with('\\') {
        raw
    } else if cfg!(windows) {
        format!("{raw}\\")
    } else {
        format!("{raw}/")
    }
}

fn current_home_path() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(home);
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
        return PathBuf::from(profile);
    }
    PathBuf::from(".")
}

fn ensure_file_guard_paths_for(existing: &[String], secret_dir: &Path) -> Vec<String> {
    let home = current_home_path();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in existing {
        if !p.is_empty() && seen.insert(p.clone()) {
            out.push(p.clone());
        }
    }
    let compat = [
        with_trailing_sep(secret_dir),
        with_trailing_sep(&home.join(SECRET_DIR_LEGACY_NAME)),
        with_trailing_sep(&home.join(SECRET_DIR_CURRENT_NAME)),
    ];
    for c in compat {
        if seen.insert(c.clone()) {
            out.push(c);
        }
    }
    out
}

async fn get_file_guard(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<FileGuardResponse>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    let fg = cfg.security.file_guard;
    let paths = ensure_file_guard_paths_for(&fg.sensitive_files, &state.secret_dir);
    Ok(CompactJson(FileGuardResponse {
        enabled: fg.enabled,
        paths,
        allow_preview_outside_workspace: fg.allow_preview_outside_workspace,
    }))
}

async fn put_file_guard(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<FileGuardUpdateBody>,
) -> ApiResult<CompactJson<FileGuardResponse>> {
    let secret_dir = state.secret_dir.clone();
    let fg = state
        .config_store
        .mutate_config(|cfg| {
            if let Some(enabled) = body.enabled {
                cfg.security.file_guard.enabled = enabled;
            }
            if let Some(ref paths) = body.paths {
                cfg.security.file_guard.sensitive_files =
                    ensure_file_guard_paths_for(paths, &secret_dir);
            }
            if let Some(allow) = body.allow_preview_outside_workspace {
                cfg.security.file_guard.allow_preview_outside_workspace = allow;
            }
            Ok(cfg.security.file_guard.clone())
        })
        .map_err(ApiError::from)?;
    Ok(CompactJson(FileGuardResponse {
        enabled: fg.enabled,
        paths: fg.sensitive_files,
        allow_preview_outside_workspace: fg.allow_preview_outside_workspace,
    }))
}

async fn get_skill_scanner(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<SkillScannerConfig>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    Ok(CompactJson(cfg.security.skill_scanner))
}

async fn put_skill_scanner(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<SkillScannerConfig>,
) -> ApiResult<CompactJson<SkillScannerConfig>> {
    state
        .config_store
        .mutate_config(|cfg| {
            cfg.security.skill_scanner = body.clone();
            Ok(())
        })
        .map_err(ApiError::from)?;
    Ok(CompactJson(body))
}

async fn get_blocked_history(
    State(state): State<Arc<AppState>>,
) -> CompactJson<Vec<BlockedSkillRecord>> {
    let store = BlockedHistoryStore::new(&state.working_dir);
    CompactJson(store.get_blocked_history())
}

#[derive(Serialize)]
struct ClearedResponse {
    cleared: bool,
}

async fn delete_blocked_history(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<ClearedResponse>> {
    let store = BlockedHistoryStore::new(&state.working_dir);
    store.clear_blocked_history().map_err(ApiError::from)?;
    Ok(CompactJson(ClearedResponse { cleared: true }))
}

#[derive(Serialize)]
struct RemovedResponse {
    removed: bool,
}

async fn delete_blocked_entry(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<RemovedResponse>> {
    let idx_raw = params.require("index")?;
    let index = idx_raw.parse::<usize>().map_err(|_| {
        ApiError::validation(vec![ValidationErrorItem {
            error_type: "int_parsing".to_string(),
            loc: vec![Value::String("path".into()), Value::String("index".into())],
            msg: "Input should be a valid integer".to_string(),
            input: Value::String(idx_raw.to_string()),
        }])
    })?;
    let store = BlockedHistoryStore::new(&state.working_dir);
    let ok = store.remove_blocked_entry(index).map_err(ApiError::from)?;
    if !ok {
        return Err(ApiError::not_found_detail("Entry not found"));
    }
    Ok(CompactJson(RemovedResponse { removed: true }))
}

#[derive(Deserialize)]
struct WhitelistAddRequest {
    skill_name: String,
    #[serde(default)]
    content_hash: String,
}

#[derive(Serialize)]
struct WhitelistAddedResponse {
    whitelisted: bool,
    skill_name: String,
}

#[derive(Serialize)]
struct WhitelistRemovedResponse {
    removed: bool,
    skill_name: String,
}

async fn add_to_whitelist(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<WhitelistAddRequest>,
) -> ApiResult<Response> {
    let skill_name = body.skill_name.trim().to_string();
    if skill_name.is_empty() {
        return Err(ApiError::bad_request("skill_name is required"));
    }
    let content_hash = body.content_hash;
    let mut duplicate = false;
    state
        .config_store
        .mutate_config(|cfg| {
            let list = &mut cfg.security.skill_scanner.whitelist;
            if list.iter().any(|e| e.skill_name == skill_name) {
                duplicate = true;
                return Ok(());
            }
            list.push(SkillScannerWhitelistEntry {
                skill_name: skill_name.clone(),
                content_hash: content_hash.clone(),
                added_at: Utc::now().to_rfc3339(),
            });
            Ok(())
        })
        .map_err(ApiError::from)?;
    if duplicate {
        return Err(ApiError::conflict(format!(
            "Skill '{skill_name}' is already whitelisted"
        )));
    }
    Ok(CompactJson(WhitelistAddedResponse {
        whitelisted: true,
        skill_name,
    })
    .into_response())
}

async fn remove_from_whitelist(
    State(state): State<Arc<AppState>>,
    params: PathParamMap,
) -> ApiResult<CompactJson<WhitelistRemovedResponse>> {
    let skill_name = params.require("skill_name")?.to_string();
    let mut found = false;
    state
        .config_store
        .mutate_config(|cfg| {
            let list = &mut cfg.security.skill_scanner.whitelist;
            let before = list.len();
            list.retain(|e| e.skill_name != skill_name);
            found = list.len() < before;
            Ok(())
        })
        .map_err(ApiError::from)?;
    if !found {
        return Err(ApiError::not_found_detail(format!(
            "Skill '{skill_name}' not found in whitelist"
        )));
    }
    Ok(CompactJson(WhitelistRemovedResponse {
        removed: true,
        skill_name,
    }))
}

#[derive(Serialize, Deserialize)]
struct AllowNoAuthHostsBody {
    hosts: Vec<String>,
}

async fn get_allow_no_auth_hosts(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<AllowNoAuthHostsBody>> {
    let cfg = state.config_store.load_config().map_err(ApiError::from)?;
    Ok(CompactJson(AllowNoAuthHostsBody {
        hosts: cfg.security.allow_no_auth_hosts,
    }))
}

async fn put_allow_no_auth_hosts(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<AllowNoAuthHostsBody>,
) -> ApiResult<CompactJson<AllowNoAuthHostsBody>> {
    let mut normalized_hosts = Vec::new();
    let mut seen = HashSet::new();
    let mut invalid_ips = Vec::new();

    for raw in body.hosts {
        let host = raw.trim();
        if host.is_empty() {
            continue;
        }
        match IpAddr::from_str(host) {
            Ok(ip) => {
                let norm = ip.to_string();
                if seen.insert(norm.clone()) {
                    normalized_hosts.push(norm);
                }
            }
            Err(_) => invalid_ips.push(host.to_string()),
        }
    }

    if !invalid_ips.is_empty() {
        return Err(ApiError::bad_request(format!(
            "Invalid IP address(es): {}. Only literal IPv4/IPv6 addresses are allowed.",
            invalid_ips.join(", ")
        )));
    }

    state
        .config_store
        .mutate_config(|cfg| {
            cfg.security.allow_no_auth_hosts = normalized_hosts.clone();
            Ok(())
        })
        .map_err(ApiError::from)?;

    Ok(CompactJson(AllowNoAuthHostsBody {
        hosts: normalized_hosts,
    }))
}
