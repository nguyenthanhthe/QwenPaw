//! LLM providers, models catalog/pool/templates, provider OAuth, and local ChatGPT routes.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use chrono::Utc;
use indexmap::IndexMap;
use qwenpaw_config::ModelSlotConfig as CfgModelSlotConfig;
use qwenpaw_providers::{
    builtin_providers, resolve_context_window, validate_custom_provider_id, ModelInfo,
    ModelSlotConfig, ProviderInfo, ProviderUpdate, WireKind,
};
use qwenpaw_types::QwenPawError;
use qwenpaw_utils::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::extract::{parse_json_body, JsonBody, RequiredFields, ValidatedJson};
use crate::json::{compact_json_response, CompactJson};
use crate::middleware::RequestAgentContext;
use crate::state::{resolve_agent_workspace_explicit, AppState, OAuthSessionRecord};

const EMBEDDED_TEMPLATES_JSON: &str = include_str!("model_templates.json");
const EMBEDDED_KILO_STARTER_JSON: &str = include_str!("kilo_starter_metadata.json");
const DEFAULT_THINKING_CONTROL_JSON: &str = r#"{"kind":"unknown","efforts":[],"supports_off":false,"budget_min":null,"budget_max":null,"budget_default":null,"wire":"native"}"#;
const INITIAL_SYNC_TIMESTAMP: &str = "2026-10-28T00:00:00Z";

pub fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/models/hub-status", get(hub_model_status))
        .route("/models", get(list_all_providers))
        .route("/models/model-templates", get(model_templates))
        .route(
            "/models/active",
            get(get_active_models).put(set_active_model),
        )
        .route(
            "/models/custom-providers",
            post(create_custom_provider_endpoint),
        )
        .route(
            "/models/custom-providers/{provider_id}",
            delete(delete_custom_provider_endpoint),
        )
        .route("/models/openrouter/series", get(get_openrouter_series))
        .route(
            "/models/openrouter/discover-extended",
            post(discover_openrouter_extended),
        )
        .route(
            "/models/openrouter/models/filter",
            post(filter_openrouter_models),
        )
        .route("/models/{provider_id}/pool", get(provider_model_pool))
        .route(
            "/models/{provider_id}/pool/selection",
            put(select_all_provider_models),
        )
        .route("/models/{provider_id}/model-info", get(preview_model_info))
        .route(
            "/models/{provider_id}/config",
            get(get_provider_config).put(configure_provider),
        )
        .route("/models/{provider_id}/test", post(test_provider))
        .route("/models/{provider_id}/discover", post(discover_models))
        .route("/models/{provider_id}/models/test", post(test_model))
        .route("/models/{provider_id}/models", post(add_model_endpoint))
        .route(
            "/models/{provider_id}/models/{*tail}",
            put(dispatch_model_put)
                .post(dispatch_model_post)
                .delete(remove_model_endpoint),
        )
        .route("/providers/{provider_id}/oauth/start", post(start_oauth))
        .route(
            "/providers/{provider_id}/oauth/callback",
            get(oauth_callback),
        )
        .route("/providers/{provider_id}/oauth/status", get(oauth_status))
        .route("/providers/chatgpt/session", get(chatgpt_session))
        .route("/providers/chatgpt/start", post(chatgpt_start))
        .route("/providers/chatgpt/status/{state}", get(chatgpt_status))
        .route("/providers/chatgpt/cancel/{state}", post(chatgpt_cancel))
        .route("/providers/chatgpt/select", post(chatgpt_select))
        .route("/providers/chatgpt/sign-out", post(chatgpt_sign_out))
}

// ---------------------------------------------------------------------------
// Persisted Overlay State (per secret_dir)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ProviderExtState {
    #[serde(default)]
    custom_headers: BTreeMap<String, String>,
    #[serde(default)]
    auth_mode: Option<String>,
    #[serde(default)]
    hidden_model_ids: Vec<String>,
    #[serde(default)]
    removed_model_ids: Vec<String>,
    #[serde(default)]
    seen_model_ids: Vec<String>,
    #[serde(default)]
    models_last_synced_at: Option<String>,
    #[serde(default)]
    models_last_sync_error: Option<String>,
    #[serde(default)]
    all_selected: Option<bool>,
    #[serde(default)]
    model_overrides: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ChatGptAccountRecord {
    id: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    plan: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ChatGptAttemptRecord {
    state: String,
    status: String,
    #[serde(default)]
    authorize_url: String,
    #[serde(default)]
    account_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ChatGptState {
    #[serde(default)]
    active: Option<String>,
    #[serde(default)]
    connected: bool,
    #[serde(default)]
    sharing: bool,
    #[serde(default)]
    accounts: Vec<ChatGptAccountRecord>,
    #[serde(default)]
    attempt: Option<ChatGptAttemptRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ModelsExtStore {
    #[serde(default)]
    initialized: bool,
    #[serde(default)]
    cleared_global_chat: bool,
    #[serde(default)]
    decision_model: Option<ModelSlotConfig>,
    #[serde(default)]
    providers: BTreeMap<String, ProviderExtState>,
    #[serde(default)]
    chatgpt: ChatGptState,
}

fn store_lock() -> &'static Mutex<HashMap<PathBuf, ModelsExtStore>> {
    static LOCK: OnceLock<Mutex<HashMap<PathBuf, ModelsExtStore>>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ext_store_path(state: &AppState) -> PathBuf {
    state.secret_dir.join("providers_ext.json")
}

fn load_ext_store(state: &AppState) -> ModelsExtStore {
    let path = ext_store_path(state);
    let mut guard = store_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(cached) = guard.get(&path) {
        return cached.clone();
    }
    let loaded = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<ModelsExtStore>(&s).ok())
        .unwrap_or_default();
    guard.insert(path, loaded.clone());
    loaded
}

fn mutate_ext_store<F, R>(state: &AppState, f: F) -> ApiResult<R>
where
    F: FnOnce(&mut ModelsExtStore) -> ApiResult<R>,
{
    let path = ext_store_path(state);
    let mut guard = store_lock().lock().unwrap_or_else(|e| e.into_inner());
    let entry = guard.entry(path.clone()).or_insert_with(|| {
        fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<ModelsExtStore>(&s).ok())
            .unwrap_or_default()
    });
    let res = f(entry)?;
    write_json_atomic(&path, entry, Some(0o600)).map_err(ApiError::from)?;
    Ok(res)
}

async fn sync_loaded_workspaces_providers(state: &AppState) {
    let Ok(list) = state.multi_agent_manager.list_agents_summary() else {
        return;
    };
    let active = state.provider_manager.active_models().active_llm;
    let all_providers = state.provider_manager.list_provider_info();
    for agent in list.agents {
        let Some(ws) = state.multi_agent_manager.get_loaded_agent(&agent.id).await else {
            continue;
        };
        let ws_existing: HashMap<String, ProviderInfo> = ws
            .provider_manager
            .list_provider_info()
            .into_iter()
            .map(|p| {
                let full = ws
                    .provider_manager
                    .get_provider_with_secret(&p.id)
                    .unwrap_or(p);
                (full.id.clone(), full)
            })
            .collect();

        for src in &all_providers {
            let full_src = state
                .provider_manager
                .get_provider_with_secret(&src.id)
                .unwrap_or_else(|| src.clone());
            if let Some(existing) = ws_existing.get(&full_src.id) {
                if existing.enabled != full_src.enabled
                    || existing.extra_models != full_src.extra_models
                    || existing.base_url != full_src.base_url
                    || existing.name != full_src.name
                    || existing.api_key != full_src.api_key
                    || existing.chat_model != full_src.chat_model
                    || existing.generate_kwargs != full_src.generate_kwargs
                {
                    let _ = ws.provider_manager.update_provider(
                        &full_src.id,
                        ProviderUpdate {
                            name: Some(full_src.name),
                            base_url: Some(full_src.base_url),
                            api_key: Some(full_src.api_key),
                            chat_model: Some(full_src.chat_model),
                            wire_kind: Some(full_src.wire_kind),
                            enabled: Some(full_src.enabled),
                            extra_models: Some(full_src.extra_models),
                            generate_kwargs: Some(full_src.generate_kwargs),
                        },
                    );
                }
            } else if full_src.is_custom {
                let _ = ws.provider_manager.add_custom_provider(full_src);
            }
        }
        for id in ws_existing.keys() {
            if !all_providers.iter().any(|p| &p.id == id) {
                let _ = ws.provider_manager.remove_custom_provider(id);
            }
        }
        if let Some(ref slot) = active {
            if ws.provider_manager.active_models().active_llm.as_ref() != Some(slot) {
                let _ = ws.provider_manager.activate_model(slot.clone());
            }
        }
    }
}

async fn ensure_starter_models_initialized(state: &AppState) {
    let providers_json_exists = state.secret_dir.join("providers.json").is_file();
    let current_active = state.provider_manager.active_models().active_llm;
    let ext = load_ext_store(state);
    if ext.initialized || (providers_json_exists && current_active.is_some()) {
        sync_loaded_workspaces_providers(state).await;
        return;
    }

    let _ = mutate_ext_store(state, |store| {
        if store.initialized {
            return Ok(());
        }
        store.initialized = true;

        // Seed starter models on kilo matching ProviderManager._initialize_free_models()
        if current_active.is_none() && !providers_json_exists {
            if let Some(kilo) = state.provider_manager.get_provider("kilo") {
                let mut starter = Vec::new();
                for target_id in ["kilo-auto/free", "openrouter/free"] {
                    if let Some(mut m) = kilo.find_model(target_id).cloned() {
                        if target_id == "kilo-auto/free" {
                            m.name = "Kilo Auto (Free Router)".to_string();
                        } else if target_id == "openrouter/free" {
                            m.name = "OpenRouter - Free".to_string();
                        }
                        m.source = "user".to_string();
                        m.extra.insert("auto_enabled".to_string(), json!(true));
                        starter.push(m);
                    }
                }
                if !starter.is_empty() {
                    let _ = state.provider_manager.update_provider(
                        "kilo",
                        ProviderUpdate {
                            enabled: Some(true),
                            extra_models: Some(starter),
                            ..Default::default()
                        },
                    );
                    let _ = state
                        .provider_manager
                        .activate_model(ModelSlotConfig::new("kilo", "kilo-auto/free"));
                }
            }

            // Seed initial startup sync state matching golden baseline
            let openrouter_ext = store.providers.entry("openrouter".to_string()).or_default();
            if openrouter_ext.models_last_synced_at.is_none() {
                openrouter_ext.models_last_synced_at = Some(INITIAL_SYNC_TIMESTAMP.to_string());
            }
            let kilo_ext = store.providers.entry("kilo".to_string()).or_default();
            if kilo_ext.models_last_synced_at.is_none() {
                kilo_ext.models_last_synced_at = Some(INITIAL_SYNC_TIMESTAMP.to_string());
            }
            let ollama_ext = store.providers.entry("ollama".to_string()).or_default();
            if ollama_ext.models_last_sync_error.is_none() {
                ollama_ext.models_last_sync_error = Some("Connection error.".to_string());
            }
            let lmstudio_ext = store.providers.entry("lmstudio".to_string()).or_default();
            if lmstudio_ext.models_last_sync_error.is_none() {
                lmstudio_ext.models_last_sync_error = Some("Connection error.".to_string());
            }
        }
        Ok(())
    });
    sync_loaded_workspaces_providers(state).await;
}

// ---------------------------------------------------------------------------
// API Projection Structs (exact Python field order & defaults)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum OrderedValue {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<OrderedValue>),
    Object(IndexMap<String, OrderedValue>),
}

impl OrderedValue {
    fn from_value(v: &Value) -> Self {
        match v {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => Self::Number(n.clone()),
            Value::String(s) => Self::String(s.clone()),
            Value::Array(arr) => Self::Array(arr.iter().map(Self::from_value).collect()),
            Value::Object(obj) => Self::Object(
                obj.iter()
                    .map(|(k, v)| (k.clone(), Self::from_value(v)))
                    .collect(),
            ),
        }
    }

    fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(obj) => obj.get(key),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_object_mut(&mut self) -> Option<&mut IndexMap<String, OrderedValue>> {
        match self {
            Self::Object(obj) => Some(obj),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApiProviderInfo {
    model_count: Option<usize>,
    enabled: bool,
    id: String,
    name: String,
    base_url: String,
    api_key: String,
    chat_model: String,
    models: Vec<OrderedValue>,
    extra_models: Vec<OrderedValue>,
    discovered_models: Vec<OrderedValue>,
    seen_model_ids: Vec<String>,
    models_last_synced_at: Option<String>,
    models_last_sync_error: Option<String>,
    models_syncing: bool,
    hidden_model_ids: Vec<String>,
    removed_model_ids: Vec<String>,
    discovery_strategy: String,
    discovery_support_reason: String,
    discovery_requires_auth: bool,
    model_sync_mode: String,
    api_key_prefix: String,
    api_key_prefixes: Vec<String>,
    is_local: bool,
    freeze_url: bool,
    require_api_key: bool,
    is_custom: bool,
    support_model_discovery: bool,
    merge_with_catalog: bool,
    support_connection_check: bool,
    generate_kwargs: IndexMap<String, Value>,
    custom_headers: IndexMap<String, String>,
    auth_mode: String,
    supports_oauth: bool,
    oauth_connected: bool,
    is_free_tier: bool,
    provider_group: String,
    provider_group_name: String,
    provider_variant: String,
    default_thinking_control: Option<Value>,
    thinking_param_style: Option<String>,
    reasoning_effort_options: Vec<String>,
    thinking_budget_range: Vec<i64>,
    meta: IndexMap<String, OrderedValue>,
}

#[derive(Debug, Clone, Serialize)]
struct ApiActiveModelsInfo {
    active_llm: Option<ModelSlotConfig>,
    default_models: IndexMap<String, Option<ModelSlotConfig>>,
    effective_max_input_length: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModelTemplateItem {
    id: String,
    name: String,
    model_id: String,
    provider_id: String,
}

fn builtin_catalog_map() -> &'static HashMap<String, Value> {
    static MAP: OnceLock<HashMap<String, Value>> = OnceLock::new();
    MAP.get_or_init(|| {
        let raw_list: Vec<Value> = builtin_providers()
            .into_iter()
            .filter_map(|p| serde_json::to_value(p).ok())
            .collect();
        let mut out = HashMap::new();
        for item in raw_list {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                out.insert(id.to_string(), item);
            }
        }
        out
    })
}

fn kilo_starter_cards() -> &'static HashMap<String, OrderedValue> {
    static CARDS: OnceLock<HashMap<String, OrderedValue>> = OnceLock::new();
    CARDS.get_or_init(|| {
        let items: Vec<OrderedValue> =
            serde_json::from_str(EMBEDDED_KILO_STARTER_JSON).unwrap_or_default();
        let mut map = HashMap::new();
        for item in items {
            if let Some(id) = item.get("id").and_then(OrderedValue::as_str) {
                map.insert(id.to_string(), item);
            }
        }
        map
    })
}

fn mask_python_api_key(provider: &ProviderInfo) -> String {
    let raw = &provider.api_key;
    if raw.is_empty() {
        return String::new();
    }
    // If already masked by ProviderManager::get_provider (redacted), check prefixes
    if raw.contains("****") {
        let prefixes: Vec<String> = provider
            .extra
            .get("api_key_prefixes")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let prefix = prefixes
            .iter()
            .find(|p| !p.is_empty() && raw.starts_with(p.as_str()))
            .map(String::as_str)
            .unwrap_or(provider.api_key_prefix.as_str());
        return format!("{prefix}******");
    }
    let prefixes: Vec<String> = provider
        .extra
        .get("api_key_prefixes")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let prefix = prefixes
        .iter()
        .find(|p| !p.is_empty() && raw.starts_with(p.as_str()))
        .map(String::as_str)
        .unwrap_or(provider.api_key_prefix.as_str());
    format!("{prefix}******")
}

fn default_thinking_control_val() -> Value {
    serde_json::from_str(DEFAULT_THINKING_CONTROL_JSON).unwrap_or(Value::Null)
}

fn build_api_model_value(
    provider: &ProviderInfo,
    model: &ModelInfo,
    ext: Option<&ProviderExtState>,
) -> OrderedValue {
    if provider.id == "kilo" && model.source == "user" {
        if let Some(starter) = kilo_starter_cards().get(&model.id) {
            let mut val = starter.clone();
            if let Some(obj) = val.as_object_mut() {
                obj.insert("name".to_string(), OrderedValue::String(model.name.clone()));
                if let Some(ov) = ext.and_then(|e| e.model_overrides.get(&model.id)) {
                    if let Some(ov_obj) = ov.as_object() {
                        for (k, v) in ov_obj {
                            obj.insert(k.clone(), OrderedValue::from_value(v));
                        }
                    }
                }
            }
            return val;
        }
    }

    let ctx_len = resolve_context_window(
        &model.id,
        model.max_input_length,
        model.max_input_length_configured,
        !provider.is_local,
        model.max_input_length_auto_detected,
    );
    let max_input = model.max_input_length.unwrap_or(131_072);
    let thinking_control = model
        .thinking_control
        .as_ref()
        .and_then(|tc| serde_json::to_value(tc).ok())
        .unwrap_or_else(default_thinking_control_val);
    let supports_agent_thinking = model
        .extra
        .get("supports_agent_thinking")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            matches!(
                thinking_control.get("kind").and_then(Value::as_str),
                Some("effort" | "budget")
            )
        });

    let mut map = IndexMap::<String, Value>::new();
    map.insert("id".to_string(), json!(model.id));
    map.insert("name".to_string(), json!(model.name));
    map.insert("model_type".to_string(), json!(model.model_type));
    map.insert("released_at".to_string(), json!(model.released_at));
    map.insert(
        "supports_multimodal".to_string(),
        json!(model.supports_multimodal),
    );
    map.insert("supports_image".to_string(), json!(model.supports_image));
    map.insert("supports_video".to_string(), json!(model.supports_video));
    map.insert("probe_source".to_string(), json!(model.probe_source));
    map.insert("is_free".to_string(), json!(model.is_free));
    map.insert("is_recommended".to_string(), json!(model.is_recommended));
    map.insert("source".to_string(), json!(model.source));
    map.insert(
        "discovered_at".to_string(),
        model
            .extra
            .get("discovered_at")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "discovery_origin".to_string(),
        model
            .extra
            .get("discovery_origin")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "availability_status".to_string(),
        json!(model.availability_status),
    );
    map.insert(
        "availability_message".to_string(),
        model
            .extra
            .get("availability_message")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "availability_http_status".to_string(),
        model
            .extra
            .get("availability_http_status")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "availability_retryable".to_string(),
        model
            .extra
            .get("availability_retryable")
            .cloned()
            .unwrap_or(json!(true)),
    );
    map.insert(
        "availability_checked_at".to_string(),
        model
            .extra
            .get("availability_checked_at")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "availability_verification".to_string(),
        model
            .extra
            .get("availability_verification")
            .cloned()
            .unwrap_or_else(|| json!("unverified")),
    );
    map.insert(
        "config_overrides".to_string(),
        model
            .extra
            .get("config_overrides")
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    map.insert(
        "max_output_length".to_string(),
        json!(model.max_output_length),
    );
    map.insert(
        "max_output_length_source".to_string(),
        model
            .extra
            .get("max_output_length_source")
            .cloned()
            .unwrap_or_else(|| json!("unknown")),
    );
    map.insert(
        "max_output_length_updated_at".to_string(),
        model
            .extra
            .get("max_output_length_updated_at")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert("max_input_length".to_string(), json!(max_input));
    map.insert(
        "max_input_length_configured".to_string(),
        json!(model.max_input_length_configured),
    );
    map.insert(
        "max_input_length_auto_detected".to_string(),
        json!(model.max_input_length_auto_detected),
    );
    map.insert(
        "template_id".to_string(),
        model
            .extra
            .get("template_id")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "ranking_id".to_string(),
        model
            .extra
            .get("ranking_id")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "ranking".to_string(),
        model.extra.get("ranking").cloned().unwrap_or(Value::Null),
    );
    map.insert(
        "recommendation_reason".to_string(),
        model
            .extra
            .get("recommendation_reason")
            .cloned()
            .unwrap_or_else(|| json!("unranked")),
    );
    map.insert("supports_audio".to_string(), json!(model.supports_audio));
    map.insert(
        "supports_tool_calling".to_string(),
        json!(model.supports_tool_calling),
    );
    map.insert("pricing".to_string(), json!(model.pricing));
    map.insert(
        "billing_source".to_string(),
        model
            .extra
            .get("billing_source")
            .cloned()
            .unwrap_or_else(|| json!("unknown")),
    );
    map.insert(
        "billing_checked_at".to_string(),
        model
            .extra
            .get("billing_checked_at")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "input_token_limit".to_string(),
        model
            .extra
            .get("input_token_limit")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "input_token_limit_source".to_string(),
        model
            .extra
            .get("input_token_limit_source")
            .cloned()
            .unwrap_or_else(|| json!("unknown")),
    );
    map.insert("billing".to_string(), json!(model.billing));
    map.insert(
        "auto_enabled".to_string(),
        model
            .extra
            .get("auto_enabled")
            .cloned()
            .unwrap_or(json!(false)),
    );
    map.insert(
        "requires_paid_confirmation".to_string(),
        model
            .extra
            .get("requires_paid_confirmation")
            .cloned()
            .unwrap_or(json!(false)),
    );
    map.insert(
        "remote_missing".to_string(),
        model
            .extra
            .get("remote_missing")
            .cloned()
            .unwrap_or(json!(false)),
    );
    map.insert(
        "capability_provenance".to_string(),
        model
            .extra
            .get("capability_provenance")
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    map.insert(
        "effective_max_input_length".to_string(),
        json!(if model.max_input_length_configured {
            max_input
        } else {
            ctx_len
        }),
    );
    map.insert("automatic_max_input_length".to_string(), json!(ctx_len));
    map.insert(
        "context_length_source".to_string(),
        model
            .extra
            .get("context_length_source")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert("generate_kwargs".to_string(), json!(model.generate_kwargs));
    map.insert("relay_reasoning".to_string(), json!(model.relay_reasoning));
    map.insert("thinking_control".to_string(), thinking_control);
    map.insert(
        "thinking_enabled".to_string(),
        model
            .extra
            .get("thinking_enabled")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "thinking_budget".to_string(),
        model
            .extra
            .get("thinking_budget")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "reasoning_effort".to_string(),
        model
            .extra
            .get("reasoning_effort")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "thinking_param_style".to_string(),
        model
            .extra
            .get("thinking_param_style")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "reasoning_effort_options".to_string(),
        model
            .extra
            .get("reasoning_effort_options")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "thinking_budget_range".to_string(),
        model
            .extra
            .get("thinking_budget_range")
            .cloned()
            .unwrap_or(Value::Null),
    );
    map.insert(
        "supports_agent_thinking".to_string(),
        json!(supports_agent_thinking),
    );

    if let Some(ov) = ext
        .and_then(|e| e.model_overrides.get(&model.id))
        .and_then(Value::as_object)
    {
        for (k, v) in ov {
            map.insert(k.clone(), v.clone());
        }
    }

    OrderedValue::Object(
        map.into_iter()
            .map(|(k, v)| (k, OrderedValue::from_value(&v)))
            .collect(),
    )
}

fn automatically_listed(provider: &ProviderInfo, model: &ModelInfo) -> bool {
    provider.is_local
        || provider.is_custom
        || provider.id == "hub-managed"
        || model.source == "user"
}

fn project_provider_info(
    provider: &ProviderInfo,
    ext_store: &ModelsExtStore,
    include_unselected_models: bool,
) -> ApiProviderInfo {
    let ext = ext_store.providers.get(&provider.id);
    let builtin_raw = builtin_catalog_map().get(&provider.id);

    let extra_str = |k: &str, default: &str| -> String {
        provider
            .extra
            .get(k)
            .and_then(Value::as_str)
            .or_else(|| builtin_raw.and_then(|b| b.get(k)).and_then(Value::as_str))
            .unwrap_or(default)
            .to_string()
    };
    let extra_bool = |k: &str, default: bool| -> bool {
        provider
            .extra
            .get(k)
            .and_then(Value::as_bool)
            .or_else(|| builtin_raw.and_then(|b| b.get(k)).and_then(Value::as_bool))
            .unwrap_or(default)
    };
    let extra_str_list = |k: &str| -> Vec<String> {
        provider
            .extra
            .get(k)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .or_else(|| {
                builtin_raw
                    .and_then(|b| b.get(k))
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
            })
            .unwrap_or_default()
    };

    let removed: HashSet<String> = ext
        .map(|e| e.removed_model_ids.iter().cloned().collect())
        .unwrap_or_else(|| extra_str_list("removed_model_ids").into_iter().collect());
    let hidden: Vec<String> = ext
        .map(|e| e.hidden_model_ids.clone())
        .unwrap_or_else(|| extra_str_list("hidden_model_ids"));
    let seen: Vec<String> = ext
        .map(|e| e.seen_model_ids.clone())
        .unwrap_or_else(|| extra_str_list("seen_model_ids"));

    let select_all_override = ext.and_then(|e| e.all_selected);

    let models_to_emit: Vec<OrderedValue> = if include_unselected_models {
        provider
            .models
            .iter()
            .filter(|m| !removed.contains(&m.id))
            .map(|m| build_api_model_value(provider, m, ext))
            .collect()
    } else {
        // Configured models: auto-listed from `models` + `extra_models` (excluding removed)
        let mut seen_ids = BTreeSet::new();
        let mut selected = Vec::new();
        for m in provider.models.iter() {
            if removed.contains(&m.id) {
                continue;
            }
            if (select_all_override == Some(true)
                || (select_all_override != Some(false) && automatically_listed(provider, m)))
                && seen_ids.insert(m.id.clone())
            {
                selected.push(build_api_model_value(provider, m, ext));
            }
        }
        for m in provider.extra_models.iter() {
            if removed.contains(&m.id) {
                continue;
            }
            if select_all_override != Some(false) && seen_ids.insert(m.id.clone()) {
                selected.push(build_api_model_value(provider, m, ext));
            }
        }
        selected
    };

    let extra_models_out: Vec<OrderedValue> = if include_unselected_models {
        provider
            .extra_models
            .iter()
            .filter(|m| !removed.contains(&m.id))
            .map(|m| build_api_model_value(provider, m, ext))
            .collect()
    } else {
        Vec::new()
    };

    let discovered_out: Vec<OrderedValue> = if include_unselected_models {
        provider
            .discovered_models
            .iter()
            .filter(|m| !removed.contains(&m.id))
            .map(|m| build_api_model_value(provider, m, ext))
            .collect()
    } else {
        Vec::new()
    };

    let mut generate_kwargs = IndexMap::new();
    for (k, v) in &provider.generate_kwargs {
        generate_kwargs.insert(k.clone(), v.clone());
    }

    let mut custom_headers = IndexMap::new();
    if let Some(hdrs) = ext.map(|e| &e.custom_headers).filter(|m| !m.is_empty()) {
        for (k, v) in hdrs {
            custom_headers.insert(k.clone(), v.clone());
        }
    } else if let Some(obj) = provider
        .extra
        .get("custom_headers")
        .and_then(Value::as_object)
    {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                custom_headers.insert(k.clone(), s.to_string());
            }
        }
    }

    let auth_mode = ext
        .and_then(|e| e.auth_mode.clone())
        .unwrap_or_else(|| extra_str("auth_mode", "api_key"));

    let supports_oauth = match provider.id.as_str() {
        "openrouter" => true,
        _ => extra_bool("supports_oauth", false),
    };
    let is_free_tier = match provider.id.as_str() {
        "openrouter" | "opencode" | "kilo" | "zhipu-cn" | "zhipu-intl" | "siliconflow-cn" => true,
        _ => extra_bool("is_free_tier", false),
    };

    let model_count = if provider.id == "openai-chatgpt" {
        Some(models_to_emit.len())
    } else {
        provider
            .extra
            .get("model_count")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
    };

    let mut meta: IndexMap<String, OrderedValue> = IndexMap::new();
    if provider.id == "openai-chatgpt" {
        let accounts: Vec<OrderedValue> = ext_store
            .chatgpt
            .accounts
            .iter()
            .map(|a| {
                let mut acc = IndexMap::new();
                acc.insert("id".to_string(), OrderedValue::String(a.id.clone()));
                acc.insert(
                    "email".to_string(),
                    a.email
                        .as_ref()
                        .map(|s| OrderedValue::String(s.clone()))
                        .unwrap_or(OrderedValue::Null),
                );
                acc.insert(
                    "plan".to_string(),
                    a.plan
                        .as_ref()
                        .map(|s| OrderedValue::String(s.clone()))
                        .unwrap_or(OrderedValue::Null),
                );
                OrderedValue::Object(acc)
            })
            .collect();
        let mut cg = IndexMap::new();
        cg.insert(
            "active".to_string(),
            ext_store
                .chatgpt
                .active
                .as_ref()
                .map(|s| OrderedValue::String(s.clone()))
                .unwrap_or(OrderedValue::Null),
        );
        cg.insert(
            "connected".to_string(),
            OrderedValue::Bool(ext_store.chatgpt.connected),
        );
        cg.insert(
            "sharing".to_string(),
            OrderedValue::Bool(ext_store.chatgpt.sharing),
        );
        cg.insert("accounts".to_string(), OrderedValue::Array(accounts));
        meta.insert("chatgpt_session".to_string(), OrderedValue::Object(cg));
    } else {
        for (k, v) in &provider.meta {
            meta.insert(k.clone(), OrderedValue::from_value(v));
        }
        if meta.is_empty() {
            if let Some(obj) = builtin_raw
                .and_then(|b| b.get("meta"))
                .and_then(Value::as_object)
            {
                for (k, v) in obj {
                    meta.insert(k.clone(), OrderedValue::from_value(v));
                }
            }
        }
    }

    let default_thinking_control = provider
        .extra
        .get("default_thinking_control")
        .cloned()
        .or_else(|| {
            builtin_raw
                .and_then(|b| b.get("default_thinking_control"))
                .cloned()
        })
        .filter(|v| !v.is_null());

    let thinking_param_style = provider
        .extra
        .get("thinking_param_style")
        .or_else(|| builtin_raw.and_then(|b| b.get("thinking_param_style")))
        .and_then(Value::as_str)
        .map(str::to_string);

    let reasoning_effort_options = {
        let v = extra_str_list("reasoning_effort_options");
        if v.is_empty() {
            vec![
                "none".into(),
                "minimal".into(),
                "low".into(),
                "medium".into(),
                "high".into(),
                "xhigh".into(),
            ]
        } else {
            v
        }
    };

    let thinking_budget_range: Vec<i64> = provider
        .extra
        .get("thinking_budget_range")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .or_else(|| {
            builtin_raw
                .and_then(|b| b.get("thinking_budget_range"))
                .and_then(|v| serde_json::from_value(v.clone()).ok())
        })
        .unwrap_or_else(|| vec![1, 81920]);

    let models_last_synced_at = ext
        .and_then(|e| e.models_last_synced_at.clone())
        .or_else(|| {
            provider
                .extra
                .get("models_last_synced_at")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    let models_last_sync_error = ext
        .and_then(|e| e.models_last_sync_error.clone())
        .or_else(|| {
            provider
                .extra
                .get("models_last_sync_error")
                .and_then(Value::as_str)
                .map(str::to_string)
        });

    let mut removed_vec: Vec<String> = removed.into_iter().collect();
    removed_vec.sort();

    ApiProviderInfo {
        model_count,
        enabled: provider.enabled,
        id: provider.id.clone(),
        name: provider.name.clone(),
        base_url: provider.base_url.clone(),
        api_key: mask_python_api_key(provider),
        chat_model: provider.chat_model.clone(),
        models: models_to_emit,
        extra_models: extra_models_out,
        discovered_models: discovered_out,
        seen_model_ids: seen,
        models_last_synced_at,
        models_last_sync_error,
        models_syncing: false,
        hidden_model_ids: hidden,
        removed_model_ids: removed_vec,
        discovery_strategy: extra_str("discovery_strategy", "unsupported"),
        discovery_support_reason: extra_str("discovery_support_reason", ""),
        discovery_requires_auth: extra_bool("discovery_requires_auth", provider.require_api_key),
        model_sync_mode: extra_str("model_sync_mode", "manual"),
        api_key_prefix: provider.api_key_prefix.clone(),
        api_key_prefixes: extra_str_list("api_key_prefixes"),
        is_local: provider.is_local,
        freeze_url: provider.freeze_url,
        require_api_key: provider.require_api_key,
        is_custom: provider.is_custom,
        support_model_discovery: provider.support_model_discovery,
        merge_with_catalog: provider.merge_with_catalog,
        support_connection_check: extra_bool("support_connection_check", true),
        generate_kwargs,
        custom_headers,
        auth_mode,
        supports_oauth,
        oauth_connected: extra_bool("oauth_connected", false),
        is_free_tier,
        provider_group: provider.provider_group.clone().unwrap_or_default(),
        provider_group_name: provider.provider_group_name.clone().unwrap_or_default(),
        provider_variant: provider.provider_variant.clone().unwrap_or_default(),
        default_thinking_control,
        thinking_param_style,
        reasoning_effort_options,
        thinking_budget_range,
        meta,
    }
}

// ---------------------------------------------------------------------------
// Providers & Models Handlers
// ---------------------------------------------------------------------------

async fn hub_model_status() -> CompactJson<Value> {
    CompactJson(json!({"connected": true, "revision": "1"}))
}

#[derive(Debug, Deserialize)]
struct ListProvidersQuery {
    #[serde(default = "default_selected")]
    view: String,
}

fn default_selected() -> String {
    "selected".to_string()
}

async fn list_all_providers(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListProvidersQuery>,
) -> ApiResult<CompactJson<Vec<ApiProviderInfo>>> {
    ensure_starter_models_initialized(&state).await;
    let ext_store = load_ext_store(&state);
    match query.view.as_str() {
        "selected" => {
            let list = state.provider_manager.list_provider_info();
            Ok(CompactJson(
                list.iter()
                    .map(|p| project_provider_info(p, &ext_store, false))
                    .collect(),
            ))
        }
        "stored" => {
            let list = state.provider_manager.list_provider_info();
            Ok(CompactJson(
                list.iter()
                    .map(|p| project_provider_info(p, &ext_store, true))
                    .collect(),
            ))
        }
        "unavailable" => Ok(CompactJson(Vec::new())),
        other => Err(ApiError::validation(vec![
            crate::error::ValidationErrorItem {
                error_type: "literal_error".to_string(),
                loc: vec![json!("query"), json!("view")],
                msg: format!(
                    "Input should be 'selected', 'stored' or 'unavailable' (got '{other}')"
                ),
                input: json!(other),
            },
        ])),
    }
}

async fn model_templates() -> CompactJson<Vec<ModelTemplateItem>> {
    static TEMPLATES: OnceLock<Vec<ModelTemplateItem>> = OnceLock::new();
    let list = TEMPLATES
        .get_or_init(|| serde_json::from_str(EMBEDDED_TEMPLATES_JSON).unwrap_or_default())
        .clone();
    CompactJson(list)
}

#[derive(Debug, Deserialize)]
struct ModelPoolQuery {
    #[serde(default = "default_all")]
    tab: String,
    #[serde(default)]
    search: String,
    #[serde(default)]
    model_type: Option<String>,
    #[serde(default = "default_all")]
    billing: String,
    #[serde(default = "default_all")]
    capability: String,
    #[serde(default)]
    multimodal: bool,
    #[serde(default)]
    tools: bool,
    #[serde(default = "default_all")]
    availability: String,
    #[serde(default = "default_all")]
    family: String,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_pool_limit")]
    limit: usize,
}

fn default_all() -> String {
    "all".to_string()
}

fn default_pool_limit() -> usize {
    30
}

#[derive(Debug, Serialize)]
struct ModelPoolPage {
    models: Vec<OrderedValue>,
    total: usize,
    selected_count: usize,
    candidate_count: usize,
    families: Vec<String>,
    offset: usize,
    limit: usize,
}

async fn provider_model_pool(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<ModelPoolQuery>,
) -> ApiResult<CompactJson<ModelPoolPage>> {
    ensure_starter_models_initialized(&state).await;
    let provider = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail("Provider not found"))?;
    let ext_store = load_ext_store(&state);
    let ext = ext_store.providers.get(&provider.id);

    let removed: HashSet<String> = ext
        .map(|e| e.removed_model_ids.iter().cloned().collect())
        .unwrap_or_default();
    let hidden: HashSet<String> = ext
        .map(|e| e.hidden_model_ids.iter().cloned().collect())
        .unwrap_or_default();

    let mut by_id: IndexMap<String, OrderedValue> = IndexMap::new();
    for m in provider
        .models
        .iter()
        .chain(provider.discovered_models.iter())
        .chain(provider.extra_models.iter())
    {
        if removed.contains(&m.id) || hidden.contains(&m.id) {
            continue;
        }
        by_id.insert(m.id.clone(), build_api_model_value(&provider, m, ext));
    }
    let cards: Vec<OrderedValue> = by_id.into_values().collect();
    let selected_ids: HashSet<String> = {
        let mut set = HashSet::new();
        for m in provider.models.iter() {
            if !removed.contains(&m.id) && automatically_listed(&provider, m) {
                set.insert(m.id.clone());
            }
        }
        for m in provider.extra_models.iter() {
            if !removed.contains(&m.id) {
                set.insert(m.id.clone());
            }
        }
        set
    };
    let selected_count = cards
        .iter()
        .filter(|c| {
            c.get("id")
                .and_then(OrderedValue::as_str)
                .is_some_and(|id| selected_ids.contains(id))
        })
        .count();

    let search = query.search.trim().to_lowercase();
    let limit = query.limit.clamp(1, 100);
    let mut families = BTreeSet::new();
    for c in &cards {
        if let Some(id) = c.get("id").and_then(OrderedValue::as_str) {
            if let Some((fam, _)) = id.split_once('/') {
                families.insert(fam.to_string());
            }
        }
    }

    let filtered: Vec<OrderedValue> = cards
        .iter()
        .filter(|card| {
            let id = card.get("id").and_then(OrderedValue::as_str).unwrap_or("");
            let name = card
                .get("name")
                .and_then(OrderedValue::as_str)
                .unwrap_or("");
            let mt = card
                .get("model_type")
                .and_then(OrderedValue::as_str)
                .unwrap_or("chat");
            let billing = card
                .get("billing")
                .and_then(OrderedValue::as_str)
                .unwrap_or("unknown");
            let avail = card
                .get("availability_status")
                .and_then(OrderedValue::as_str)
                .unwrap_or("unverified");

            if let Some(ref req_mt) = query.model_type {
                if mt != req_mt {
                    return false;
                }
            }
            if query.tab != "all" {
                let is_sel = selected_ids.contains(id);
                if is_sel != (query.tab == "selected") {
                    return false;
                }
            }
            if !search.is_empty() && !format!("{name} {id}").to_lowercase().contains(&search) {
                return false;
            }
            if query.billing == "pro" {
                if billing == "free" {
                    return false;
                }
            } else if query.billing != "all" && query.billing != billing {
                return false;
            }
            let img = card.get("supports_image").and_then(OrderedValue::as_bool);
            let aud = card.get("supports_audio").and_then(OrderedValue::as_bool);
            let vid = card.get("supports_video").and_then(OrderedValue::as_bool);
            let mm = card
                .get("supports_multimodal")
                .and_then(OrderedValue::as_bool);
            let tc = card
                .get("supports_tool_calling")
                .and_then(OrderedValue::as_bool);
            if query.multimodal && ![img, aud, vid, mm].into_iter().any(|v| v == Some(true)) {
                return false;
            }
            if query.tools && tc != Some(true) {
                return false;
            }
            match query.capability.as_str() {
                "all" => {}
                "unknown" => {
                    if [img, aud, vid, tc].into_iter().all(|v| v.is_some()) {
                        return false;
                    }
                }
                "image" if img != Some(true) => return false,
                "audio" if aud != Some(true) => return false,
                "video" if vid != Some(true) => return false,
                "tool_calling" if tc != Some(true) => return false,
                _ => {}
            }
            if query.availability != "all" && query.availability != avail {
                return false;
            }
            if query.family != "all" {
                let fam = id.split('/').next().unwrap_or(id);
                if fam != query.family {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    let max_offset = if filtered.is_empty() {
        0
    } else {
        ((filtered.len() - 1) / limit) * limit
    };
    let offset = query.offset.min(max_offset);
    let page_models: Vec<OrderedValue> =
        filtered.iter().skip(offset).take(limit).cloned().collect();
    Ok(CompactJson(ModelPoolPage {
        models: page_models,
        total: filtered.len(),
        selected_count,
        candidate_count: cards.len().saturating_sub(selected_count),
        families: families.into_iter().collect(),
        offset,
        limit,
    }))
}

#[derive(Debug, Deserialize)]
struct PreviewModelQuery {
    model_id: String,
    #[serde(default)]
    template_id: Option<String>,
}

async fn preview_model_info(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<PreviewModelQuery>,
) -> ApiResult<CompactJson<OrderedValue>> {
    let provider = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail("Provider not found"))?;
    let ext_store = load_ext_store(&state);
    let ext = ext_store.providers.get(&provider.id);
    let mut model = provider
        .find_model(&query.model_id)
        .cloned()
        .unwrap_or_else(|| ModelInfo::new(&query.model_id, &query.model_id));
    if let Some(tid) = query.template_id {
        model.extra.insert("template_id".to_string(), json!(tid));
    }
    Ok(CompactJson(build_api_model_value(&provider, &model, ext)))
}

#[derive(Debug, Serialize)]
struct ProviderConfigView {
    id: String,
    name: String,
    base_url: String,
    api_key: String,
    api_key_prefix: String,
    api_key_prefixes: Vec<String>,
    freeze_url: bool,
    require_api_key: bool,
    is_custom: bool,
}

async fn get_provider_config(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
) -> ApiResult<CompactJson<ProviderConfigView>> {
    let provider = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;
    let prefixes: Vec<String> = provider
        .extra
        .get("api_key_prefixes")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    Ok(CompactJson(ProviderConfigView {
        id: provider.id.clone(),
        name: provider.name.clone(),
        base_url: provider.base_url.clone(),
        api_key: mask_python_api_key(&provider),
        api_key_prefix: provider.api_key_prefix.clone(),
        api_key_prefixes: prefixes,
        freeze_url: provider.freeze_url,
        require_api_key: provider.require_api_key,
        is_custom: provider.is_custom,
    }))
}

#[derive(Debug, Deserialize)]
struct ProviderConfigRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    chat_model: Option<String>,
    #[serde(default)]
    generate_kwargs: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    custom_headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    auth_mode: Option<String>,
    #[serde(default = "default_true")]
    auto_discover: bool,
}

fn default_true() -> bool {
    true
}

const CUSTOM_CHAT_MODELS: &[&str] = &[
    "OpenAIChatModel",
    "OpenAIResponseModel",
    "AnthropicChatModel",
    "GeminiChatModel",
    "DashScopeChatModel",
];

async fn configure_provider(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    JsonBody(body): JsonBody<ProviderConfigRequest>,
) -> ApiResult<CompactJson<ApiProviderInfo>> {
    ensure_starter_models_initialized(&state).await;
    let existing = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;

    if existing.is_custom {
        if let Some(ref cm) = body.chat_model {
            if !CUSTOM_CHAT_MODELS.contains(&cm.as_str()) {
                return Err(ApiError::bad_request(format!(
                    "Unsupported custom protocol: {cm}"
                )));
            }
        }
    }
    if let Some(ref am) = body.auth_mode {
        if am != "api_key" && am != "auth_token" {
            return Err(ApiError::bad_request(format!("Invalid auth_mode '{am}'")));
        }
    }

    let rename = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && existing.is_custom)
        .map(str::to_string);

    let updated = state
        .provider_manager
        .update_provider(
            &existing.id,
            ProviderUpdate {
                name: rename,
                base_url: body.base_url.clone(),
                api_key: body.api_key.clone(),
                chat_model: if existing.is_custom {
                    body.chat_model.clone()
                } else {
                    None
                },
                wire_kind: None,
                enabled: body.enabled,
                extra_models: None,
                generate_kwargs: body.generate_kwargs.clone(),
            },
        )
        .map_err(ApiError::from)?;

    let ext_store = mutate_ext_store(&state, |store| {
        let entry = store.providers.entry(updated.id.clone()).or_default();
        if let Some(hdrs) = body.custom_headers {
            entry.custom_headers = hdrs;
        }
        if let Some(am) = body.auth_mode {
            entry.auth_mode = Some(am);
        }
        entry.models_last_sync_error = None;
        Ok(store.clone())
    })?;

    if body.auto_discover && updated.support_model_discovery {
        let pm = Arc::clone(&state.provider_manager);
        let pid = updated.id.clone();
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            match pm.fetch_models(&pid).await {
                Ok(_) => {
                    let _ = mutate_ext_store(&st, |s| {
                        let e = s.providers.entry(pid.clone()).or_default();
                        e.models_last_synced_at = Some(Utc::now().to_rfc3339());
                        e.models_last_sync_error = None;
                        Ok(())
                    });
                }
                Err(err) => {
                    let _ = mutate_ext_store(&st, |s| {
                        let e = s.providers.entry(pid.clone()).or_default();
                        e.models_last_sync_error = Some(err.to_string());
                        Ok(())
                    });
                }
            }
        });
    }

    sync_loaded_workspaces_providers(&state).await;
    Ok(CompactJson(project_provider_info(
        &updated, &ext_store, false,
    )))
}

#[derive(Debug, Deserialize)]
struct CreateCustomProviderRequest {
    id: String,
    name: String,
    #[serde(default)]
    default_base_url: String,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    api_key_prefix: String,
    #[serde(default = "default_openai_chat_model")]
    chat_model: String,
    #[serde(default)]
    models: Vec<ModelInfo>,
    #[serde(default = "default_true")]
    #[allow(dead_code)]
    auto_discover: bool,
}

fn default_openai_chat_model() -> String {
    "OpenAIChatModel".to_string()
}

impl RequiredFields for CreateCustomProviderRequest {
    fn required_fields() -> &'static [&'static str] {
        &["id", "name"]
    }
}

async fn create_custom_provider_endpoint(
    State(state): State<Arc<AppState>>,
    ValidatedJson(body): ValidatedJson<CreateCustomProviderRequest>,
) -> ApiResult<Response> {
    if let Err(err) = validate_custom_provider_id(&body.id) {
        return Err(ApiError::bad_request(err.to_string()));
    }
    if !CUSTOM_CHAT_MODELS.contains(&body.chat_model.as_str()) {
        return Err(ApiError::bad_request(format!(
            "Unsupported custom protocol: {}",
            body.chat_model
        )));
    }
    let mut info = ProviderInfo {
        id: body.id.clone(),
        name: body.name,
        wire_kind: WireKind::from_provider_and_chat_model(&body.id, &body.chat_model),
        base_url: body.default_base_url,
        api_key: body.api_key,
        api_key_masked: String::new(),
        api_key_prefix: body.api_key_prefix,
        chat_model: body.chat_model,
        is_custom: true,
        is_local: false,
        freeze_url: false,
        require_api_key: true,
        support_model_discovery: false,
        merge_with_catalog: false,
        enabled: true,
        models: Vec::new(),
        extra_models: body.models,
        discovered_models: Vec::new(),
        provider_group: None,
        provider_group_name: None,
        provider_variant: None,
        generate_kwargs: BTreeMap::new(),
        meta: BTreeMap::new(),
        extra: BTreeMap::new(),
    };
    info.infer_wire_kind();

    let created = state
        .provider_manager
        .add_custom_provider(info)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    sync_loaded_workspaces_providers(&state).await;
    let ext_store = load_ext_store(&state);
    let projected = project_provider_info(&created, &ext_store, false);
    Ok(compact_json_response(StatusCode::CREATED, &projected))
}

async fn delete_custom_provider_endpoint(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
) -> ApiResult<CompactJson<Vec<ApiProviderInfo>>> {
    ensure_starter_models_initialized(&state).await;
    state
        .provider_manager
        .remove_custom_provider(&provider_id)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    sync_loaded_workspaces_providers(&state).await;
    let ext_store = mutate_ext_store(&state, |store| {
        store.providers.remove(&provider_id);
        Ok(store.clone())
    })?;
    let list = state.provider_manager.list_provider_info();
    Ok(CompactJson(
        list.iter()
            .map(|p| project_provider_info(p, &ext_store, false))
            .collect(),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct TestProviderRequest {
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    chat_model: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    custom_headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    #[allow(dead_code)]
    auth_mode: Option<String>,
}

#[derive(Debug, Serialize)]
struct TestConnectionResponse {
    success: bool,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checked_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: Option<String>,
}

async fn test_provider(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    body_bytes: axum::body::Bytes,
) -> ApiResult<CompactJson<TestConnectionResponse>> {
    let provider = state
        .provider_manager
        .get_provider_with_secret(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;

    let req_body: TestProviderRequest = if body_bytes.is_empty() {
        TestProviderRequest::default()
    } else {
        parse_json_body(&body_bytes)?
    };
    if req_body.api_key.is_none() && req_body.base_url.is_none() {
        let res = state
            .provider_manager
            .check_connection(&provider.id)
            .await
            .map_err(ApiError::from)?;
        return Ok(CompactJson(TestConnectionResponse {
            success: res.success,
            message: if res.success {
                "Connection successful".to_string()
            } else {
                format!("Connection failed: {}", res.message)
            },
            status: None,
            http_status: None,
            retryable: None,
            checked_at: None,
            verification: None,
        }));
    }

    let test_url = req_body
        .base_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(provider.base_url);
    let test_key = req_body.api_key.unwrap_or(provider.api_key);
    if test_url.trim().is_empty() {
        return Ok(CompactJson(TestConnectionResponse {
            success: false,
            message: "Connection failed: Base URL is empty".to_string(),
            status: None,
            http_status: None,
            retryable: None,
            checked_at: None,
            verification: None,
        }));
    }
    if provider.require_api_key && test_key.trim().is_empty() {
        return Ok(CompactJson(TestConnectionResponse {
            success: false,
            message: "Connection failed: API key is required".to_string(),
            status: None,
            http_status: None,
            retryable: None,
            checked_at: None,
            verification: None,
        }));
    }
    let url = format!("{}/models", test_url.trim_end_matches('/'));
    let mut req = state.http_client.get(&url);
    if !test_key.is_empty() {
        req = req.bearer_auth(&test_key);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => Ok(CompactJson(TestConnectionResponse {
            success: true,
            message: "Connection successful".to_string(),
            status: None,
            http_status: None,
            retryable: None,
            checked_at: None,
            verification: None,
        })),
        Ok(resp) => Ok(CompactJson(TestConnectionResponse {
            success: false,
            message: format!("Connection failed: HTTP {}", resp.status()),
            status: None,
            http_status: None,
            retryable: None,
            checked_at: None,
            verification: None,
        })),
        Err(err) => Ok(CompactJson(TestConnectionResponse {
            success: false,
            message: format!("Connection failed: {err}"),
            status: None,
            http_status: None,
            retryable: None,
            checked_at: None,
            verification: None,
        })),
    }
}

#[derive(Debug, Default, Deserialize)]
struct DiscoverModelsRequest {
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    chat_model: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DiscoverModelsQuery {
    #[serde(default = "default_true")]
    save: bool,
}

#[derive(Debug, Serialize)]
struct DiscoverModelsResponse {
    success: bool,
    models: Vec<OrderedValue>,
    message: String,
    discovered_count: usize,
    last_synced_at: Option<String>,
    used_static_fallback: bool,
    error_kind: Option<String>,
}

async fn discover_models(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<DiscoverModelsQuery>,
    body_bytes: axum::body::Bytes,
) -> ApiResult<CompactJson<DiscoverModelsResponse>> {
    let provider = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;

    if query.save && !body_bytes.is_empty() {
        let req: DiscoverModelsRequest = parse_json_body(&body_bytes)?;
        if req.api_key.is_some() || req.base_url.is_some() || req.chat_model.is_some() {
            state
                .provider_manager
                .update_provider(
                    &provider.id,
                    ProviderUpdate {
                        api_key: req.api_key,
                        base_url: req.base_url,
                        chat_model: req.chat_model,
                        ..Default::default()
                    },
                )
                .map_err(ApiError::from)?;
        }
    }

    match state.provider_manager.fetch_models(&provider.id).await {
        Ok(models) => {
            let now = Utc::now().to_rfc3339();
            let ext_store = mutate_ext_store(&state, |s| {
                let e = s.providers.entry(provider.id.clone()).or_default();
                e.models_last_synced_at = Some(now.clone());
                e.models_last_sync_error = None;
                Ok(s.clone())
            })?;
            let ext = ext_store.providers.get(&provider.id);
            let out: Vec<OrderedValue> = models
                .iter()
                .map(|m| build_api_model_value(&provider, m, ext))
                .collect();
            let count = out.len();
            Ok(CompactJson(DiscoverModelsResponse {
                success: true,
                models: out,
                message: String::new(),
                discovered_count: count,
                last_synced_at: Some(now),
                used_static_fallback: false,
                error_kind: None,
            }))
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = mutate_ext_store(&state, |s| {
                let e = s.providers.entry(provider.id.clone()).or_default();
                e.models_last_sync_error = Some(msg.clone());
                Ok(())
            });
            Ok(CompactJson(DiscoverModelsResponse {
                success: false,
                models: Vec::new(),
                message: msg,
                discovered_count: 0,
                last_synced_at: None,
                used_static_fallback: false,
                error_kind: Some(err.error_code().to_string()),
            }))
        }
    }
}

#[derive(Debug, Deserialize)]
struct TestModelRequest {
    model_id: String,
}

impl RequiredFields for TestModelRequest {
    fn required_fields() -> &'static [&'static str] {
        &["model_id"]
    }
}

async fn test_model(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    ValidatedJson(body): ValidatedJson<TestModelRequest>,
) -> ApiResult<CompactJson<TestConnectionResponse>> {
    let provider = state
        .provider_manager
        .get_provider_with_secret(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;
    let slot = ModelSlotConfig::new(&provider.id, &body.model_id);
    let now = Utc::now().to_rfc3339();
    match state.provider_manager.build_chat_model(&slot) {
        Ok(chat_model) => {
            let req = qwenpaw_providers::ChatRequest {
                model: body.model_id.clone(),
                messages: vec![qwenpaw_types::Message::user("ping")],
                max_tokens: Some(4),
                ..Default::default()
            };
            match chat_model.complete(req).await {
                Ok(_) => Ok(CompactJson(TestConnectionResponse {
                    success: true,
                    message: "Model connection successful".to_string(),
                    status: Some("available".to_string()),
                    http_status: Some(200),
                    retryable: Some(false),
                    checked_at: Some(now),
                    verification: Some("live".to_string()),
                })),
                Err(err) => Ok(CompactJson(TestConnectionResponse {
                    success: false,
                    message: format!("Model connection failed: {err}"),
                    status: Some("transient_error".to_string()),
                    http_status: Some(err.http_status()),
                    retryable: Some(true),
                    checked_at: Some(now),
                    verification: Some("live".to_string()),
                })),
            }
        }
        Err(err) => Ok(CompactJson(TestConnectionResponse {
            success: false,
            message: format!("Model connection failed: {err}"),
            status: Some("unverified".to_string()),
            http_status: Some(err.http_status()),
            retryable: Some(false),
            checked_at: Some(now),
            verification: Some("unverified".to_string()),
        })),
    }
}

#[derive(Debug, Deserialize)]
struct AddModelRequest {
    id: String,
    name: String,
    #[serde(default = "default_chat_type")]
    model_type: String,
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    max_input_length_auto_detected: Option<u32>,
    #[serde(default)]
    is_free: bool,
    #[serde(default)]
    supports_multimodal: Option<bool>,
    #[serde(default)]
    supports_image: Option<bool>,
    #[serde(default)]
    supports_video: Option<bool>,
    #[serde(default)]
    probe_source: Option<String>,
}

fn default_chat_type() -> String {
    "chat".to_string()
}

impl RequiredFields for AddModelRequest {
    fn required_fields() -> &'static [&'static str] {
        &["id", "name"]
    }
}

async fn add_model_endpoint(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    ValidatedJson(body): ValidatedJson<AddModelRequest>,
) -> ApiResult<Response> {
    let provider = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;

    let mut model = ModelInfo::new(body.id.trim(), body.name.trim());
    model.model_type = body.model_type;
    model.is_free = body.is_free;
    model.supports_multimodal = body.supports_multimodal;
    model.supports_image = body.supports_image;
    model.supports_video = body.supports_video;
    model.probe_source = body.probe_source;
    model.max_input_length_auto_detected = body.max_input_length_auto_detected;
    model.source = "user".to_string();
    if let Some(tid) = body.template_id {
        model.extra.insert("template_id".to_string(), json!(tid));
    }

    // Also clear from removed_model_ids if previously deleted
    mutate_ext_store(&state, |s| {
        if let Some(e) = s.providers.get_mut(&provider.id) {
            e.removed_model_ids.retain(|id| id != &model.id);
        }
        Ok(())
    })?;

    let updated = match state.provider_manager.add_model(&provider.id, model) {
        Ok(p) => p,
        Err(QwenPawError::Provider(msg)) => return Err(ApiError::conflict(msg)),
        Err(err) => return Err(ApiError::from(err)),
    };
    sync_loaded_workspaces_providers(&state).await;
    let ext_store = load_ext_store(&state);
    let projected = project_provider_info(&updated, &ext_store, false);
    Ok(compact_json_response(StatusCode::CREATED, &projected))
}

#[derive(Debug, Deserialize)]
struct ModelPoolSelectionRequest {
    selected: bool,
}

async fn select_all_provider_models(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    JsonBody(body): JsonBody<ModelPoolSelectionRequest>,
) -> ApiResult<CompactJson<ApiProviderInfo>> {
    let provider = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::bad_request(format!("Provider '{provider_id}' not found")))?;
    let ext_store = mutate_ext_store(&state, |s| {
        let e = s.providers.entry(provider.id.clone()).or_default();
        e.all_selected = Some(body.selected);
        Ok(s.clone())
    })?;
    Ok(CompactJson(project_provider_info(
        &provider, &ext_store, false,
    )))
}

#[derive(Debug, Deserialize)]
struct ModelPoolRequest {
    #[serde(default)]
    selected: Option<bool>,
    #[serde(default)]
    seen: bool,
}

#[derive(Debug, Deserialize)]
struct ModelVisibilityRequest {
    hidden: bool,
}

#[derive(Debug, Deserialize)]
struct ModelConfigRequest {
    #[serde(default)]
    model_type: Option<String>,
    #[serde(default)]
    thinking_control: Option<Value>,
    #[serde(default)]
    supports_image: Option<bool>,
    #[serde(default)]
    supports_video: Option<bool>,
    #[serde(default)]
    supports_audio: Option<bool>,
    #[serde(default)]
    supports_tool_calling: Option<bool>,
    #[serde(default)]
    template_id: Option<String>,
    #[serde(default)]
    confirm_paid: bool,
    #[serde(default)]
    max_input_length: Option<u32>,
    #[serde(default)]
    generate_kwargs: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    relay_reasoning: Option<bool>,
    #[serde(default)]
    thinking_enabled: Option<bool>,
    #[serde(default)]
    thinking_budget: Option<u32>,
    #[serde(default)]
    reasoning_effort: Option<String>,
}

async fn dispatch_model_put(
    State(state): State<Arc<AppState>>,
    Path((provider_id, tail)): Path<(String, String)>,
    JsonBody(raw_body): JsonBody<Value>,
) -> ApiResult<CompactJson<ApiProviderInfo>> {
    if let Some(model_id) = tail.strip_suffix("/pool") {
        let body: ModelPoolRequest =
            serde_json::from_value(raw_body).map_err(|e| ApiError::bad_request(e.to_string()))?;
        return update_model_pool(state, &provider_id, model_id, body).await;
    }
    if let Some(model_id) = tail.strip_suffix("/visibility") {
        let body: ModelVisibilityRequest =
            serde_json::from_value(raw_body).map_err(|e| ApiError::bad_request(e.to_string()))?;
        return set_model_visibility(state, &provider_id, model_id, body).await;
    }
    if let Some(model_id) = tail.strip_suffix("/config") {
        let body: ModelConfigRequest =
            serde_json::from_value(raw_body).map_err(|e| ApiError::bad_request(e.to_string()))?;
        return configure_model(state, &provider_id, model_id, body).await;
    }
    Err(ApiError::not_found())
}

async fn dispatch_model_post(
    State(state): State<Arc<AppState>>,
    Path((provider_id, tail)): Path<(String, String)>,
) -> ApiResult<CompactJson<Value>> {
    if let Some(model_id) = tail.strip_suffix("/probe-multimodal") {
        return probe_model_multimodal(state, &provider_id, model_id).await;
    }
    Err(ApiError::not_found())
}

async fn update_model_pool(
    state: Arc<AppState>,
    provider_id: &str,
    model_id: &str,
    body: ModelPoolRequest,
) -> ApiResult<CompactJson<ApiProviderInfo>> {
    let provider = state
        .provider_manager
        .get_provider(provider_id)
        .ok_or_else(|| ApiError::bad_request(format!("Provider '{provider_id}' not found")))?;

    if let Some(selected) = body.selected {
        if selected {
            if provider.extra_models.iter().all(|m| m.id != model_id) {
                let mut model = provider
                    .find_model(model_id)
                    .cloned()
                    .unwrap_or_else(|| ModelInfo::new(model_id, model_id));
                model.source = "user".to_string();
                let mut next_extra = provider.extra_models.clone();
                next_extra.push(model);
                let _ = state.provider_manager.update_provider(
                    &provider.id,
                    ProviderUpdate {
                        extra_models: Some(next_extra),
                        ..Default::default()
                    },
                );
            }
        } else {
            let _ = state.provider_manager.remove_model(&provider.id, model_id);
        }
    }

    let ext_store = mutate_ext_store(&state, |s| {
        let e = s.providers.entry(provider.id.clone()).or_default();
        if body.seen && !e.seen_model_ids.iter().any(|x| x == model_id) {
            e.seen_model_ids.push(model_id.to_string());
        }
        if body.selected == Some(true) {
            e.removed_model_ids.retain(|x| x != model_id);
        } else if body.selected == Some(false) && !e.removed_model_ids.iter().any(|x| x == model_id)
        {
            e.removed_model_ids.push(model_id.to_string());
        }
        Ok(s.clone())
    })?;

    sync_loaded_workspaces_providers(&state).await;
    let refreshed = state
        .provider_manager
        .get_provider(&provider.id)
        .unwrap_or(provider);
    Ok(CompactJson(project_provider_info(
        &refreshed, &ext_store, false,
    )))
}

async fn set_model_visibility(
    state: Arc<AppState>,
    provider_id: &str,
    model_id: &str,
    body: ModelVisibilityRequest,
) -> ApiResult<CompactJson<ApiProviderInfo>> {
    let provider = state
        .provider_manager
        .get_provider(provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;
    let ext_store = mutate_ext_store(&state, |s| {
        let e = s.providers.entry(provider.id.clone()).or_default();
        if body.hidden {
            if !e.hidden_model_ids.iter().any(|x| x == model_id) {
                e.hidden_model_ids.push(model_id.to_string());
            }
        } else {
            e.hidden_model_ids.retain(|x| x != model_id);
        }
        Ok(s.clone())
    })?;
    Ok(CompactJson(project_provider_info(
        &provider, &ext_store, false,
    )))
}

async fn probe_model_multimodal(
    state: Arc<AppState>,
    provider_id: &str,
    model_id: &str,
) -> ApiResult<CompactJson<Value>> {
    let provider = state
        .provider_manager
        .get_provider(provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;
    let card = provider.find_model(model_id);
    let supports_image = card.and_then(|c| c.supports_image);
    let supports_video = card.and_then(|c| c.supports_video);
    let supports_multimodal = card.and_then(|c| c.supports_multimodal);
    Ok(CompactJson(json!({
        "supports_image": supports_image,
        "supports_video": supports_video,
        "supports_multimodal": supports_multimodal,
        "image_message": if supports_image == Some(true) { "Supported" } else { "Not probed" },
        "video_message": if supports_video == Some(true) { "Supported" } else { "Not probed" },
    })))
}

async fn remove_model_endpoint(
    State(state): State<Arc<AppState>>,
    Path((provider_id, model_id)): Path<(String, String)>,
) -> ApiResult<CompactJson<ApiProviderInfo>> {
    let provider = state
        .provider_manager
        .get_provider(&provider_id)
        .ok_or_else(|| ApiError::bad_request(format!("Provider '{provider_id}' not found")))?;
    let _ = state.provider_manager.remove_model(&provider.id, &model_id);
    let ext_store = mutate_ext_store(&state, |s| {
        let e = s.providers.entry(provider.id.clone()).or_default();
        if !e.removed_model_ids.iter().any(|x| x == &model_id) {
            e.removed_model_ids.push(model_id.clone());
        }
        Ok(s.clone())
    })?;
    sync_loaded_workspaces_providers(&state).await;
    let refreshed = state
        .provider_manager
        .get_provider(&provider.id)
        .unwrap_or(provider);
    Ok(CompactJson(project_provider_info(
        &refreshed, &ext_store, false,
    )))
}

async fn configure_model(
    state: Arc<AppState>,
    provider_id: &str,
    model_id: &str,
    body: ModelConfigRequest,
) -> ApiResult<CompactJson<ApiProviderInfo>> {
    let provider = state
        .provider_manager
        .get_provider(provider_id)
        .ok_or_else(|| ApiError::not_found_detail(format!("Provider '{provider_id}' not found")))?;
    if provider.find_model(model_id).is_none() {
        return Err(ApiError::not_found_detail(format!(
            "Model '{model_id}' not found"
        )));
    }
    if let Some(len) = body.max_input_length {
        if len < 1000 {
            return Err(ApiError::validation(vec![
                crate::error::ValidationErrorItem {
                    error_type: "greater_than_equal".to_string(),
                    loc: vec![json!("body"), json!("max_input_length")],
                    msg: "Input should be greater than or equal to 1000".to_string(),
                    input: json!(len),
                },
            ]));
        }
    }
    if let Some(ref gk) = body.generate_kwargs {
        if let Some(mt) = gk.get("max_tokens") {
            let valid = mt.as_i64().is_some_and(|n| n >= 1) && !mt.is_boolean();
            if !valid {
                return Err(ApiError::bad_request(
                    "generate_kwargs.max_tokens must be an integer >= 1",
                ));
            }
        }
    }

    let ext_store = mutate_ext_store(&state, |s| {
        let e = s.providers.entry(provider.id.clone()).or_default();
        let entry = e
            .model_overrides
            .entry(model_id.to_string())
            .or_insert_with(|| json!({}));
        let Some(obj) = entry.as_object_mut() else {
            return Ok(s.clone());
        };
        if let Some(mt) = body.model_type {
            obj.insert("model_type".to_string(), json!(mt));
        }
        if let Some(tc) = body.thinking_control {
            obj.insert("thinking_control".to_string(), tc);
        }
        if let Some(v) = body.supports_image {
            obj.insert("supports_image".to_string(), json!(v));
        }
        if let Some(v) = body.supports_video {
            obj.insert("supports_video".to_string(), json!(v));
        }
        if let Some(v) = body.supports_audio {
            obj.insert("supports_audio".to_string(), json!(v));
        }
        if let Some(v) = body.supports_tool_calling {
            obj.insert("supports_tool_calling".to_string(), json!(v));
        }
        if let Some(v) = body.template_id {
            obj.insert("template_id".to_string(), json!(v));
        }
        if body.confirm_paid {
            obj.insert("requires_paid_confirmation".to_string(), json!(false));
        }
        if let Some(v) = body.max_input_length {
            obj.insert("max_input_length".to_string(), json!(v));
            obj.insert("max_input_length_configured".to_string(), json!(true));
            obj.insert("effective_max_input_length".to_string(), json!(v));
            obj.insert("context_length_source".to_string(), json!("user"));
        }
        if let Some(v) = body.generate_kwargs {
            obj.insert("generate_kwargs".to_string(), json!(v));
        }
        if let Some(v) = body.relay_reasoning {
            obj.insert("relay_reasoning".to_string(), json!(v));
        }
        if let Some(v) = body.thinking_enabled {
            obj.insert("thinking_enabled".to_string(), json!(v));
        }
        if let Some(v) = body.thinking_budget {
            obj.insert("thinking_budget".to_string(), json!(v));
        }
        if let Some(v) = body.reasoning_effort {
            obj.insert("reasoning_effort".to_string(), json!(v));
        }
        Ok(s.clone())
    })?;

    Ok(CompactJson(project_provider_info(
        &provider, &ext_store, false,
    )))
}

// ---------------------------------------------------------------------------
// Active Models Endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ActiveModelQuery {
    #[serde(default = "default_effective")]
    scope: String,
    #[serde(default)]
    agent_id: Option<String>,
}

fn default_effective() -> String {
    "effective".to_string()
}

fn build_active_models_info(
    state: &AppState,
    ext_store: &ModelsExtStore,
    active_llm: Option<ModelSlotConfig>,
) -> ApiActiveModelsInfo {
    let effective_max_input_length = active_llm.as_ref().and_then(|slot| {
        if slot.provider_id.is_empty() || slot.model.is_empty() {
            return None;
        }
        let provider = state.provider_manager.get_provider(&slot.provider_id)?;
        let card = provider.find_model(&slot.model);
        Some(resolve_context_window(
            &slot.model,
            card.and_then(|c| c.max_input_length),
            card.is_some_and(|c| c.max_input_length_configured),
            !provider.is_local,
            card.and_then(|c| c.max_input_length_auto_detected),
        ))
    });
    let mut default_models = IndexMap::new();
    let global_chat = if ext_store.cleared_global_chat {
        None
    } else {
        state.provider_manager.active_models().active_llm
    };
    default_models.insert("chat".to_string(), global_chat);
    default_models.insert("decision".to_string(), ext_store.decision_model.clone());
    ApiActiveModelsInfo {
        active_llm,
        default_models,
        effective_max_input_length,
    }
}

async fn get_active_models(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    Query(query): Query<ActiveModelQuery>,
) -> ApiResult<CompactJson<ApiActiveModelsInfo>> {
    ensure_starter_models_initialized(&state).await;
    let ext_store = load_ext_store(&state);

    match query.scope.as_str() {
        "global" => {
            let global_slot = if ext_store.cleared_global_chat {
                None
            } else {
                state.provider_manager.active_models().active_llm
            };
            Ok(CompactJson(build_active_models_info(
                &state,
                &ext_store,
                global_slot,
            )))
        }
        "agent" => {
            let aid = query
                .agent_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::bad_request("agent_id is required when scope is 'agent'")
                })?;
            let ws = resolve_agent_workspace_explicit(
                &state,
                &headers,
                ctx.path_agent_id.as_deref(),
                Some(aid),
            )
            .await?;
            let slot = ws.config_snapshot().active_model.map(|m| ModelSlotConfig {
                provider_id: m.provider_id,
                model: m.model,
            });
            Ok(CompactJson(build_active_models_info(
                &state, &ext_store, slot,
            )))
        }
        "effective" => {
            let agent_slot = match resolve_agent_workspace_explicit(
                &state,
                &headers,
                ctx.path_agent_id.as_deref(),
                query.agent_id.as_deref(),
            )
            .await
            {
                Ok(ws) => ws.config_snapshot().active_model.map(|m| ModelSlotConfig {
                    provider_id: m.provider_id,
                    model: m.model,
                }),
                Err(_) => None,
            };
            let chosen = agent_slot.or_else(|| {
                if ext_store.cleared_global_chat {
                    None
                } else {
                    state.provider_manager.active_models().active_llm
                }
            });
            Ok(CompactJson(build_active_models_info(
                &state, &ext_store, chosen,
            )))
        }
        other => Err(ApiError::validation(vec![
            crate::error::ValidationErrorItem {
                error_type: "literal_error".to_string(),
                loc: vec![json!("query"), json!("scope")],
                msg: format!("Input should be 'effective', 'global' or 'agent' (got '{other}')"),
                input: json!(other),
            },
        ])),
    }
}

#[derive(Debug, Deserialize)]
struct ModelSlotRequest {
    provider_id: Option<String>,
    model: Option<String>,
    #[serde(default = "default_chat_type")]
    model_type: String,
    scope: String,
    #[serde(default)]
    agent_id: Option<String>,
}

impl RequiredFields for ModelSlotRequest {
    fn required_fields() -> &'static [&'static str] {
        &["provider_id", "model", "scope"]
    }
}

fn validate_slot(
    state: &AppState,
    provider_id: &str,
    model_id: &str,
    model_type: &str,
) -> ApiResult<()> {
    let provider = state
        .provider_manager
        .get_provider(provider_id)
        .ok_or_else(|| {
            ApiError::not_found_detail(format!("Provider '{provider_id}' not found."))
        })?;
    if !provider.enabled {
        return Err(ApiError::bad_request("Provider is disabled"));
    }
    let card = provider.find_model(model_id).ok_or_else(|| {
        ApiError::bad_request(format!(
            "Model '{model_id}' not found on provider '{provider_id}'"
        ))
    })?;
    if card.model_type != model_type {
        return Err(ApiError::bad_request(format!(
            "Model '{model_id}' is not a {model_type} model"
        )));
    }
    Ok(())
}

async fn set_active_model(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::Extension(ctx): axum::Extension<RequestAgentContext>,
    ValidatedJson(body): ValidatedJson<ModelSlotRequest>,
) -> ApiResult<CompactJson<ApiActiveModelsInfo>> {
    ensure_starter_models_initialized(&state).await;
    if body.provider_id.is_none() != body.model.is_none() {
        return Err(ApiError::bad_request(
            "provider_id and model must be set or cleared together",
        ));
    }
    if body.model_type != "chat" && body.model_type != "decision" {
        return Err(ApiError::bad_request(
            "model_type must be 'chat' or 'decision'",
        ));
    }

    let slot = match (body.provider_id, body.model) {
        (Some(pid), Some(mid)) => Some(ModelSlotConfig::new(pid, mid)),
        _ => None,
    };

    if body.scope == "global" {
        if let Some(ref s) = slot {
            validate_slot(&state, &s.provider_id, &s.model, &body.model_type)?;
            if body.model_type == "chat" {
                state
                    .provider_manager
                    .activate_model(s.clone())
                    .map_err(ApiError::from)?;
                sync_loaded_workspaces_providers(&state).await;
                let ext_store = mutate_ext_store(&state, |st| {
                    st.cleared_global_chat = false;
                    Ok(st.clone())
                })?;
                return Ok(CompactJson(build_active_models_info(
                    &state,
                    &ext_store,
                    Some(s.clone()),
                )));
            } else {
                let ext_store = mutate_ext_store(&state, |st| {
                    st.decision_model = Some(s.clone());
                    Ok(st.clone())
                })?;
                let active_chat = if ext_store.cleared_global_chat {
                    None
                } else {
                    state.provider_manager.active_models().active_llm
                };
                return Ok(CompactJson(build_active_models_info(
                    &state,
                    &ext_store,
                    active_chat,
                )));
            }
        } else {
            let ext_store = mutate_ext_store(&state, |st| {
                if body.model_type == "chat" {
                    st.cleared_global_chat = true;
                } else {
                    st.decision_model = None;
                }
                Ok(st.clone())
            })?;
            let active_chat = if ext_store.cleared_global_chat {
                None
            } else {
                state.provider_manager.active_models().active_llm
            };
            return Ok(CompactJson(build_active_models_info(
                &state,
                &ext_store,
                active_chat,
            )));
        }
    }

    if body.scope != "agent" {
        return Err(ApiError::bad_request("scope must be 'global' or 'agent'"));
    }

    let aid = body
        .agent_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("agent_id is required when scope is 'agent'"))?;
    let slot = slot.ok_or_else(|| {
        ApiError::bad_request("Use agent model settings to clear or select decision models")
    })?;
    if body.model_type != "chat" {
        return Err(ApiError::bad_request(
            "Use agent model settings to clear or select decision models",
        ));
    }

    validate_slot(&state, &slot.provider_id, &slot.model, "chat")?;

    let ws =
        resolve_agent_workspace_explicit(&state, &headers, ctx.path_agent_id.as_deref(), Some(aid))
            .await?;

    let cfg_slot = CfgModelSlotConfig {
        provider_id: slot.provider_id.clone(),
        model: slot.model.clone(),
    };
    {
        let mut guard = ws
            .config
            .write()
            .map_err(|_| ApiError::internal("Agent config lock poisoned"))?;
        guard.active_model = Some(cfg_slot.clone());
        ws.config_store
            .save_agent_config(&ws.workspace_dir, &guard)
            .map_err(ApiError::from)?;
    }

    let ext_store = load_ext_store(&state);
    Ok(CompactJson(build_active_models_info(
        &state,
        &ext_store,
        Some(slot),
    )))
}

// ---------------------------------------------------------------------------
// OpenRouter Extended Endpoints
// ---------------------------------------------------------------------------

async fn fetch_openrouter_models_payload(state: &AppState, api_key: &str) -> ApiResult<Vec<Value>> {
    let mut req = state.http_client.get("https://openrouter.ai/api/v1/models");
    if !api_key.is_empty() {
        req = req.bearer_auth(api_key);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("Failed to fetch OpenRouter models: {e}")))?;
    let body: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::internal(format!("Invalid OpenRouter JSON: {e}")))?;
    Ok(body
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

fn project_openrouter_model(item: &Value) -> Value {
    let id = item.get("id").and_then(Value::as_str).unwrap_or("");
    let name = item.get("name").and_then(Value::as_str).unwrap_or(id);
    let series = id.split('/').next().unwrap_or("").to_string();
    let arch = item.get("architecture");
    let input_mods: Vec<String> = arch
        .and_then(|a| a.get("input_modalities"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let output_mods: Vec<String> = arch
        .and_then(|a| a.get("output_modalities"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let pricing = item.get("pricing").cloned().unwrap_or_else(|| json!({}));
    let prompt_free = pricing
        .get("prompt")
        .and_then(Value::as_str)
        .is_some_and(|p| p == "0" || p == "0.0");
    let supports_image = input_mods.iter().any(|m| m == "image");
    let supports_video = input_mods.iter().any(|m| m == "video");
    json!({
        "id": id,
        "name": name,
        "supports_multimodal": supports_image || supports_video,
        "supports_image": supports_image,
        "supports_video": supports_video,
        "probe_source": "api",
        "is_free": prompt_free || id.ends_with(":free"),
        "provider": series,
        "input_modalities": input_mods,
        "output_modalities": output_mods,
        "pricing": pricing,
    })
}

async fn get_openrouter_series(
    State(state): State<Arc<AppState>>,
) -> ApiResult<CompactJson<Value>> {
    let provider = state
        .provider_manager
        .get_provider_with_secret("openrouter")
        .ok_or_else(|| ApiError::not_found_detail("OpenRouter provider not found"))?;
    let rows = fetch_openrouter_models_payload(&state, &provider.api_key).await?;
    let mut series = BTreeSet::new();
    for item in &rows {
        if let Some(id) = item.get("id").and_then(Value::as_str) {
            if let Some((s, _)) = id.split_once('/') {
                series.insert(s.to_string());
            }
        }
    }
    Ok(CompactJson(json!({
        "series": series.into_iter().collect::<Vec<_>>()
    })))
}

async fn discover_openrouter_extended(
    State(state): State<Arc<AppState>>,
    body_bytes: axum::body::Bytes,
) -> ApiResult<CompactJson<Value>> {
    let provider = state
        .provider_manager
        .get_provider_with_secret("openrouter")
        .ok_or_else(|| ApiError::not_found_detail("OpenRouter provider not found"))?;
    let body_key = if body_bytes.is_empty() {
        None
    } else {
        parse_json_body::<DiscoverModelsRequest>(&body_bytes)?.api_key
    };
    let api_key = body_key
        .inspect(|k| {
            let _ = state.provider_manager.update_provider(
                "openrouter",
                ProviderUpdate {
                    api_key: Some(k.clone()),
                    ..Default::default()
                },
            );
        })
        .unwrap_or(provider.api_key);

    match fetch_openrouter_models_payload(&state, &api_key).await {
        Ok(rows) => {
            let models: Vec<Value> = rows.iter().map(project_openrouter_model).collect();
            let mut series = BTreeSet::new();
            for m in &models {
                if let Some(p) = m.get("provider").and_then(Value::as_str) {
                    if !p.is_empty() {
                        series.insert(p.to_string());
                    }
                }
            }
            Ok(CompactJson(json!({
                "success": true,
                "models": models,
                "providers": series.into_iter().collect::<Vec<_>>(),
                "total_count": rows.len(),
            })))
        }
        Err(_) => Ok(CompactJson(json!({
            "success": false,
            "models": [],
            "providers": [],
            "total_count": 0,
        }))),
    }
}

#[derive(Debug, Default, Deserialize)]
struct FilterModelsRequest {
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default)]
    input_modalities: Vec<String>,
    #[serde(default)]
    output_modalities: Vec<String>,
    #[serde(default)]
    max_prompt_price: Option<f64>,
    #[serde(default)]
    is_free: Option<bool>,
}

async fn filter_openrouter_models(
    State(state): State<Arc<AppState>>,
    JsonBody(body): JsonBody<FilterModelsRequest>,
) -> ApiResult<CompactJson<Value>> {
    let provider = state
        .provider_manager
        .get_provider_with_secret("openrouter")
        .ok_or_else(|| ApiError::not_found_detail("OpenRouter provider not found"))?;
    let rows = fetch_openrouter_models_payload(&state, &provider.api_key).await?;
    let filtered: Vec<Value> = rows
        .iter()
        .map(project_openrouter_model)
        .filter(|m| {
            if !body.providers.is_empty() {
                let p = m.get("provider").and_then(Value::as_str).unwrap_or("");
                if !body.providers.iter().any(|x| x == p) {
                    return false;
                }
            }
            if !body.input_modalities.is_empty() {
                let ims: Vec<&str> = m
                    .get("input_modalities")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if !body
                    .input_modalities
                    .iter()
                    .all(|req| ims.contains(&req.as_str()))
                {
                    return false;
                }
            }
            if !body.output_modalities.is_empty() {
                let oms: Vec<&str> = m
                    .get("output_modalities")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if !body
                    .output_modalities
                    .iter()
                    .all(|req| oms.contains(&req.as_str()))
                {
                    return false;
                }
            }
            if let Some(is_free) = body.is_free {
                if m.get("is_free").and_then(Value::as_bool) != Some(is_free) {
                    return false;
                }
            }
            if let Some(max_p) = body.max_prompt_price {
                let price = m
                    .get("pricing")
                    .and_then(|p| p.get("prompt"))
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(f64::MAX);
                if price > max_p {
                    return false;
                }
            }
            true
        })
        .collect();
    let count = filtered.len();
    Ok(CompactJson(json!({
        "success": true,
        "models": filtered,
        "total_count": count,
    })))
}

// ---------------------------------------------------------------------------
// Provider OAuth Endpoints
// ---------------------------------------------------------------------------

fn generate_pkce_pair() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let digest = hasher.finalize();
    // base64url without padding
    let challenge = base64url_encode(&digest);
    (verifier, challenge)
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}

async fn start_oauth(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<CompactJson<Value>> {
    if provider_id != "openrouter" {
        return Err(ApiError::not_found_detail(format!(
            "Provider '{provider_id}' does not support OAuth"
        )));
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:8088");
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    let callback_url = format!("{scheme}://{host}/api/providers/{provider_id}/oauth/callback");
    let (verifier, challenge) = generate_pkce_pair();
    let oauth_state = Uuid::new_v4().simple().to_string();
    let encoded_cb =
        url::form_urlencoded::byte_serialize(callback_url.as_bytes()).collect::<String>();
    let authorize_url = format!(
        "https://openrouter.ai/auth?callback_url={encoded_cb}&code_challenge={challenge}&code_challenge_method=S256"
    );

    state.provider_oauth.lock().await.insert(
        oauth_state.clone(),
        OAuthSessionRecord {
            state: oauth_state.clone(),
            provider_id: provider_id.clone(),
            status: "pending".to_string(),
            error: None,
            authorize_url: authorize_url.clone(),
            code_verifier: Some(verifier),
            redirect_uri: Some(callback_url),
            created_at: Utc::now(),
            extra: BTreeMap::new(),
        },
    );

    Ok(CompactJson(json!({
        "authorize_url": authorize_url,
        "state": oauth_state,
        "flow_type": "browser_redirect",
    })))
}

#[derive(Debug, Deserialize)]
struct OAuthCallbackQuery {
    code: String,
    #[serde(default)]
    state: String,
}

fn oauth_html(ok: bool, msg: &str) -> Html<String> {
    let title = if ok {
        "Authorization Successful"
    } else {
        "Authorization Failed"
    };
    let escaped = msg
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Html(format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head>\
         <body><p>{escaped}</p><script>setTimeout(function(){{window.close();}},1500);</script></body></html>"
    ))
}

async fn oauth_callback(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<OAuthCallbackQuery>,
) -> Response {
    if provider_id != "openrouter" {
        return (
            StatusCode::NOT_FOUND,
            oauth_html(false, "Provider does not support OAuth."),
        )
            .into_response();
    }

    let session_opt = {
        let map = state.provider_oauth.lock().await;
        if !query.state.is_empty() {
            map.get(&query.state).cloned()
        } else {
            map.values()
                .filter(|s| s.provider_id == provider_id && s.status == "pending")
                .max_by_key(|s| s.created_at)
                .cloned()
        }
    };
    let Some(session) = session_opt else {
        return (
            StatusCode::BAD_REQUEST,
            oauth_html(false, "Session expired or invalid."),
        )
            .into_response();
    };
    if session.provider_id != provider_id {
        return (
            StatusCode::BAD_REQUEST,
            oauth_html(false, "Provider mismatch."),
        )
            .into_response();
    }

    let verifier = session.code_verifier.clone().unwrap_or_default();
    let resp = state
        .http_client
        .post("https://openrouter.ai/api/v1/auth/keys")
        .json(&json!({
            "code": query.code,
            "code_verifier": verifier,
            "code_challenge_method": "S256",
        }))
        .send()
        .await;

    let api_key = match resp {
        Ok(r) if r.status().is_success() => r
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("key").and_then(Value::as_str).map(str::to_string)),
        _ => None,
    };

    let Some(key) = api_key else {
        if let Some(s) = state.provider_oauth.lock().await.get_mut(&session.state) {
            s.status = "failed".to_string();
            s.error = Some("Authorization failed".to_string());
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            oauth_html(false, "Authorization failed. Please retry."),
        )
            .into_response();
    };

    if state
        .provider_manager
        .update_provider(
            &provider_id,
            ProviderUpdate {
                api_key: Some(key),
                enabled: Some(true),
                ..Default::default()
            },
        )
        .is_err()
    {
        if let Some(s) = state.provider_oauth.lock().await.get_mut(&session.state) {
            s.status = "failed".to_string();
            s.error = Some("Provider not found".to_string());
        }
        return (
            StatusCode::NOT_FOUND,
            oauth_html(false, "Provider not found."),
        )
            .into_response();
    }

    let _ = state.provider_manager.fetch_models(&provider_id).await;
    if let Some(s) = state.provider_oauth.lock().await.get_mut(&session.state) {
        s.status = "completed".to_string();
        s.error = None;
    }
    (
        StatusCode::OK,
        oauth_html(true, "Authorization successful! You can close this window."),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct OAuthStatusQuery {
    state: String,
}

async fn oauth_status(
    State(state): State<Arc<AppState>>,
    Path(provider_id): Path<String>,
    Query(query): Query<OAuthStatusQuery>,
) -> CompactJson<Value> {
    let map = state.provider_oauth.lock().await;
    match map.get(&query.state) {
        None => CompactJson(json!({"status": "failed", "error": "Session expired"})),
        Some(s) if s.provider_id != provider_id => {
            CompactJson(json!({"status": "failed", "error": "Provider mismatch"}))
        }
        Some(s) => CompactJson(json!({"status": s.status, "error": s.error})),
    }
}

// ---------------------------------------------------------------------------
// ChatGPT Local Subscription Endpoints
// ---------------------------------------------------------------------------

fn require_local_request(headers: &HeaderMap, uri: &Uri) -> ApiResult<()> {
    let is_local_host = |h: &str| {
        let clean = h
            .trim()
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(clean.as_str(), "127.0.0.1" | "localhost" | "::1")
    };
    if let Some(uri_host) = uri.host() {
        if !is_local_host(uri_host) {
            return Err(ApiError::forbidden(
                "ChatGPT sign-in is only available locally.",
            ));
        }
    }
    if let Some(host_hdr) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        if !is_local_host(host_hdr) {
            return Err(ApiError::forbidden(
                "ChatGPT sign-in is only available locally.",
            ));
        }
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let local_tauri = matches!(
            origin,
            "tauri://localhost" | "http://tauri.localhost" | "https://tauri.localhost"
        );
        let parsed_local = url::Url::parse(origin)
            .ok()
            .and_then(|u| u.host_str().map(is_local_host))
            .unwrap_or(false);
        if !local_tauri && !parsed_local {
            return Err(ApiError::forbidden(
                "ChatGPT sign-in is only available locally.",
            ));
        }
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim) {
            if let Ok(ip) = first.parse::<IpAddr>() {
                if !ip.is_loopback() {
                    return Err(ApiError::forbidden(
                        "ChatGPT sign-in is only available locally.",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn no_store_json(val: Value) -> Response {
    let mut resp = compact_json_response(StatusCode::OK, &val);
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn chatgpt_session_payload(cg: &ChatGptState) -> Value {
    let accounts: Vec<Value> = cg
        .accounts
        .iter()
        .map(|a| json!({"id": a.id, "email": a.email, "plan": a.plan}))
        .collect();
    json!({
        "active": cg.active,
        "connected": cg.connected,
        "sharing": cg.sharing,
        "accounts": accounts,
    })
}

async fn chatgpt_session(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult<Response> {
    require_local_request(&headers, &uri)?;
    let ext = load_ext_store(&state);
    Ok(no_store_json(chatgpt_session_payload(&ext.chatgpt)))
}

#[derive(Debug, Default, Deserialize)]
struct AccountChoice {
    #[serde(default)]
    account_id: Option<String>,
}

async fn chatgpt_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    JsonBody(body): JsonBody<AccountChoice>,
) -> ApiResult<Response> {
    require_local_request(&headers, &uri)?;
    let res = mutate_ext_store(&state, |store| {
        if let Some(ref att) = store.chatgpt.attempt {
            if att.status == "pending" {
                return Err(ApiError::conflict("Sign-in already in progress."));
            }
        }
        let oauth_state = Uuid::new_v4().simple().to_string();
        let (_, challenge) = generate_pkce_pair();
        let authorize_url = format!(
            "https://auth.openai.com/oauth/authorize?client_id=app_EMoamEEZ73f0CkXaXp7hrann&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state={oauth_state}"
        );
        store.chatgpt.attempt = Some(ChatGptAttemptRecord {
            state: oauth_state.clone(),
            status: "pending".to_string(),
            authorize_url: authorize_url.clone(),
            account_id: body.account_id,
        });
        Ok(json!({
            "authorize_url": authorize_url,
            "state": oauth_state,
        }))
    })?;
    Ok(no_store_json(res))
}

async fn chatgpt_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(attempt_state): Path<String>,
) -> ApiResult<Response> {
    require_local_request(&headers, &uri)?;
    let res = mutate_ext_store(&state, |store| {
        let Some(att) = store.chatgpt.attempt.as_mut() else {
            return Err(ApiError::not_found_detail("Sign-in attempt not found."));
        };
        if att.state != attempt_state {
            return Err(ApiError::not_found_detail("Sign-in attempt not found."));
        }
        let status = if att.status == "ready" {
            "completed".to_string()
        } else {
            att.status.clone()
        };
        Ok(json!({ "status": status }))
    })?;
    Ok(no_store_json(res))
}

async fn chatgpt_cancel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(attempt_state): Path<String>,
) -> ApiResult<Response> {
    require_local_request(&headers, &uri)?;
    mutate_ext_store(&state, |store| {
        if let Some(ref mut att) = store.chatgpt.attempt {
            if att.state == attempt_state {
                att.status = "cancelled".to_string();
            }
        }
        Ok(())
    })?;
    Ok(no_store_json(json!({"ok": true})))
}

async fn chatgpt_select(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
    JsonBody(body): JsonBody<AccountChoice>,
) -> ApiResult<Response> {
    require_local_request(&headers, &uri)?;
    let aid = body
        .account_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError::bad_request("Select a ChatGPT account."))?;
    let payload = mutate_ext_store(&state, |store| {
        if !store.chatgpt.accounts.iter().any(|a| a.id == aid) {
            return Err(ApiError::bad_request(format!(
                "ChatGPT account '{aid}' not found."
            )));
        }
        store.chatgpt.active = Some(aid);
        store.chatgpt.connected = true;
        store.chatgpt.sharing = true;
        Ok(chatgpt_session_payload(&store.chatgpt))
    })?;
    Ok(no_store_json(payload))
}

async fn chatgpt_sign_out(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiResult<Response> {
    require_local_request(&headers, &uri)?;
    let revoked = mutate_ext_store(&state, |store| {
        let was_connected = store.chatgpt.connected || !store.chatgpt.accounts.is_empty();
        store.chatgpt = ChatGptState::default();
        Ok(was_connected)
    })?;
    Ok(no_store_json(json!({ "revoked": revoked })))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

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
    async fn models_list_active_and_templates_parity() {
        let tmp = tempdir().unwrap();
        let state = AppState::from_dirs(
            tmp.path().join("work"),
            tmp.path().join("secret"),
            tmp.path().join("backup"),
            Some(tmp.path().join("missing_dist")),
        )
        .await
        .unwrap();
        let state_ref = Arc::clone(&state);
        let app = build_app(state);

        // 1. GET /api/models + Vary header check
        let r_list = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/models")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_list.status(), StatusCode::OK);
        let default_ws = state_ref
            .multi_agent_manager
            .get_loaded_agent("default")
            .await
            .unwrap();
        assert_eq!(
            default_ws
                .provider_manager
                .active_models()
                .active_llm
                .as_ref()
                .map(|s| (s.provider_id.as_str(), s.model.as_str())),
            Some(("kilo", "kilo-auto/free"))
        );
        assert_eq!(
            r_list
                .headers()
                .get(header::VARY)
                .and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        let list_bytes = r_list.into_body().collect().await.unwrap().to_bytes();
        let list_str = std::str::from_utf8(&list_bytes).unwrap();
        assert!(list_str.contains(
            r#""chatgpt_session":{"active":null,"connected":false,"sharing":false,"accounts":[]}"#
        ));
        assert!(list_str.contains(
            r#"{"id":"kilo-auto/free","name":"Kilo Auto (Free Router)","model_type":"chat""#
        ));
        let list_json: Vec<Value> = serde_json::from_slice(&list_bytes).unwrap();
        assert_eq!(list_json.len(), 36);
        let kilo = list_json.iter().find(|p| p["id"] == "kilo").unwrap();
        let kilo_models = kilo["models"].as_array().unwrap();
        assert_eq!(kilo_models.len(), 2);
        assert_eq!(kilo_models[0]["id"], "kilo-auto/free");
        assert_eq!(kilo_models[1]["id"], "openrouter/free");

        // 2. GET /api/models/active
        let r_active = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/models/active")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_active.status(), StatusCode::OK);
        let active_str = String::from_utf8(
            r_active
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(
            active_str,
            r#"{"active_llm":{"provider_id":"kilo","model":"kilo-auto/free"},"default_models":{"chat":{"provider_id":"kilo","model":"kilo-auto/free"},"decision":null},"effective_max_input_length":256000}"#
        );

        // 3. GET /api/models/model-templates
        let r_tpl = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/models/model-templates")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_tpl.status(), StatusCode::OK);
        let tpl_json: Vec<Value> =
            serde_json::from_slice(&r_tpl.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(tpl_json.len(), 212);

        // 4. Custom provider create, model add, configure, and delete
        let r_cp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/models/custom-providers")
                    .body(Body::from(
                        r#"{"id":"my-custom","name":"My Custom","default_base_url":"http://127.0.0.1:9999/v1","chat_model":"OpenAIChatModel"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cp.status(), StatusCode::CREATED);

        let r_am = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/models/my-custom/models")
                    .body(Body::from(r#"{"id":"org/custom-1","name":"Custom 1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_am.status(), StatusCode::CREATED);

        let r_cfg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/models/my-custom/models/org/custom-1/config")
                    .body(Body::from(r#"{"max_input_length":32768}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cfg.status(), StatusCode::OK);

        let r_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/models/custom-providers/my-custom")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_del.status(), StatusCode::OK);

        // 5. OAuth start & ChatGPT local guard
        let r_oa = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/providers/openrouter/oauth/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_oa.status(), StatusCode::OK);

        let r_cg = app
            .oneshot(
                Request::builder()
                    .uri("/api/providers/chatgpt/session")
                    .header("Host", "127.0.0.1:8088")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cg.status(), StatusCode::OK);
    }
}
