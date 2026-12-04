//! Built-in 36-provider catalog, `providers.json` / snapshot persistence,
//! model discovery, connection checks, and `ChatModel` construction.
//!
//! Mirrors `src/qwenpaw/providers/{provider_catalog,provider_manager,provider_persistence}.py`.

#![forbid(unsafe_code)]

use crate::parsing::{resolve_context_window, DEFAULT_CONTEXT_WINDOW};
use crate::types::{
    ActiveModelsInfo, ChatModel, ModelConnectionResult, ModelInfo, ModelSlotConfig,
    PlaintextSecretResolver, ProviderInfo, SecretResolver, WireKind,
};
use crate::wire::anthropic::AnthropicChatClient;
use crate::wire::dashscope::DashScopeChatClient;
use crate::wire::gemini::GeminiChatClient;
use crate::wire::openai::{OpenAiChatClient, OpenAiResponsesClient};
use crate::wire::sse::build_http_client;
use qwenpaw_types::chats::is_windows_reserved_name;
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::json::write_json_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// Embedded built-in catalog of all 36 QwenPaw providers and their default model cards.
const EMBEDDED_BUILTIN_PROVIDERS_JSON: &str = include_str!("../data/builtin_providers.json");

/// Portable case-insensitive identity key for a provider ID.
pub fn provider_identity_key(provider_id: &str) -> String {
    provider_id.to_lowercase()
}

/// Validate a custom provider ID as a portable filename stem.
///
/// Mirrors `validate_custom_provider_id` in `src/qwenpaw/providers/provider.py`.
pub fn validate_custom_provider_id(provider_id: &str) -> Result<String> {
    if provider_id.is_empty() {
        return Err(QwenPawError::Validation(
            "Provider ID must be a non-empty string.".to_string(),
        ));
    }
    let bytes = provider_id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(QwenPawError::Validation(
            "Provider ID must start with an ASCII letter or digit and only contain ASCII letters, digits, dots, underscores, or hyphens."
                .to_string(),
        ));
    }
    if provider_id == "."
        || provider_id == ".."
        || provider_id.ends_with('.')
        || provider_id.ends_with(' ')
    {
        return Err(QwenPawError::Validation(
            "Provider ID cannot end with a dot or space.".to_string(),
        ));
    }
    let stem = provider_id.split('.').next().unwrap_or(provider_id);
    if is_windows_reserved_name(stem) {
        return Err(QwenPawError::Validation(format!(
            "Provider ID '{provider_id}' is reserved on Windows."
        )));
    }
    Ok(provider_id.to_string())
}

/// Load all 36 built-in QwenPaw providers from the embedded catalog.
pub fn builtin_providers() -> Vec<ProviderInfo> {
    let mut providers: Vec<ProviderInfo> =
        serde_json::from_str(EMBEDDED_BUILTIN_PROVIDERS_JSON).unwrap_or_default();
    for p in &mut providers {
        p.infer_wire_kind();
    }
    providers
}

/// Partial update payload for [`ProviderManager::update_provider`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderUpdate {
    pub name: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub chat_model: Option<String>,
    pub wire_kind: Option<WireKind>,
    pub enabled: Option<bool>,
    pub extra_models: Option<Vec<ModelInfo>>,
    pub generate_kwargs: Option<BTreeMap<String, Value>>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedProvidersState {
    #[serde(default)]
    providers: BTreeMap<String, ProviderInfo>,
    #[serde(default)]
    active_models: ActiveModelsInfo,
}

struct RegistryInner {
    builtin_order: Vec<String>,
    builtin: BTreeMap<String, ProviderInfo>,
    custom: BTreeMap<String, ProviderInfo>,
    active_models: ActiveModelsInfo,
}

impl RegistryInner {
    fn get_mut(&mut self, id: &str) -> Option<&mut ProviderInfo> {
        if let Some(p) = self.builtin.get_mut(id) {
            return Some(p);
        }
        self.custom.get_mut(id)
    }
}

/// Unified provider registry & lifecycle manager with `providers.json` persistence,
/// custom provider CRUD, live model discovery, connection checks, and `ChatModel` factory.
pub struct ProviderManager {
    storage_path: Option<PathBuf>,
    secrets: Arc<dyn SecretResolver>,
    inner: RwLock<RegistryInner>,
}

/// Alias matching Layer-1 contract (#13).
pub type ProviderRegistry = ProviderManager;

impl ProviderManager {
    /// Create an in-memory manager preloaded with all 36 built-in providers (no disk I/O).
    pub fn in_memory() -> Self {
        let builtins = builtin_providers();
        let mut builtin_order = Vec::with_capacity(builtins.len());
        let mut builtin_map = BTreeMap::new();
        for p in builtins {
            builtin_order.push(p.id.clone());
            builtin_map.insert(p.id.clone(), p);
        }
        Self {
            storage_path: None,
            secrets: Arc::new(PlaintextSecretResolver),
            inner: RwLock::new(RegistryInner {
                builtin_order,
                builtin: builtin_map,
                custom: BTreeMap::new(),
                active_models: ActiveModelsInfo::default(),
            }),
        }
    }

    /// Create a disk-backed manager persisting provider overrides & custom providers
    /// under `storage_root/providers.json` (encrypted via `secrets`, `0o600` atomic write).
    pub fn new(storage_root: impl Into<PathBuf>, secrets: Arc<dyn SecretResolver>) -> Result<Self> {
        let root = storage_root.into();
        let storage_path = if root.extension().and_then(|e| e.to_str()) == Some("json") {
            root
        } else {
            root.join("providers.json")
        };

        let mgr = Self {
            storage_path: Some(storage_path.clone()),
            secrets,
            ..Self::in_memory()
        };
        mgr.load_from_disk(&storage_path)?;
        Ok(mgr)
    }

    fn load_from_disk(&self, path: &Path) -> Result<()> {
        if !path.is_file() {
            return Ok(());
        }
        let raw = fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            return Ok(());
        }
        let persisted: PersistedProvidersState = serde_json::from_str(&raw)?;
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for (id, mut p) in persisted.providers {
            if !p.api_key.is_empty() {
                if let Ok(plain) = self.secrets.decrypt(&p.api_key) {
                    p.api_key = plain;
                }
            }
            p.infer_wire_kind();
            if let Some(existing) = guard.builtin.get_mut(&id) {
                *existing = p;
            } else {
                p.is_custom = true;
                guard.custom.insert(id, p);
            }
        }
        guard.active_models = persisted.active_models;
        Ok(())
    }

    fn persist_locked(&self, guard: &RegistryInner) -> Result<()> {
        let Some(ref path) = self.storage_path else {
            return Ok(());
        };
        let mut state = PersistedProvidersState {
            providers: BTreeMap::new(),
            active_models: guard.active_models.clone(),
        };
        for (id, p) in guard.builtin.iter().chain(guard.custom.iter()) {
            let mut copy = p.clone();
            if !copy.api_key.is_empty() {
                copy.api_key = self.secrets.encrypt(&copy.api_key)?;
            }
            copy.api_key_masked = String::new();
            state.providers.insert(id.clone(), copy);
        }
        write_json_atomic(path, &state, Some(0o600))
    }

    /// Return all built-in + custom providers with `api_key` safely masked.
    pub fn list_provider_info(&self) -> Vec<ProviderInfo> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(guard.builtin.len() + guard.custom.len());
        for id in &guard.builtin_order {
            if let Some(p) = guard.builtin.get(id) {
                out.push(p.redacted(|s| self.secrets.mask(s)));
            }
        }
        for p in guard.custom.values() {
            out.push(p.redacted(|s| self.secrets.mask(s)));
        }
        out
    }

    /// Return one provider with `api_key` masked.
    pub fn get_provider(&self, id: &str) -> Option<ProviderInfo> {
        self.get_provider_with_secret(id)
            .map(|p| p.redacted(|s| self.secrets.mask(s)))
    }

    /// Return one provider with its decrypted `api_key` for internal client construction.
    pub fn get_provider_with_secret(&self, id: &str) -> Option<ProviderInfo> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = guard.builtin.get(id) {
            return Some(p.clone());
        }
        if let Some(p) = guard.custom.get(id) {
            return Some(p.clone());
        }
        let target = provider_identity_key(id);
        guard
            .builtin
            .values()
            .chain(guard.custom.values())
            .find(|p| provider_identity_key(&p.id) == target)
            .cloned()
    }

    /// Update an existing built-in or custom provider and persist the change.
    pub fn update_provider(&self, id: &str, update: ProviderUpdate) -> Result<ProviderInfo> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let provider = guard
            .get_mut(id)
            .ok_or_else(|| QwenPawError::NotFound(format!("Provider '{id}' not found")))?;

        if let Some(name) = update.name {
            provider.name = name;
        }
        if let Some(base_url) = update.base_url {
            if !provider.freeze_url || provider.is_custom || provider.base_url.is_empty() {
                provider.base_url = base_url;
            }
        }
        if let Some(api_key) = update.api_key {
            provider.api_key = api_key;
        }
        if let Some(chat_model) = update.chat_model {
            provider.chat_model = chat_model;
            provider.infer_wire_kind();
        }
        if let Some(wire_kind) = update.wire_kind {
            provider.wire_kind = wire_kind;
            provider.chat_model = wire_kind.default_chat_model().to_string();
        }
        if let Some(enabled) = update.enabled {
            provider.enabled = enabled;
        }
        if let Some(extra_models) = update.extra_models {
            provider.extra_models = extra_models;
        }
        if let Some(kwargs) = update.generate_kwargs {
            provider.generate_kwargs = kwargs;
        }
        let redacted = provider.redacted(|s| self.secrets.mask(s));
        self.persist_locked(&guard)?;
        Ok(redacted)
    }

    /// Register a new custom provider after validating ID uniqueness and syntax.
    pub fn add_custom_provider(&self, mut info: ProviderInfo) -> Result<ProviderInfo> {
        validate_custom_provider_id(&info.id)?;
        let identity = provider_identity_key(&info.id);
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let conflict = guard
            .builtin
            .keys()
            .chain(guard.custom.keys())
            .any(|existing| provider_identity_key(existing) == identity);
        if conflict {
            return Err(QwenPawError::Validation(format!(
                "Provider '{}' already exists",
                info.id
            )));
        }
        info.is_custom = true;
        if info.chat_model.is_empty() {
            info.chat_model = info.wire_kind.default_chat_model().to_string();
        } else {
            info.infer_wire_kind();
        }
        let redacted = info.redacted(|s| self.secrets.mask(s));
        guard.custom.insert(info.id.clone(), info);
        self.persist_locked(&guard)?;
        Ok(redacted)
    }

    /// Delete a custom provider by ID (rejects deleting built-in providers).
    pub fn remove_custom_provider(&self, id: &str) -> Result<()> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if guard.builtin.contains_key(id) {
            return Err(QwenPawError::Validation(format!(
                "Cannot remove built-in provider '{id}'"
            )));
        }
        if guard.custom.remove(id).is_none() {
            return Err(QwenPawError::NotFound(format!(
                "Custom provider '{id}' not found"
            )));
        }
        self.persist_locked(&guard)?;
        Ok(())
    }

    /// Add a user model to a provider's `extra_models`.
    pub fn add_model(&self, provider_id: &str, mut model: ModelInfo) -> Result<ProviderInfo> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let provider = guard
            .get_mut(provider_id)
            .ok_or_else(|| QwenPawError::NotFound(format!("Provider '{provider_id}' not found")))?;
        if provider.find_model(&model.id).is_some() {
            return Err(QwenPawError::Provider(format!(
                "Model '{}' already exists in provider '{provider_id}'",
                model.id
            )));
        }
        model.source = "user".to_string();
        provider.extra_models.push(model);
        let redacted = provider.redacted(|s| self.secrets.mask(s));
        self.persist_locked(&guard)?;
        Ok(redacted)
    }

    /// Remove a user-added model from a provider's `extra_models`.
    pub fn remove_model(&self, provider_id: &str, model_id: &str) -> Result<ProviderInfo> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let provider = guard
            .get_mut(provider_id)
            .ok_or_else(|| QwenPawError::NotFound(format!("Provider '{provider_id}' not found")))?;
        let before = provider.extra_models.len();
        provider.extra_models.retain(|m| m.id != model_id);
        if provider.extra_models.len() == before {
            return Err(QwenPawError::ModelNotFound(format!(
                "Model '{model_id}' not found in custom models for '{provider_id}'"
            )));
        }
        let redacted = provider.redacted(|s| self.secrets.mask(s));
        self.persist_locked(&guard)?;
        Ok(redacted)
    }

    /// Activate a `(provider_id, model)` slot as the active LLM and persist.
    pub fn activate_model(&self, slot: ModelSlotConfig) -> Result<ActiveModelsInfo> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let provider = guard
            .builtin
            .get(&slot.provider_id)
            .or_else(|| guard.custom.get(&slot.provider_id))
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("Provider '{}' not found", slot.provider_id))
            })?;
        let ctx_window = effective_context_window(provider, &slot.model);
        guard.active_models.active_llm = Some(slot.clone());
        guard
            .active_models
            .default_models
            .insert("chat".to_string(), Some(slot));
        guard.active_models.effective_max_input_length = Some(ctx_window);
        let snapshot = guard.active_models.clone();
        self.persist_locked(&guard)?;
        Ok(snapshot)
    }

    /// Return the currently configured [`ActiveModelsInfo`].
    pub fn active_models(&self) -> ActiveModelsInfo {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .active_models
            .clone()
    }

    /// Fetch available models from the provider's live discovery endpoint.
    pub async fn fetch_models(&self, provider_id: &str) -> Result<Vec<ModelInfo>> {
        let provider = self
            .get_provider_with_secret(provider_id)
            .ok_or_else(|| QwenPawError::NotFound(format!("Provider '{provider_id}' not found")))?;
        if provider.base_url.trim().is_empty() {
            return Err(QwenPawError::Config(format!(
                "Provider '{provider_id}' has no base_url configured"
            )));
        }
        let models = discover_models_http(&provider).await?;
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = guard.get_mut(&provider.id) {
            p.discovered_models = models.clone();
            let _ = self.persist_locked(&guard);
        }
        Ok(models)
    }

    /// Probe live provider reachability and authentication.
    pub async fn check_connection(&self, provider_id: &str) -> Result<ModelConnectionResult> {
        let provider = self
            .get_provider_with_secret(provider_id)
            .ok_or_else(|| QwenPawError::NotFound(format!("Provider '{provider_id}' not found")))?;
        if provider.base_url.trim().is_empty() {
            return Ok(ModelConnectionResult::fail(
                "Base URL is empty",
                None,
                None,
                Some("config".to_string()),
            ));
        }
        if provider.require_api_key && provider.api_key.trim().is_empty() {
            return Ok(ModelConnectionResult::fail(
                "API key is required",
                None,
                Some(401),
                Some("authentication".to_string()),
            ));
        }
        let started = Instant::now();
        match discover_models_http(&provider).await {
            Ok(models) => Ok(ModelConnectionResult::ok(
                "Connection succeeded",
                started.elapsed().as_millis() as u64,
                Some(models.len()),
            )),
            Err(err) => Ok(ModelConnectionResult::fail(
                err.to_string(),
                Some(started.elapsed().as_millis() as u64),
                Some(err.http_status()),
                Some(err.error_code().to_string()),
            )),
        }
    }

    /// Build a ready-to-call [`ChatModel`] for `slot` according to the provider's [`WireKind`].
    pub fn build_chat_model(&self, slot: &ModelSlotConfig) -> Result<Arc<dyn ChatModel>> {
        if !slot.is_configured() {
            return Err(QwenPawError::Config(
                "Model slot requires both provider_id and model".to_string(),
            ));
        }
        let provider = self
            .get_provider_with_secret(&slot.provider_id)
            .ok_or_else(|| {
                QwenPawError::NotFound(format!("Provider '{}' not found", slot.provider_id))
            })?;
        if provider.base_url.trim().is_empty() {
            return Err(QwenPawError::Config(format!(
                "Provider '{}' has no base_url configured",
                provider.id
            )));
        }

        let context_window = effective_context_window(&provider, &slot.model);
        let mut merged_kwargs: Map<String, Value> = provider
            .generate_kwargs
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Some(card) = provider.find_model(&slot.model) {
            for (k, v) in &card.generate_kwargs {
                if !v.is_null() {
                    merged_kwargs.insert(k.clone(), v.clone());
                }
            }
        }

        let model: Arc<dyn ChatModel> = match provider.wire_kind {
            WireKind::Anthropic => Arc::new(AnthropicChatClient::new(
                &provider.id,
                &slot.model,
                &provider.base_url,
                &provider.api_key,
                context_window,
            )?),
            WireKind::Gemini => Arc::new(GeminiChatClient::new(
                &provider.id,
                &slot.model,
                &provider.base_url,
                &provider.api_key,
                context_window,
            )?),
            WireKind::DashScope => Arc::new(DashScopeChatClient::new(
                &provider.id,
                &slot.model,
                &provider.base_url,
                &provider.api_key,
                context_window,
            )?),
            WireKind::OpenAiResponses => Arc::new(OpenAiResponsesClient::new(
                &provider.id,
                &slot.model,
                &provider.base_url,
                &provider.api_key,
                context_window,
            )?),
            WireKind::Ollama => {
                let base = normalize_ollama_openai_base(&provider.base_url);
                Arc::new(
                    OpenAiChatClient::new(
                        &provider.id,
                        &slot.model,
                        base,
                        &provider.api_key,
                        context_window,
                    )?
                    .with_default_extra_body(merged_kwargs),
                )
            }
            WireKind::OpenAiChat | WireKind::LmStudio | WireKind::OpenRouter => {
                let mut client = OpenAiChatClient::new(
                    &provider.id,
                    &slot.model,
                    &provider.base_url,
                    &provider.api_key,
                    context_window,
                )?
                .with_default_extra_body(merged_kwargs);
                if provider.id == "azure-openai" {
                    if let Some(ver) = provider.meta.get("api_version").and_then(Value::as_str) {
                        client = client.with_azure_api_version(ver);
                    }
                }
                Arc::new(client)
            }
        };

        Ok(model)
    }
}

fn normalize_ollama_openai_base(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/v1") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1")
    }
}

fn effective_context_window(provider: &ProviderInfo, model_id: &str) -> u32 {
    if let Some(card) = provider.find_model(model_id) {
        resolve_context_window(
            model_id,
            card.max_input_length,
            card.max_input_length_configured,
            !provider.is_local,
            card.max_input_length_auto_detected,
        )
    } else {
        resolve_context_window(model_id, None, false, !provider.is_local, None)
            .max(DEFAULT_CONTEXT_WINDOW.min(1))
    }
}

async fn discover_models_http(provider: &ProviderInfo) -> Result<Vec<ModelInfo>> {
    let client = build_http_client(&provider.base_url, 15)?;
    let base = provider.base_url.trim_end_matches('/');

    let (url, builder) = match provider.wire_kind {
        WireKind::Anthropic => {
            let root = base.strip_suffix("/v1").unwrap_or(base);
            let mut req = client
                .get(format!("{root}/v1/models"))
                .header("anthropic-version", "2023-06-01");
            if !provider.api_key.is_empty() {
                req = req.header("x-api-key", &provider.api_key);
            }
            (format!("{root}/v1/models"), req)
        }
        WireKind::Gemini => {
            let root = if base.ends_with("/v1beta") || base.ends_with("/v1") {
                base.to_string()
            } else {
                format!("{base}/v1beta")
            };
            let url = format!("{root}/models");
            let mut req = client.get(&url);
            if !provider.api_key.is_empty() {
                req = req.header("x-goog-api-key", &provider.api_key);
            }
            (url, req)
        }
        WireKind::Ollama => {
            let root = base.strip_suffix("/v1").unwrap_or(base);
            let url = format!("{root}/api/tags");
            let req = client.get(&url);
            (url, req)
        }
        _ => {
            let url = if base.ends_with("/models") {
                base.to_string()
            } else {
                format!("{base}/models")
            };
            let mut req = client.get(&url);
            if !provider.api_key.is_empty() {
                if provider.id == "azure-openai" {
                    req = req.header("api-key", &provider.api_key);
                } else {
                    req = req.bearer_auth(&provider.api_key);
                }
            }
            (url, req)
        }
    };

    let resp = builder
        .send()
        .await
        .map_err(|e| QwenPawError::Provider(format!("Model discovery failed for {url}: {e}")))?;
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        return Err(crate::wire::sse::map_http_status_error(
            status,
            &body,
            &provider.id,
        ));
    }

    let payload: Value = serde_json::from_str(&body)?;
    let mut models = Vec::new();

    if let Some(arr) = payload.get("data").and_then(Value::as_array) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                let name = item
                    .get("display_name")
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or(id);
                let mut m = ModelInfo::new(id, name);
                m.source = "discovered".to_string();
                models.push(m);
            }
        }
    } else if let Some(arr) = payload.get("models").and_then(Value::as_array) {
        for item in arr {
            let raw_id = item
                .get("name")
                .or_else(|| item.get("model"))
                .or_else(|| item.get("id"))
                .and_then(Value::as_str);
            if let Some(raw_id) = raw_id {
                let id = raw_id.strip_prefix("models/").unwrap_or(raw_id);
                let display = item
                    .get("displayName")
                    .and_then(Value::as_str)
                    .unwrap_or(id);
                let mut m = ModelInfo::new(id, display);
                m.source = "discovered".to_string();
                if let Some(limit) = item.get("inputTokenLimit").and_then(Value::as_u64) {
                    m.max_input_length = Some(limit as u32);
                    m.max_input_length_auto_detected = Some(limit as u32);
                }
                models.push(m);
            }
        }
    }

    Ok(models)
}
