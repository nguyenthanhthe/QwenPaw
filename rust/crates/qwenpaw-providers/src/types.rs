//! Core provider DTOs, streaming event types, and model execution traits.
//!
//! Mirrors Layer-1 contract (#13) and upstream Python models in
//! `src/qwenpaw/providers/{provider,model_info,thinking}.py`.

#![forbid(unsafe_code)]

use async_trait::async_trait;
use futures_core::Stream;
use qwenpaw_types::schemas::Message;
use qwenpaw_types::usage::TokenUsageRecord;
use qwenpaw_types::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::pin::Pin;

/// Wire protocol family used to talk to a provider endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireKind {
    #[default]
    OpenAiChat,
    OpenAiResponses,
    Anthropic,
    Gemini,
    DashScope,
    Ollama,
    LmStudio,
    OpenRouter,
}

impl WireKind {
    /// Derive the wire kind from QwenPaw's provider ID and Python `chat_model` name.
    pub fn from_provider_and_chat_model(provider_id: &str, chat_model: &str) -> Self {
        match provider_id {
            "ollama" => return Self::Ollama,
            "lmstudio" => return Self::LmStudio,
            "openrouter" => return Self::OpenRouter,
            "dashscope" => return Self::DashScope,
            _ => {}
        }
        match chat_model {
            "OpenAIResponseModel" => Self::OpenAiResponses,
            "AnthropicChatModel" => Self::Anthropic,
            "GeminiChatModel" => Self::Gemini,
            "DashScopeChatModel" => Self::DashScope,
            _ => Self::OpenAiChat,
        }
    }

    /// Return the corresponding Python `chat_model` identifier.
    pub fn default_chat_model(self) -> &'static str {
        match self {
            Self::OpenAiResponses => "OpenAIResponseModel",
            Self::Anthropic => "AnthropicChatModel",
            Self::Gemini => "GeminiChatModel",
            Self::DashScope => "DashScopeChatModel",
            Self::OpenAiChat | Self::Ollama | Self::LmStudio | Self::OpenRouter => {
                "OpenAIChatModel"
            }
        }
    }
}

/// Reasoning effort / budget mode requested by an agent or user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingLevel {
    #[default]
    Inherit,
    Off,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
    Budget,
}

impl ThinkingLevel {
    pub fn as_effort_str(self) -> Option<&'static str> {
        match self {
            Self::Minimal => Some("minimal"),
            Self::Low => Some("low"),
            Self::Medium => Some("medium"),
            Self::High => Some("high"),
            Self::Xhigh => Some("xhigh"),
            Self::Max => Some("max"),
            Self::Inherit | Self::Off | Self::Budget => None,
        }
    }
}

/// Per-request thinking / reasoning control passed on [`ChatRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinkingControl {
    #[serde(default)]
    pub level: ThinkingLevel,
    #[serde(default)]
    pub budget_tokens: Option<u32>,
}

/// Model-card reasoning capability surface (`src/qwenpaw/providers/thinking.py`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelThinkingControl {
    #[serde(default = "default_unknown")]
    pub kind: String,
    #[serde(default)]
    pub efforts: Vec<String>,
    #[serde(default)]
    pub supports_off: bool,
    #[serde(default)]
    pub budget_min: Option<u32>,
    #[serde(default)]
    pub budget_max: Option<u32>,
    #[serde(default)]
    pub budget_default: Option<u32>,
    #[serde(default = "default_native")]
    pub wire: String,
}

fn default_unknown() -> String {
    "unknown".to_string()
}

fn default_native() -> String {
    "native".to_string()
}

fn default_chat_model_type() -> String {
    "chat".to_string()
}

fn default_builtin_source() -> String {
    "builtin".to_string()
}

fn default_unverified() -> String {
    "unverified".to_string()
}

fn default_true() -> bool {
    true
}

fn default_openai_chat_model() -> String {
    "OpenAIChatModel".to_string()
}

/// Model identity, capabilities, pricing, and availability record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelInfo {
    pub id: String,
    pub name: String,
    #[serde(default = "default_chat_model_type")]
    pub model_type: String,
    #[serde(default)]
    pub released_at: Option<String>,
    #[serde(default)]
    pub supports_multimodal: Option<bool>,
    #[serde(default)]
    pub supports_image: Option<bool>,
    #[serde(default)]
    pub supports_video: Option<bool>,
    #[serde(default)]
    pub supports_audio: Option<bool>,
    #[serde(default)]
    pub supports_tool_calling: Option<bool>,
    #[serde(default)]
    pub probe_source: Option<String>,
    #[serde(default)]
    pub is_free: bool,
    #[serde(default)]
    pub is_recommended: bool,
    #[serde(default = "default_builtin_source")]
    pub source: String,
    #[serde(default = "default_unverified")]
    pub availability_status: String,
    #[serde(default)]
    pub max_input_length: Option<u32>,
    #[serde(default)]
    pub max_input_length_configured: bool,
    #[serde(default)]
    pub max_input_length_auto_detected: Option<u32>,
    #[serde(default)]
    pub max_output_length: Option<u32>,
    #[serde(default)]
    pub pricing: BTreeMap<String, String>,
    #[serde(default = "default_unknown")]
    pub billing: String,
    #[serde(default = "default_true")]
    pub relay_reasoning: bool,
    #[serde(default)]
    pub generate_kwargs: BTreeMap<String, Value>,
    #[serde(default)]
    pub thinking_control: Option<ModelThinkingControl>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ModelInfo {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            model_type: default_chat_model_type(),
            released_at: None,
            supports_multimodal: None,
            supports_image: None,
            supports_video: None,
            supports_audio: None,
            supports_tool_calling: None,
            probe_source: None,
            is_free: false,
            is_recommended: false,
            source: default_builtin_source(),
            availability_status: default_unverified(),
            max_input_length: None,
            max_input_length_configured: false,
            max_input_length_auto_detected: None,
            max_output_length: None,
            pricing: BTreeMap::new(),
            billing: default_unknown(),
            relay_reasoning: true,
            generate_kwargs: BTreeMap::new(),
            thinking_control: None,
            extra: BTreeMap::new(),
        }
    }
}

/// Provider configuration, connection metadata, and model lists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub wire_kind: WireKind,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub api_key_masked: String,
    #[serde(default)]
    pub api_key_prefix: String,
    #[serde(default = "default_openai_chat_model")]
    pub chat_model: String,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub is_local: bool,
    #[serde(default)]
    pub freeze_url: bool,
    #[serde(default = "default_true")]
    pub require_api_key: bool,
    #[serde(default)]
    pub support_model_discovery: bool,
    #[serde(default)]
    pub merge_with_catalog: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub models: Vec<ModelInfo>,
    #[serde(default)]
    pub extra_models: Vec<ModelInfo>,
    #[serde(default)]
    pub discovered_models: Vec<ModelInfo>,
    #[serde(default)]
    pub provider_group: Option<String>,
    #[serde(default)]
    pub provider_group_name: Option<String>,
    #[serde(default)]
    pub provider_variant: Option<String>,
    #[serde(default)]
    pub generate_kwargs: BTreeMap<String, Value>,
    #[serde(default)]
    pub meta: BTreeMap<String, Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ProviderInfo {
    /// Ensure `wire_kind` is consistent with `id` and `chat_model`.
    pub fn infer_wire_kind(&mut self) {
        self.wire_kind = WireKind::from_provider_and_chat_model(&self.id, &self.chat_model);
    }

    /// Find a model card by ID across `extra_models`, `models`, and `discovered_models`.
    pub fn find_model(&self, model_id: &str) -> Option<&ModelInfo> {
        self.extra_models
            .iter()
            .chain(self.models.iter())
            .chain(self.discovered_models.iter())
            .find(|m| m.id == model_id)
    }

    /// Return a redacted clone suitable for API responses (`api_key` replaced by masked value).
    pub fn redacted(&self, mask_fn: impl Fn(&str) -> String) -> Self {
        let mut copy = self.clone();
        let masked = mask_fn(&copy.api_key);
        copy.api_key_masked = masked.clone();
        copy.api_key = masked;
        copy
    }
}

/// Configured `(provider_id, model)` slot matching `ModelSlotConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModelSlotConfig {
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub model: String,
}

impl ModelSlotConfig {
    pub fn new(provider_id: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
            model: model.into(),
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.provider_id.trim().is_empty() && !self.model.trim().is_empty()
    }
}

/// Active model routing snapshot returned by `GET /api/models/active`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveModelsInfo {
    #[serde(default)]
    pub active_llm: Option<ModelSlotConfig>,
    #[serde(default)]
    pub default_models: BTreeMap<String, Option<ModelSlotConfig>>,
    #[serde(default)]
    pub effective_max_input_length: Option<u32>,
}

/// Structured result of a live provider connection check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelConnectionResult {
    pub ok: bool,
    pub success: bool,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub models_count: Option<usize>,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub error_kind: Option<String>,
}

impl ModelConnectionResult {
    pub fn ok(message: impl Into<String>, latency_ms: u64, models_count: Option<usize>) -> Self {
        Self {
            ok: true,
            success: true,
            message: message.into(),
            latency_ms: Some(latency_ms),
            models_count,
            http_status: Some(200),
            error_kind: None,
        }
    }

    pub fn fail(
        message: impl Into<String>,
        latency_ms: Option<u64>,
        http_status: Option<u16>,
        error_kind: Option<String>,
    ) -> Self {
        Self {
            ok: false,
            success: false,
            message: message.into(),
            latency_ms,
            models_count: None,
            http_status,
            error_kind,
        }
    }
}

/// Tool schema passed to LLM APIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_empty_object")]
    pub parameters: Value,
}

/// Alias matching Layer-1 contract (#13).
pub type ToolDefinition = ToolDef;

fn default_empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Normalized chat completion request accepted by every [`ChatModel`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChatRequest {
    pub model: String,
    #[serde(default)]
    pub messages: Vec<Message>,
    #[serde(default)]
    pub tools: Vec<ToolDef>,
    #[serde(default)]
    pub tool_choice: Option<Value>,
    #[serde(default)]
    pub temperature: Option<f32>,
    #[serde(default)]
    pub top_p: Option<f32>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub stop: Option<Vec<String>>,
    #[serde(default)]
    pub thinking: Option<ThinkingControl>,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub extra_body: BTreeMap<String, Value>,
}

/// One materialized tool/function call in a [`ChatResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

/// Normalized completion termination reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    #[default]
    Stop,
    ToolCalls,
    Length,
    ContentFilter,
    Error,
}

impl FinishReason {
    pub fn from_wire(raw: &str) -> Self {
        match raw.to_ascii_lowercase().as_str() {
            "stop" | "end_turn" | "stop_sequence" | "completed" => Self::Stop,
            "tool_calls" | "tool_use" | "function_call" => Self::ToolCalls,
            "length" | "max_tokens" | "incomplete" => Self::Length,
            "content_filter" | "safety" | "recitation" | "refusal" => Self::ContentFilter,
            "error" | "failed" => Self::Error,
            _ => Self::Stop,
        }
    }
}

/// Complete non-streaming response from a [`ChatModel`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatResponse {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub thinking: Option<String>,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default)]
    pub usage: Option<TokenUsageRecord>,
    #[serde(default)]
    pub finish_reason: FinishReason,
}

/// Incremental streaming event emitted by [`ChatModel::stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamEvent {
    TextDelta(String),
    ThinkingDelta(String),
    ToolCallDelta {
        index: usize,
        id: Option<String>,
        name: Option<String>,
        arguments_delta: String,
    },
    Usage(TokenUsageRecord),
    Done {
        finish_reason: FinishReason,
    },
    Error(String),
}

/// Alias matching Layer-1 contract (#13).
pub type ChatChunk = StreamEvent;

/// Boxed async stream of [`StreamEvent`] items.
pub type ChatStream = Pin<Box<dyn Stream<Item = Result<StreamEvent>> + Send>>;

/// Default secret masking rule (`"sk-ab...yz"` or `"****"` for short secrets).
pub fn default_mask_secret(secret: &str) -> String {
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

/// Lightweight secret encryption/decryption hook (decouples `qwenpaw-providers`
/// from `qwenpaw-security`).
pub trait SecretResolver: Send + Sync {
    fn encrypt(&self, plaintext: &str) -> Result<String>;
    fn decrypt(&self, stored: &str) -> Result<String>;
    fn mask(&self, secret: &str) -> String {
        default_mask_secret(secret)
    }
}

/// Pass-through [`SecretResolver`] for tests or unencrypted environments.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlaintextSecretResolver;

impl SecretResolver for PlaintextSecretResolver {
    fn encrypt(&self, plaintext: &str) -> Result<String> {
        Ok(plaintext.to_string())
    }

    fn decrypt(&self, stored: &str) -> Result<String> {
        Ok(stored.to_string())
    }
}

// ---------------------------------------------------------------------------
// Core async model traits
// ---------------------------------------------------------------------------

#[async_trait]
pub trait ChatModel: Send + Sync {
    fn model_id(&self) -> &str;
    fn provider_id(&self) -> &str;
    fn context_window(&self) -> u32;
    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse>;
    async fn stream(&self, req: ChatRequest) -> Result<ChatStream>;
}

#[async_trait]
pub trait EmbeddingModel: Send + Sync {
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>>;
}

#[async_trait]
pub trait RerankerModel: Send + Sync {
    async fn rerank(&self, query: &str, docs: &[String], top_k: usize)
        -> Result<Vec<(usize, f32)>>;
}
