//! QwenPaw LLM provider engine: 36-provider catalog, native HTTP/SSE wire
//! adapters (OpenAI Chat & Responses, Anthropic, Gemini, DashScope, embeddings,
//! rerankers), resilience middleware (retry, fallback, concurrency/QPM limiter),
//! and context-window / tool-tag / billing parsers.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod parsing;
pub mod resilience;
pub mod types;
pub mod wire;

pub use catalog::{
    builtin_providers, provider_identity_key, validate_custom_provider_id, ProviderManager,
    ProviderRegistry, ProviderUpdate,
};
pub use parsing::{
    classify_pricing, classify_pricing_strings, extract_thinking_from_text, known_context_size,
    normalize_pricing, parse_tool_calls_from_text, resolve_context_window, text_contains_think_tag,
    text_contains_tool_call_tag, BillingLabel, ContextWindowResolver, ParsedToolCall,
    TextWithThinking, TextWithToolCalls, ToolTagParser, DEFAULT_CONTEXT_WINDOW,
};
pub use resilience::{
    classify_model_error, is_fallback_eligible, is_retryable_same_model, FallbackChatModel,
    ModelErrorDecision, ModelErrorKind, ModelRateLimiter, RateLimitConfig, RateLimitedChatModel,
    RetryChatModel, RetryPolicy,
};
pub use types::{
    default_mask_secret, ActiveModelsInfo, ChatChunk, ChatModel, ChatRequest, ChatResponse,
    ChatStream, EmbeddingModel, FinishReason, ModelConnectionResult, ModelInfo, ModelSlotConfig,
    ModelThinkingControl, PlaintextSecretResolver, ProviderInfo, RerankerModel, SecretResolver,
    StreamEvent, ThinkingControl, ThinkingLevel, ToolCall, ToolDef, ToolDefinition, WireKind,
};
pub use wire::{
    normalize_dashscope_base_url, AnthropicChatClient, DashScopeChatClient, GeminiChatClient,
    HttpRerankerClient, OpenAiChatClient, OpenAiEmbeddingClient, OpenAiResponsesClient, SseEvent,
    SseParser,
};
