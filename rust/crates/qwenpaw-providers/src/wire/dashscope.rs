//! Alibaba Cloud DashScope / Qwen adapter supporting OpenAI compatible-mode
//! with DashScope thinking parameters (`enable_thinking`, `thinking_budget`).

#![forbid(unsafe_code)]

use crate::types::{ChatModel, ChatRequest, ChatResponse, ChatStream, ThinkingLevel};
use crate::wire::openai::OpenAiChatClient;
use async_trait::async_trait;
use qwenpaw_types::Result;
use serde_json::json;

/// Normalize a DashScope endpoint URL to compatible-mode `/v1` when a bare host is given.
pub fn normalize_dashscope_base_url(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "https://dashscope.aliyuncs.com/compatible-mode/v1".to_string();
    }
    if trimmed.ends_with("/compatible-mode/v1") || trimmed.ends_with("/v1") {
        trimmed.to_string()
    } else if trimmed.contains("dashscope") && !trimmed.contains("/api/") {
        format!("{trimmed}/compatible-mode/v1")
    } else {
        trimmed.to_string()
    }
}

/// DashScope / Qwen [`ChatModel`] client translating QwenPaw thinking controls
/// into DashScope `enable_thinking` and `thinking_budget` wire parameters.
#[derive(Clone)]
pub struct DashScopeChatClient {
    inner: OpenAiChatClient,
}

impl DashScopeChatClient {
    pub fn new(
        provider_id: impl Into<String>,
        model_id: impl Into<String>,
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        context_window: u32,
    ) -> Result<Self> {
        let normalized = normalize_dashscope_base_url(&base_url.into());
        let inner =
            OpenAiChatClient::new(provider_id, model_id, normalized, api_key, context_window)?;
        Ok(Self { inner })
    }

    fn adapt_request(mut req: ChatRequest) -> ChatRequest {
        if let Some(thinking) = req.thinking.take() {
            match thinking.level {
                ThinkingLevel::Inherit => {}
                ThinkingLevel::Off => {
                    req.extra_body
                        .insert("enable_thinking".to_string(), json!(false));
                }
                ThinkingLevel::Budget => {
                    req.extra_body
                        .insert("enable_thinking".to_string(), json!(true));
                    if let Some(budget) = thinking.budget_tokens {
                        req.extra_body
                            .insert("thinking_budget".to_string(), json!(budget));
                    }
                }
                _ => {
                    req.extra_body
                        .insert("enable_thinking".to_string(), json!(true));
                }
            }
        }
        req
    }
}

#[async_trait]
impl ChatModel for DashScopeChatClient {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn provider_id(&self) -> &str {
        self.inner.provider_id()
    }

    fn context_window(&self) -> u32 {
        self.inner.context_window()
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        self.inner.complete(Self::adapt_request(req)).await
    }

    async fn stream(&self, req: ChatRequest) -> Result<ChatStream> {
        self.inner.stream(Self::adapt_request(req)).await
    }
}
