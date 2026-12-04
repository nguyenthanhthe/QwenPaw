//! Native HTTP/SSE wire adapters for OpenAI, Anthropic, Gemini, DashScope,
//! embeddings, and rerankers.

#![forbid(unsafe_code)]

pub mod anthropic;
pub mod dashscope;
pub mod embeddings;
pub mod gemini;
pub mod openai;
pub mod sse;

pub use anthropic::AnthropicChatClient;
pub use dashscope::{normalize_dashscope_base_url, DashScopeChatClient};
pub use embeddings::{HttpRerankerClient, OpenAiEmbeddingClient};
pub use gemini::GeminiChatClient;
pub use openai::{OpenAiChatClient, OpenAiResponsesClient};
pub use sse::{SseEvent, SseParser};
