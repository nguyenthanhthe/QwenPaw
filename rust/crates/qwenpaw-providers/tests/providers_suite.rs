//! Comprehensive unit & local mock HTTP/SSE integration tests for `qwenpaw-providers`.

#![forbid(unsafe_code)]

use async_trait::async_trait;
use futures_util::StreamExt;
use qwenpaw_providers::catalog::{
    builtin_providers, validate_custom_provider_id, ProviderManager, ProviderUpdate,
};
use qwenpaw_providers::parsing::{
    classify_pricing_strings, extract_thinking_from_text, known_context_size, normalize_pricing,
    parse_tool_calls_from_text, resolve_context_window, text_contains_think_tag,
    text_contains_tool_call_tag, BillingLabel, DEFAULT_CONTEXT_WINDOW,
};
use qwenpaw_providers::resilience::{
    classify_model_error, is_fallback_eligible, is_retryable_same_model, FallbackChatModel,
    ModelErrorKind, RateLimitConfig, RateLimitedChatModel, RetryChatModel, RetryPolicy,
};
use qwenpaw_providers::types::{
    ChatModel, ChatRequest, ChatResponse, ChatStream, EmbeddingModel, FinishReason, ModelInfo,
    ModelSlotConfig, ProviderInfo, RerankerModel, SecretResolver, StreamEvent, ThinkingControl,
    ThinkingLevel, ToolDef, WireKind,
};
use qwenpaw_providers::wire::{
    AnthropicChatClient, DashScopeChatClient, GeminiChatClient, HttpRerankerClient,
    OpenAiChatClient, OpenAiEmbeddingClient, OpenAiResponsesClient, SseParser,
};
use qwenpaw_types::schemas::Message;
use qwenpaw_types::{QwenPawError, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Lightweight pure-Tokio local mock HTTP/SSE server
// ---------------------------------------------------------------------------

struct CapturedRequest {
    method_path: String,
    headers: String,
    body: String,
}

async fn spawn_mock_http_server(
    status: u16,
    content_type: &'static str,
    chunks: Vec<String>,
) -> (String, Arc<Mutex<Vec<CapturedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let chunks_local = chunks.clone();
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = 0usize;

                loop {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&buf[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_length = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(h_end) = header_end {
                        if buf.len() >= h_end + content_length {
                            break;
                        }
                    }
                }

                let h_end = header_end.unwrap_or(buf.len());
                let hdr_str = String::from_utf8_lossy(&buf[..h_end]).to_string();
                let first_line = hdr_str.lines().next().unwrap_or("").to_string();
                let body_str = String::from_utf8_lossy(&buf[h_end..]).to_string();
                cap.lock().unwrap().push(CapturedRequest {
                    method_path: first_line,
                    headers: hdr_str,
                    body: body_str,
                });

                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                if content_type.contains("event-stream") {
                    let resp_hdr = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(resp_hdr.as_bytes()).await;
                    for c in chunks_local {
                        let frame = format!("{:x}\r\n{}\r\n", c.len(), c);
                        let _ = socket.write_all(frame.as_bytes()).await;
                        let _ = socket.flush().await;
                    }
                    let _ = socket.write_all(b"0\r\n\r\n").await;
                } else {
                    let full_body: String = chunks_local.concat();
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        full_body.len(),
                        full_body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });

    (format!("http://127.0.0.1:{}", addr.port()), captured)
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct PrefixSecrets;

impl SecretResolver for PrefixSecrets {
    fn encrypt(&self, plaintext: &str) -> Result<String> {
        Ok(format!("ENC:{plaintext}"))
    }

    fn decrypt(&self, stored: &str) -> Result<String> {
        Ok(stored.strip_prefix("ENC:").unwrap_or(stored).to_string())
    }
}

// ---------------------------------------------------------------------------
// 1. Embedded 36-provider catalog, persistence, and custom provider CRUD
// ---------------------------------------------------------------------------

#[test]
fn embedded_catalog_loads_all_36_builtin_providers() {
    let providers = builtin_providers();
    assert_eq!(providers.len(), 36);

    let by_id: BTreeMap<String, ProviderInfo> =
        providers.into_iter().map(|p| (p.id.clone(), p)).collect();

    assert_eq!(by_id["openai"].wire_kind, WireKind::OpenAiChat);
    assert_eq!(by_id["openai"].base_url, "https://api.openai.com/v1");
    assert!(!by_id["openai"].models.is_empty());

    assert_eq!(
        by_id["openai-response"].wire_kind,
        WireKind::OpenAiResponses
    );
    assert_eq!(by_id["anthropic"].wire_kind, WireKind::Anthropic);
    assert_eq!(by_id["gemini"].wire_kind, WireKind::Gemini);
    assert_eq!(by_id["dashscope"].wire_kind, WireKind::DashScope);
    assert_eq!(by_id["ollama"].wire_kind, WireKind::Ollama);
    assert_eq!(by_id["lmstudio"].wire_kind, WireKind::LmStudio);
    assert_eq!(by_id["openrouter"].wire_kind, WireKind::OpenRouter);
    assert_eq!(by_id["minimax"].wire_kind, WireKind::Anthropic);
    assert_eq!(by_id["deepseek"].wire_kind, WireKind::OpenAiChat);
    assert!(by_id.contains_key("kimi-cn"));
    assert!(by_id.contains_key("zhipu-cn"));
    assert!(by_id.contains_key("volcengine-cn"));
    assert!(by_id.contains_key("siliconflow-cn"));
    assert!(by_id.contains_key("aliyun-codingplan"));
    assert!(by_id.contains_key("mimo"));
    assert!(by_id.contains_key("typesafe"));
}

#[test]
fn provider_manager_persistence_secret_masking_and_crud() {
    let dir = make_temp_dir("qwenpaw-providers-mgr");
    let secrets = Arc::new(PrefixSecrets);
    let mgr = ProviderManager::new(&dir, Arc::clone(&secrets) as Arc<dyn SecretResolver>).unwrap();

    // Update built-in provider API key & check masking
    let updated = mgr
        .update_provider(
            "openai",
            ProviderUpdate {
                api_key: Some("sk-1234567890abcdef".to_string()),
                ..ProviderUpdate::default()
            },
        )
        .unwrap();
    assert_eq!(updated.api_key_masked, "sk-1****cdef");
    assert_eq!(updated.api_key, "sk-1****cdef");

    // Verify encrypted on disk
    let raw = fs::read_to_string(dir.join("providers.json")).unwrap();
    assert!(raw.contains("ENC:sk-1234567890abcdef"));
    assert!(!raw.contains("\"sk-1234567890abcdef\""));

    // Custom provider ID validation & CRUD
    assert!(validate_custom_provider_id("CON").is_err());
    assert!(validate_custom_provider_id("bad/id").is_err());
    assert!(validate_custom_provider_id("my.custom-1").is_ok());

    let custom = ProviderInfo {
        id: "my-vllm".to_string(),
        name: "My vLLM".to_string(),
        wire_kind: WireKind::OpenAiChat,
        base_url: "http://127.0.0.1:8000/v1".to_string(),
        api_key: "secret-key-9999".to_string(),
        api_key_masked: String::new(),
        api_key_prefix: String::new(),
        chat_model: "OpenAIChatModel".to_string(),
        is_custom: true,
        is_local: true,
        freeze_url: false,
        require_api_key: false,
        support_model_discovery: true,
        merge_with_catalog: false,
        enabled: true,
        models: vec![ModelInfo::new("qwen3-coder", "Qwen3 Coder")],
        extra_models: vec![],
        discovered_models: vec![],
        provider_group: None,
        provider_group_name: None,
        provider_variant: None,
        generate_kwargs: BTreeMap::new(),
        meta: BTreeMap::new(),
        extra: BTreeMap::new(),
    };
    mgr.add_custom_provider(custom.clone()).unwrap();
    // Case-insensitive collision rejected
    let mut dup = custom;
    dup.id = "MY-VLLM".to_string();
    assert!(mgr.add_custom_provider(dup).is_err());

    // Add/remove user model + activate slot
    mgr.add_model("my-vllm", ModelInfo::new("custom-1", "Custom 1"))
        .unwrap();
    let active = mgr
        .activate_model(ModelSlotConfig::new("my-vllm", "qwen3-coder"))
        .unwrap();
    assert_eq!(
        active.active_llm,
        Some(ModelSlotConfig::new("my-vllm", "qwen3-coder"))
    );

    // Reload from disk verifies decryption and active model persistence
    let reloaded = ProviderManager::new(&dir, secrets as Arc<dyn SecretResolver>).unwrap();
    assert_eq!(
        reloaded.get_provider_with_secret("openai").unwrap().api_key,
        "sk-1234567890abcdef"
    );
    assert_eq!(
        reloaded.active_models().active_llm,
        Some(ModelSlotConfig::new("my-vllm", "qwen3-coder"))
    );

    // Build chat model resolves context window
    let built = reloaded
        .build_chat_model(&ModelSlotConfig::new("openai", "gpt-4.1"))
        .unwrap();
    assert_eq!(built.provider_id(), "openai");
    assert_eq!(built.model_id(), "gpt-4.1");
    assert!(built.context_window() >= 1_000_000);

    // Reject deleting built-in; allow deleting custom
    assert!(reloaded.remove_custom_provider("openai").is_err());
    reloaded.remove_custom_provider("my-vllm").unwrap();
    assert!(reloaded.get_provider("my-vllm").is_none());

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2. Wire adapters: OpenAI Chat, OpenAI Responses, Anthropic, Gemini, DashScope
// ---------------------------------------------------------------------------

#[tokio::test]
async fn openai_chat_complete_and_sse_streaming() {
    // Streaming SSE split arbitrarily mid-line across TCP chunks
    let sse_chunks = vec![
        "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"think \"}}]}\n\n"
            .to_string(),
        "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel".to_string(),
        "lo!\"}}]}\n\ndata: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n"
            .to_string(),
        "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\"prompt_tokens_details\":{\"cached_tokens\":40}}}\n\n"
            .to_string(),
        "data: [DONE]\n\n".to_string(),
    ];
    let (base, captured) = spawn_mock_http_server(200, "text/event-stream", sse_chunks).await;
    let client = OpenAiChatClient::new("openai", "gpt-5", &base, "sk-test", 272_000).unwrap();

    let req = ChatRequest {
        model: "gpt-5".to_string(),
        messages: vec![Message::user("Read a.txt")],
        tools: vec![ToolDef {
            name: "read_file".to_string(),
            description: "Read a file".to_string(),
            parameters: json!({"type": "object"}),
        }],
        thinking: Some(ThinkingControl {
            level: ThinkingLevel::High,
            budget_tokens: None,
        }),
        stream: true,
        ..ChatRequest::default()
    };

    let mut stream = client.stream(req).await.unwrap();
    let mut events = Vec::new();
    while let Some(ev) = stream.next().await {
        events.push(ev.unwrap());
    }

    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::ThinkingDelta(s) if s == "think ")));
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::TextDelta(s) if s == "Hello!")));
    let mut tool_args = String::new();
    for ev in &events {
        if let StreamEvent::ToolCallDelta {
            arguments_delta, ..
        } = ev
        {
            tool_args.push_str(arguments_delta);
        }
    }
    assert_eq!(tool_args, r#"{"path":"a.txt"}"#);
    assert!(events.iter().any(|e| matches!(
        e,
        StreamEvent::Usage(u) if u.prompt_tokens == 100 && u.completion_tokens == 20 && u.cache_read_tokens == 40
    )));
    assert!(matches!(
        events.last(),
        Some(StreamEvent::Done {
            finish_reason: FinishReason::ToolCalls
        })
    ));

    // Verify request payload & auth header
    let reqs = captured.lock().unwrap();
    assert!(reqs[0].method_path.starts_with("POST /chat/completions "));
    assert!(reqs[0].headers.contains("Bearer sk-test"));
    let sent_body: Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(sent_body["reasoning_effort"], json!("high"));
    assert_eq!(sent_body["stream"], json!(true));
}

#[tokio::test]
async fn openai_responses_sse_streaming() {
    let sse_chunks = vec![
        "data: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"plan\"}\n\n"
            .to_string(),
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"done\"}\n\n".to_string(),
        "data: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"call_id\":\"fc_1\",\"name\":\"ping\"}}\n\n"
            .to_string(),
        "data: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{}\"} \n\n"
            .to_string(),
        "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":12,\"output_tokens\":4}}}\n\n"
            .to_string(),
    ];
    let (base, _) = spawn_mock_http_server(200, "text/event-stream", sse_chunks).await;
    let client =
        OpenAiResponsesClient::new("openai-response", "gpt-5", &base, "sk-test", 272_000).unwrap();

    let mut stream = client
        .stream(ChatRequest {
            model: "gpt-5".to_string(),
            messages: vec![Message::user("hi")],
            stream: true,
            ..ChatRequest::default()
        })
        .await
        .unwrap();
    let mut events = Vec::new();
    while let Some(ev) = stream.next().await {
        events.push(ev.unwrap());
    }
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::ThinkingDelta(s) if s == "plan")));
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::TextDelta(s) if s == "done")));
    assert!(events.iter().any(|e| matches!(
        e,
        StreamEvent::ToolCallDelta {
            id: Some(id),
            name: Some(name),
            ..
        } if id == "fc_1" && name == "ping"
    )));
    assert!(matches!(
        events.last(),
        Some(StreamEvent::Done {
            finish_reason: FinishReason::ToolCalls
        })
    ));
}

#[tokio::test]
async fn anthropic_messages_sse_streaming_and_cache_usage() {
    let sse_chunks = vec![
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50,\"cache_read_input_tokens\":30,\"cache_creation_input_tokens\":20}}}\n\n"
            .to_string(),
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm\"}}\n\n"
            .to_string(),
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"answer\"}}\n\n"
            .to_string(),
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"grep\"}}\n\n"
            .to_string(),
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"q\\\":\\\"x\\\"}\"}}\n\n"
            .to_string(),
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":15}}\n\n"
            .to_string(),
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_string(),
    ];
    let (base, captured) = spawn_mock_http_server(200, "text/event-stream", sse_chunks).await;
    let client = AnthropicChatClient::new(
        "anthropic",
        "claude-sonnet-4-5",
        &base,
        "sk-ant-key",
        200_000,
    )
    .unwrap();

    let req = ChatRequest {
        model: "claude-sonnet-4-5".to_string(),
        messages: vec![Message::system("Be brief."), Message::user("Search x")],
        thinking: Some(ThinkingControl {
            level: ThinkingLevel::Budget,
            budget_tokens: Some(2048),
        }),
        stream: true,
        ..ChatRequest::default()
    };

    let mut stream = client.stream(req).await.unwrap();
    let mut events = Vec::new();
    while let Some(ev) = stream.next().await {
        events.push(ev.unwrap());
    }

    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::ThinkingDelta(s) if s == "hmm")));
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::TextDelta(s) if s == "answer")));
    // Anthropic prompt_tokens = input(50) + cache_read(30) + cache_write(20) = 100
    assert!(events.iter().any(|e| matches!(
        e,
        StreamEvent::Usage(u) if u.prompt_tokens == 100 && u.completion_tokens == 15 && u.cache_read_tokens == 30 && u.cache_write_tokens == 20
    )));
    assert!(matches!(
        events.last(),
        Some(StreamEvent::Done {
            finish_reason: FinishReason::ToolCalls
        })
    ));

    let reqs = captured.lock().unwrap();
    assert!(reqs[0]
        .headers
        .to_lowercase()
        .contains("x-api-key: sk-ant-key"));
    assert!(reqs[0]
        .headers
        .to_lowercase()
        .contains("anthropic-version: 2023-06-01"));
    let body: Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(body["thinking"]["budget_tokens"], json!(2048));
    assert_eq!(body["system"][0]["text"], json!("Be brief."));
}

#[tokio::test]
async fn gemini_sse_streaming_thoughts_and_function_calls() {
    let sse_chunks = vec![
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"reasoning\",\"thought\":true}]}}]}\n\n"
            .to_string(),
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello\"},{\"functionCall\":{\"name\":\"get_time\",\"args\":{\"tz\":\"UTC\"}}}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":25,\"candidatesTokenCount\":7,\"cachedContentTokenCount\":5}}\n\n"
            .to_string(),
    ];
    let (base, captured) = spawn_mock_http_server(200, "text/event-stream", sse_chunks).await;
    let client =
        GeminiChatClient::new("gemini", "gemini-2.5-pro", &base, "AIza-test", 1_048_576).unwrap();

    let mut stream = client
        .stream(ChatRequest {
            model: "gemini-2.5-pro".to_string(),
            messages: vec![Message::user("what time?")],
            stream: true,
            ..ChatRequest::default()
        })
        .await
        .unwrap();
    let mut events = Vec::new();
    while let Some(ev) = stream.next().await {
        events.push(ev.unwrap());
    }

    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::ThinkingDelta(s) if s == "reasoning")));
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::TextDelta(s) if s == "hello")));
    assert!(events
        .iter()
        .any(|e| matches!(e, StreamEvent::ToolCallDelta { name: Some(n), .. } if n == "get_time")));
    assert!(events.iter().any(|e| matches!(
        e,
        StreamEvent::Usage(u) if u.prompt_tokens == 25 && u.completion_tokens == 7 && u.cache_read_tokens == 5
    )));
    assert!(captured.lock().unwrap()[0]
        .method_path
        .contains("/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"));
    assert!(captured.lock().unwrap()[0]
        .headers
        .to_lowercase()
        .contains("x-goog-api-key: aiza-test"));
}

#[tokio::test]
async fn dashscope_translates_thinking_budget_and_completes() {
    let body = json!({
        "id": "ds-1",
        "model": "qwen3-max",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "ok", "reasoning_content": "step1"},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 2}
    })
    .to_string();
    let (base, captured) = spawn_mock_http_server(200, "application/json", vec![body]).await;
    let client =
        DashScopeChatClient::new("dashscope", "qwen3-max", &base, "sk-ds", 262_144).unwrap();
    let resp = client
        .complete(ChatRequest {
            model: "qwen3-max".to_string(),
            messages: vec![Message::user("hi")],
            thinking: Some(ThinkingControl {
                level: ThinkingLevel::Budget,
                budget_tokens: Some(4096),
            }),
            ..ChatRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(resp.content, "ok");
    assert_eq!(resp.thinking.as_deref(), Some("step1"));
    let sent: Value = serde_json::from_str(&captured.lock().unwrap()[0].body).unwrap();
    assert_eq!(sent["enable_thinking"], json!(true));
    assert_eq!(sent["thinking_budget"], json!(4096));
}

#[tokio::test]
async fn embeddings_reranker_and_provider_discovery_http() {
    // 1. Embeddings (verifies sorting by index)
    let emb_body = json!({
        "data": [
            {"index": 1, "embedding": [0.3, 0.4]},
            {"index": 0, "embedding": [0.1, 0.2]}
        ]
    })
    .to_string();
    let (emb_base, _) = spawn_mock_http_server(200, "application/json", vec![emb_body]).await;
    let emb = OpenAiEmbeddingClient::new("text-embedding-3-small", &emb_base, "sk-e").unwrap();
    let vecs = emb.embed(&["first".into(), "second".into()]).await.unwrap();
    assert_eq!(vecs, vec![vec![0.1f32, 0.2], vec![0.3, 0.4]]);

    // 2. Reranker (verifies descending sort & top_k truncation)
    let rr_body = json!({
        "results": [
            {"index": 0, "relevance_score": 0.2},
            {"index": 2, "relevance_score": 0.95},
            {"index": 1, "relevance_score": 0.6}
        ]
    })
    .to_string();
    let (rr_base, _) = spawn_mock_http_server(200, "application/json", vec![rr_body]).await;
    let rr = HttpRerankerClient::new("bge-reranker", &rr_base, "sk-r").unwrap();
    let ranked = rr
        .rerank("query", &["a".into(), "b".into(), "c".into()], 2)
        .await
        .unwrap();
    assert_eq!(ranked.len(), 2);
    assert_eq!(ranked[0].0, 2);
    assert_eq!(ranked[1].0, 1);

    // 3. Live ProviderManager fetch_models + check_connection
    let models_body = json!({
        "data": [
            {"id": "local-model-1"},
            {"id": "local-model-2"}
        ]
    })
    .to_string();
    let (disc_base, _) = spawn_mock_http_server(200, "application/json", vec![models_body]).await;
    let mgr = ProviderManager::in_memory();
    mgr.update_provider(
        "lmstudio",
        ProviderUpdate {
            base_url: Some(disc_base),
            ..ProviderUpdate::default()
        },
    )
    .unwrap();
    let conn = mgr.check_connection("lmstudio").await.unwrap();
    assert!(conn.ok);
    assert_eq!(conn.models_count, Some(2));
    let fetched = mgr.fetch_models("lmstudio").await.unwrap();
    assert_eq!(fetched.len(), 2);
    assert_eq!(fetched[0].id, "local-model-1");
}

// ---------------------------------------------------------------------------
// 3. Resilience: RetryChatModel, FallbackChatModel, RateLimitedChatModel
// ---------------------------------------------------------------------------

struct ScriptedModel {
    provider_id: String,
    model_id: String,
    attempts: Arc<AtomicUsize>,
    fail_times: usize,
    fail_fn: Box<dyn Fn() -> QwenPawError + Send + Sync>,
}

#[async_trait]
impl ChatModel for ScriptedModel {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn context_window(&self) -> u32 {
        128_000
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        if n < self.fail_times {
            return Err((self.fail_fn)());
        }
        Ok(ChatResponse {
            model: req.model,
            content: format!("from:{}", self.model_id),
            finish_reason: FinishReason::Stop,
            ..ChatResponse::default()
        })
    }

    async fn stream(&self, _req: ChatRequest) -> Result<ChatStream> {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        if n < self.fail_times {
            return Err((self.fail_fn)());
        }
        let s = futures_util::stream::iter(vec![
            Ok(StreamEvent::TextDelta(format!("stream:{}", self.model_id))),
            Ok(StreamEvent::Done {
                finish_reason: FinishReason::Stop,
            }),
        ]);
        Ok(Box::pin(s))
    }
}

#[tokio::test]
async fn retry_fallback_and_rate_limit_middleware() {
    // Error classification
    assert_eq!(
        classify_model_error(&QwenPawError::ModelTimeout("t".into())).kind,
        ModelErrorKind::Transient
    );
    assert!(is_retryable_same_model(&QwenPawError::RateLimitExceeded(
        "429".into()
    )));
    assert!(!is_retryable_same_model(
        &QwenPawError::UnauthorizedModelAccess("401".into())
    ));
    assert!(is_fallback_eligible(&QwenPawError::ModelNotFound(
        "404".into()
    )));
    assert!(!is_fallback_eligible(
        &QwenPawError::UnauthorizedModelAccess("401".into())
    ));

    // RetryChatModel succeeds after 2 transient failures
    let attempts = Arc::new(AtomicUsize::new(0));
    let flaky = Arc::new(ScriptedModel {
        provider_id: "p1".into(),
        model_id: "m1".into(),
        attempts: Arc::clone(&attempts),
        fail_times: 2,
        fail_fn: Box::new(|| QwenPawError::ModelTimeout("timeout".into())),
    });
    let retrying = RetryChatModel::new(
        flaky,
        RetryPolicy {
            max_retries: 3,
            backoff_base: Duration::from_millis(1),
            backoff_cap: Duration::from_millis(5),
            max_jitter: Duration::from_millis(1),
        },
    );
    let resp = retrying
        .complete(ChatRequest {
            model: "m1".into(),
            ..ChatRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(resp.content, "from:m1");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // RetryChatModel does NOT retry 401 auth errors
    let auth_attempts = Arc::new(AtomicUsize::new(0));
    let auth_fail = Arc::new(ScriptedModel {
        provider_id: "p1".into(),
        model_id: "m1".into(),
        attempts: Arc::clone(&auth_attempts),
        fail_times: 5,
        fail_fn: Box::new(|| QwenPawError::UnauthorizedModelAccess("bad key".into())),
    });
    let retrying_auth = RetryChatModel::new(auth_fail, RetryPolicy::default());
    assert!(retrying_auth
        .complete(ChatRequest::default())
        .await
        .is_err());
    assert_eq!(auth_attempts.load(Ordering::SeqCst), 1);

    // FallbackChatModel fails over on ModelNotFound and updates req.model
    let primary = Arc::new(ScriptedModel {
        provider_id: "p1".into(),
        model_id: "missing-model".into(),
        attempts: Arc::new(AtomicUsize::new(0)),
        fail_times: 10,
        fail_fn: Box::new(|| QwenPawError::ModelNotFound("gone".into())),
    });
    let backup = Arc::new(ScriptedModel {
        provider_id: "p2".into(),
        model_id: "backup-model".into(),
        attempts: Arc::new(AtomicUsize::new(0)),
        fail_times: 0,
        fail_fn: Box::new(|| QwenPawError::ModelExecution("unused".into())),
    });
    let fb = FallbackChatModel::new(vec![primary, backup]).unwrap();
    let fb_resp = fb
        .complete(ChatRequest {
            model: "missing-model".into(),
            ..ChatRequest::default()
        })
        .await
        .unwrap();
    assert_eq!(fb_resp.content, "from:backup-model");
    assert_eq!(fb_resp.model, "backup-model");

    // RateLimitedChatModel completes and streams cleanly
    let ok_model = Arc::new(ScriptedModel {
        provider_id: "p1".into(),
        model_id: "rl-m".into(),
        attempts: Arc::new(AtomicUsize::new(0)),
        fail_times: 0,
        fail_fn: Box::new(|| QwenPawError::ModelExecution("unused".into())),
    });
    let limited = RateLimitedChatModel::with_config(
        ok_model,
        RateLimitConfig {
            max_concurrent: 2,
            max_qpm: 100,
            default_pause: Duration::from_millis(5),
            max_pause: Duration::from_millis(50),
            acquire_timeout: Duration::from_secs(5),
        },
    );
    let mut s = limited.stream(ChatRequest::default()).await.unwrap();
    let first = s.next().await.unwrap().unwrap();
    assert_eq!(first, StreamEvent::TextDelta("stream:rl-m".into()));
}

// ---------------------------------------------------------------------------
// 4. Parsers: context windows, tool/think tags, billing, SSE parser
// ---------------------------------------------------------------------------

#[test]
fn context_windows_tool_tags_and_billing_parity() {
    // Context windows (parity with context-windows-rs)
    assert_eq!(known_context_size("qwen-long"), Some(10_000_000));
    assert_eq!(known_context_size("anthropic/claude-2"), Some(100_000));
    assert_eq!(
        known_context_size("us.anthropic.claude-haiku-4-5"),
        Some(200_000)
    );
    assert_eq!(known_context_size("gpt-4o3x"), None);
    assert_eq!(known_context_size("gpt-4o3-o3"), Some(200_000));
    assert_eq!(
        resolve_context_window(
            "claude-sonnet-4-5",
            Some(DEFAULT_CONTEXT_WINDOW),
            true,
            true,
            Some(1_000_000)
        ),
        DEFAULT_CONTEXT_WINDOW
    );
    assert_eq!(
        resolve_context_window(
            "claude-sonnet-4-5",
            Some(64_000),
            false,
            true,
            Some(1_000_000)
        ),
        1_000_000
    );

    // Think & tool tag parsing (parity with tool-tag-parser-rs + full tool_tag_parser.py)
    assert!(text_contains_think_tag("<think>a</think>"));
    assert!(text_contains_tool_call_tag("<tool_call>{}</tool_call>"));

    let t = extract_thinking_from_text("before<think>  reason  </think>after");
    assert_eq!(t.thinking, "reason");
    assert_eq!(t.remaining_text, "beforeafter");
    assert!(!t.has_open_tag);

    let t_open = extract_thinking_from_text("hi <think> partial ");
    assert_eq!(t_open.thinking, "partial");
    assert_eq!(t_open.remaining_text, "hi");
    assert!(t_open.has_open_tag);

    // JSON, strict XML, lenient XML, and trailing open <tool_call>
    let multi = concat!(
        "Let me check.\n",
        "<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"a.rs\"}}</tool_call>\n",
        "<tool_call><function=grep_search><parameter=pattern>fn main</parameter></function></tool_call>\n",
        "<tool_call><function=write_file><parameter=file_path>out.txt<parameter=content>hi</tool_call>\n",
        "Wait <tool_call>{\"name\":\"pending"
    );
    let parsed = parse_tool_calls_from_text(multi);
    assert_eq!(parsed.text_before, "Let me check.");
    assert_eq!(parsed.text_after, "Wait");
    assert!(parsed.has_open_tag);
    assert_eq!(parsed.partial_tool_text, "{\"name\":\"pending");
    assert_eq!(parsed.tool_calls.len(), 3);
    assert_eq!(parsed.tool_calls[0].name, "read_file");
    assert_eq!(parsed.tool_calls[0].arguments["path"], json!("a.rs"));
    assert_eq!(parsed.tool_calls[1].name, "grep_search");
    assert_eq!(parsed.tool_calls[1].arguments["pattern"], json!("fn main"));
    assert_eq!(parsed.tool_calls[2].name, "write_file");
    assert_eq!(parsed.tool_calls[2].arguments["content"], json!("hi"));

    // Model billing (parity with model-billing-rs)
    let norm = normalize_pricing(&json!({"prompt": 0, "completion": "0.0", "extra": null}));
    assert_eq!(norm.len(), 2);
    assert_eq!(classify_pricing_strings(&norm, None), BillingLabel::Free);

    let paid = BTreeMap::from([
        ("prompt".to_string(), "0.000001".to_string()),
        ("completion".to_string(), "0".to_string()),
    ]);
    assert_eq!(classify_pricing_strings(&paid, None), BillingLabel::Paid);
    assert_eq!(
        classify_pricing_strings(&BTreeMap::new(), Some(true)),
        BillingLabel::Free
    );
    assert_eq!(
        classify_pricing_strings(&BTreeMap::new(), None),
        BillingLabel::Unknown
    );

    // SSE parser handles CRLF, comments, multi-line data
    let mut sse = SseParser::new();
    let evs = sse.feed(b":keepalive\r\nevent: msg\r\ndata: line1\r\ndata: line2\r\n\r\n");
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].event.as_deref(), Some("msg"));
    assert_eq!(evs[0].data, "line1\nline2");
}
