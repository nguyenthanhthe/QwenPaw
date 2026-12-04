//! Anthropic Messages API (`/v1/messages`) streaming & non-streaming adapter.
//!
//! Supports Anthropic Claude and Anthropic-compatible providers (e.g. MiniMax)
//! with `tool_use`, `tool_result`, extended `thinking` blocks, and prompt-cache
//! token accounting.

#![forbid(unsafe_code)]

use crate::types::{
    ChatModel, ChatRequest, ChatResponse, ChatStream, FinishReason, StreamEvent, ThinkingLevel,
    ToolCall,
};
use crate::wire::sse::{
    build_http_client, map_http_status_error, map_reqwest_error, usage_record, SseParser,
};
use async_trait::async_trait;
use futures_util::StreamExt;
use qwenpaw_types::schemas::{ContentBlock, Message, Role};
use qwenpaw_types::usage::TokenUsageRecord;
use qwenpaw_types::Result;
use reqwest::Client;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};

const ANTHROPIC_VERSION: &str = "2023-06-01";
const DEFAULT_ANTHROPIC_MAX_TOKENS: u32 = 8192;

fn anthropic_messages_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/v1/messages") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    }
}

fn convert_messages(messages: &[Message]) -> (Vec<Value>, Vec<Value>) {
    let mut system_blocks: Vec<Value> = Vec::new();
    let mut out: Vec<Value> = Vec::new();

    for msg in messages {
        let role = msg.role.unwrap_or(Role::User);
        let mut blocks: Vec<Value> = Vec::new();

        if role == Role::Tool {
            let mut added = false;
            for block in &msg.content {
                if let ContentBlock::Data(d) = block {
                    if let Some(call_id) = d.data.get("call_id").and_then(Value::as_str) {
                        let output = d
                            .data
                            .get("output")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| d.data.to_string());
                        blocks.push(json!({
                            "type": "tool_result",
                            "tool_use_id": call_id,
                            "content": output,
                        }));
                        added = true;
                    }
                }
            }
            if !added {
                let call_id = msg
                    .extra
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .unwrap_or(&msg.id);
                blocks.push(json!({
                    "type": "tool_result",
                    "tool_use_id": call_id,
                    "content": msg.text_content(),
                }));
            }
            push_or_merge(&mut out, "user", blocks);
            continue;
        }

        for block in &msg.content {
            match block {
                ContentBlock::Text(t) if !t.text.is_empty() => {
                    blocks.push(json!({"type": "text", "text": t.text}));
                }
                ContentBlock::Image(img) => {
                    if let Some(ref url) = img.image_url {
                        let source = if let Some(rest) = url.strip_prefix("data:") {
                            if let Some((mime, data)) = rest.split_once(";base64,") {
                                json!({"type": "base64", "media_type": mime, "data": data})
                            } else {
                                json!({"type": "url", "url": url})
                            }
                        } else {
                            json!({"type": "url", "url": url})
                        };
                        blocks.push(json!({"type": "image", "source": source}));
                    }
                }
                ContentBlock::Data(d) => {
                    if let (Some(call_id), Some(name)) = (
                        d.data.get("call_id").and_then(Value::as_str),
                        d.data.get("name").and_then(Value::as_str),
                    ) {
                        let input = match d.data.get("arguments") {
                            Some(Value::String(s)) => {
                                serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({}))
                            }
                            Some(other) => other.clone(),
                            None => json!({}),
                        };
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": call_id,
                            "name": name,
                            "input": input,
                        }));
                    }
                }
                _ => {}
            }
        }

        if role == Role::System {
            system_blocks.extend(blocks);
        } else {
            let role_str = match role {
                Role::Assistant => "assistant",
                _ => "user",
            };
            if blocks.is_empty() {
                blocks.push(json!({"type": "text", "text": ""}));
            }
            push_or_merge(&mut out, role_str, blocks);
        }
    }

    (system_blocks, out)
}

fn push_or_merge(out: &mut Vec<Value>, role: &str, blocks: Vec<Value>) {
    if let Some(last) = out.last_mut() {
        if last.get("role").and_then(Value::as_str) == Some(role) {
            if let Some(arr) = last.get_mut("content").and_then(Value::as_array_mut) {
                arr.extend(blocks);
                return;
            }
        }
    }
    out.push(json!({"role": role, "content": blocks}));
}

fn parse_anthropic_usage(
    provider_id: &str,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    cache_read: u64,
    cache_write: u64,
) -> TokenUsageRecord {
    // Anthropic reports uncached input_tokens separately from cache_read/cache_creation.
    let prompt = input_tokens + cache_read + cache_write;
    usage_record(
        provider_id,
        model,
        prompt,
        output_tokens,
        cache_read,
        cache_write,
    )
}

/// Native `reqwest` client for Anthropic Messages API (`/v1/messages`).
#[derive(Clone)]
pub struct AnthropicChatClient {
    provider_id: String,
    model_id: String,
    base_url: String,
    api_key: String,
    context_window: u32,
    client: Client,
}

impl AnthropicChatClient {
    pub fn new(
        provider_id: impl Into<String>,
        model_id: impl Into<String>,
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        context_window: u32,
    ) -> Result<Self> {
        let base_url = base_url.into();
        let client = build_http_client(&base_url, 300)?;
        Ok(Self {
            provider_id: provider_id.into(),
            model_id: model_id.into(),
            base_url,
            api_key: api_key.into(),
            context_window,
            client,
        })
    }

    fn build_request_body(&self, req: &ChatRequest, stream: bool) -> Value {
        let model = if req.model.is_empty() {
            &self.model_id
        } else {
            &req.model
        };
        let (system, messages) = convert_messages(&req.messages);
        let mut body = Map::new();
        body.insert("model".to_string(), json!(model));
        body.insert(
            "max_tokens".to_string(),
            json!(req.max_tokens.unwrap_or(DEFAULT_ANTHROPIC_MAX_TOKENS)),
        );
        body.insert("stream".to_string(), json!(stream));
        if !system.is_empty() {
            body.insert("system".to_string(), Value::Array(system));
        }
        body.insert("messages".to_string(), Value::Array(messages));
        if let Some(t) = req.temperature {
            body.insert("temperature".to_string(), json!(t));
        }
        if let Some(p) = req.top_p {
            body.insert("top_p".to_string(), json!(p));
        }
        if let Some(ref stop) = req.stop {
            if !stop.is_empty() {
                body.insert("stop_sequences".to_string(), json!(stop));
            }
        }
        if !req.tools.is_empty() {
            let tools: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.parameters,
                    })
                })
                .collect();
            body.insert("tools".to_string(), Value::Array(tools));
        }
        if let Some(ref choice) = req.tool_choice {
            if let Some(s) = choice.as_str() {
                let kind = if s == "required" { "any" } else { s };
                body.insert("tool_choice".to_string(), json!({"type": kind}));
            } else if let Some(name) = choice
                .get("function")
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
            {
                body.insert(
                    "tool_choice".to_string(),
                    json!({"type": "tool", "name": name}),
                );
            }
        }
        if let Some(ref thinking) = req.thinking {
            match thinking.level {
                ThinkingLevel::Inherit => {}
                ThinkingLevel::Off => {
                    body.insert("thinking".to_string(), json!({"type": "disabled"}));
                }
                ThinkingLevel::Budget => {
                    let budget = thinking.budget_tokens.unwrap_or(4096);
                    body.insert(
                        "thinking".to_string(),
                        json!({"type": "enabled", "budget_tokens": budget}),
                    );
                }
                other => {
                    if let Some(effort) = other.as_effort_str() {
                        body.insert("thinking".to_string(), json!({"type": "adaptive"}));
                        body.insert("output_config".to_string(), json!({"effort": effort}));
                    }
                }
            }
        }
        for (k, v) in &req.extra_body {
            body.insert(k.clone(), v.clone());
        }
        Value::Object(body)
    }

    fn post(&self, body: &Value) -> reqwest::RequestBuilder {
        let mut builder = self
            .client
            .post(anthropic_messages_url(&self.base_url))
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(body);
        if !self.api_key.is_empty() {
            builder = builder.header("x-api-key", &self.api_key);
        }
        builder
    }
}

#[async_trait]
impl ChatModel for AnthropicChatClient {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn context_window(&self) -> u32 {
        self.context_window
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let model_name = if req.model.is_empty() {
            self.model_id.clone()
        } else {
            req.model.clone()
        };
        let body = self.build_request_body(&req, false);
        let resp = self
            .post(&body)
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, &model_name))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| map_reqwest_error(e, &model_name))?;
        if !(200..300).contains(&status) {
            return Err(map_http_status_error(status, &text, &model_name));
        }
        let payload: Value = serde_json::from_str(&text)?;

        let mut content = String::new();
        let mut thinking = String::new();
        let mut tool_calls = Vec::new();
        if let Some(blocks) = payload.get("content").and_then(Value::as_array) {
            for block in blocks {
                match block.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        if let Some(t) = block.get("text").and_then(Value::as_str) {
                            content.push_str(t);
                        }
                    }
                    Some("thinking") => {
                        if let Some(t) = block.get("thinking").and_then(Value::as_str) {
                            thinking.push_str(t);
                        }
                    }
                    Some("tool_use") => {
                        let id = block
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let name = block
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
                        tool_calls.push(ToolCall {
                            id,
                            name,
                            arguments: serde_json::to_string(&input)
                                .unwrap_or_else(|_| "{}".to_string()),
                        });
                    }
                    _ => {}
                }
            }
        }

        let finish_reason = payload
            .get("stop_reason")
            .and_then(Value::as_str)
            .map(FinishReason::from_wire)
            .unwrap_or(if tool_calls.is_empty() {
                FinishReason::Stop
            } else {
                FinishReason::ToolCalls
            });

        let usage = payload.get("usage").and_then(|u| {
            let inp = u.get("input_tokens").and_then(Value::as_u64)?;
            let out = u.get("output_tokens").and_then(Value::as_u64).unwrap_or(0);
            let cr = u
                .get("cache_read_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cw = u
                .get("cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(parse_anthropic_usage(
                &self.provider_id,
                &model_name,
                inp,
                out,
                cr,
                cw,
            ))
        });

        Ok(ChatResponse {
            id: payload
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_string),
            model: payload
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or(&model_name)
                .to_string(),
            content,
            thinking: (!thinking.is_empty()).then_some(thinking),
            tool_calls,
            usage,
            finish_reason,
        })
    }

    async fn stream(&self, req: ChatRequest) -> Result<ChatStream> {
        let model_name = if req.model.is_empty() {
            self.model_id.clone()
        } else {
            req.model.clone()
        };
        let body = self.build_request_body(&req, true);
        let resp = self
            .post(&body)
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, &model_name))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(map_http_status_error(status, &err_text, &model_name));
        }

        struct State<S> {
            bytes: S,
            parser: SseParser,
            pending: VecDeque<Result<StreamEvent>>,
            tool_indices: HashMap<usize, usize>,
            input_tokens: u64,
            cache_read: u64,
            cache_write: u64,
            provider_id: String,
            model_name: String,
            last_finish: Option<FinishReason>,
            done_emitted: bool,
            eof: bool,
        }

        let init = State {
            bytes: resp.bytes_stream(),
            parser: SseParser::new(),
            pending: VecDeque::new(),
            tool_indices: HashMap::new(),
            input_tokens: 0,
            cache_read: 0,
            cache_write: 0,
            provider_id: self.provider_id.clone(),
            model_name,
            last_finish: None,
            done_emitted: false,
            eof: false,
        };

        let s = futures_util::stream::unfold(init, |mut st| async move {
            loop {
                if let Some(item) = st.pending.pop_front() {
                    return Some((item, st));
                }
                if st.eof {
                    if !st.done_emitted {
                        st.done_emitted = true;
                        return Some((
                            Ok(StreamEvent::Done {
                                finish_reason: st.last_finish.unwrap_or(FinishReason::Stop),
                            }),
                            st,
                        ));
                    }
                    return None;
                }
                match st.bytes.next().await {
                    Some(Ok(chunk)) => {
                        for ev in st.parser.feed(&chunk) {
                            process_anthropic_sse_event(
                                &ev.data,
                                &mut st.pending,
                                &mut st.tool_indices,
                                &mut st.input_tokens,
                                &mut st.cache_read,
                                &mut st.cache_write,
                                &st.provider_id,
                                &st.model_name,
                                &mut st.last_finish,
                                &mut st.done_emitted,
                            );
                        }
                    }
                    Some(Err(err)) => {
                        st.eof = true;
                        st.done_emitted = true;
                        return Some((Err(map_reqwest_error(err, &st.model_name)), st));
                    }
                    None => {
                        st.eof = true;
                        for ev in st.parser.finish() {
                            process_anthropic_sse_event(
                                &ev.data,
                                &mut st.pending,
                                &mut st.tool_indices,
                                &mut st.input_tokens,
                                &mut st.cache_read,
                                &mut st.cache_write,
                                &st.provider_id,
                                &st.model_name,
                                &mut st.last_finish,
                                &mut st.done_emitted,
                            );
                        }
                    }
                }
            }
        });
        Ok(Box::pin(s))
    }
}

#[allow(clippy::too_many_arguments)]
fn process_anthropic_sse_event(
    data: &str,
    pending: &mut VecDeque<Result<StreamEvent>>,
    tool_indices: &mut HashMap<usize, usize>,
    input_tokens: &mut u64,
    cache_read: &mut u64,
    cache_write: &mut u64,
    provider_id: &str,
    model_name: &str,
    last_finish: &mut Option<FinishReason>,
    done_emitted: &mut bool,
) {
    let Ok(payload) = serde_json::from_str::<Value>(data.trim()) else {
        return;
    };
    let kind = payload.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "message_start" => {
            if let Some(usage) = payload.get("message").and_then(|m| m.get("usage")) {
                *input_tokens = usage
                    .get("input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                *cache_read = usage
                    .get("cache_read_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                *cache_write = usage
                    .get("cache_creation_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
            }
        }
        "content_block_start" => {
            if let Some(block) = payload.get("content_block") {
                if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                    let block_idx =
                        payload.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let mapped = tool_indices.len();
                    tool_indices.insert(block_idx, mapped);
                    pending.push_back(Ok(StreamEvent::ToolCallDelta {
                        index: mapped,
                        id: block.get("id").and_then(Value::as_str).map(str::to_string),
                        name: block
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        arguments_delta: String::new(),
                    }));
                }
            }
        }
        "content_block_delta" => {
            if let Some(delta) = payload.get("delta") {
                match delta.get("type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        if let Some(t) = delta.get("text").and_then(Value::as_str) {
                            if !t.is_empty() {
                                pending.push_back(Ok(StreamEvent::TextDelta(t.to_string())));
                            }
                        }
                    }
                    Some("thinking_delta") => {
                        if let Some(t) = delta.get("thinking").and_then(Value::as_str) {
                            if !t.is_empty() {
                                pending.push_back(Ok(StreamEvent::ThinkingDelta(t.to_string())));
                            }
                        }
                    }
                    Some("input_json_delta") => {
                        let block_idx =
                            payload.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let mapped = *tool_indices.get(&block_idx).unwrap_or(&block_idx);
                        let partial = delta
                            .get("partial_json")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        pending.push_back(Ok(StreamEvent::ToolCallDelta {
                            index: mapped,
                            id: None,
                            name: None,
                            arguments_delta: partial,
                        }));
                    }
                    _ => {}
                }
            }
        }
        "message_delta" => {
            if let Some(reason) = payload
                .get("delta")
                .and_then(|d| d.get("stop_reason"))
                .and_then(Value::as_str)
            {
                *last_finish = Some(FinishReason::from_wire(reason));
            }
            if let Some(usage) = payload.get("usage") {
                let output = usage
                    .get("output_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                pending.push_back(Ok(StreamEvent::Usage(parse_anthropic_usage(
                    provider_id,
                    model_name,
                    *input_tokens,
                    output,
                    *cache_read,
                    *cache_write,
                ))));
            }
        }
        "message_stop" => {
            if !*done_emitted {
                *done_emitted = true;
                pending.push_back(Ok(StreamEvent::Done {
                    finish_reason: last_finish.unwrap_or(FinishReason::Stop),
                }));
            }
        }
        "error" => {
            let msg = payload
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| payload.to_string());
            pending.push_back(Ok(StreamEvent::Error(msg)));
        }
        _ => {}
    }
}
