//! OpenAI Chat Completions (`/chat/completions`) and OpenAI Responses (`/responses`)
//! streaming & non-streaming adapters.
//!
//! Covers OpenAI, DeepSeek, Kimi, Zhipu, Volcengine, SiliconFlow, OpenRouter,
//! Ollama, LM Studio, Azure OpenAI, ModelScope, MiMo, OpenCode, Kilo, and custom
//! OpenAI-compatible endpoints.

#![forbid(unsafe_code)]

use crate::types::{
    ChatModel, ChatRequest, ChatResponse, ChatStream, FinishReason, StreamEvent, ThinkingControl,
    ThinkingLevel, ToolCall,
};
use crate::wire::sse::{
    build_http_client, map_http_status_error, map_reqwest_error, usage_record, SseParser,
};
use async_trait::async_trait;
use futures_util::StreamExt;
use qwenpaw_types::schemas::{ContentBlock, Message, Role};
use qwenpaw_types::usage::TokenUsageRecord;
use qwenpaw_types::{QwenPawError, Result};
use reqwest::Client;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::collections::VecDeque;

// ---------------------------------------------------------------------------
// Message -> OpenAI Chat Completions wire serialization
// ---------------------------------------------------------------------------

pub(crate) fn messages_to_openai_wire(messages: &[Message]) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len());
    for msg in messages {
        let role = match msg.role.unwrap_or(Role::User) {
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::System => "system",
            Role::Tool => "tool",
        };

        // Check for tool call outputs embedded as DataContent.
        if role == "tool" {
            let mut handled = false;
            for block in &msg.content {
                if let ContentBlock::Data(d) = block {
                    if let Some(call_id) = d.data.get("call_id").and_then(Value::as_str) {
                        let output = d
                            .data
                            .get("output")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .unwrap_or_else(|| d.data.to_string());
                        out.push(json!({
                            "role": "tool",
                            "tool_call_id": call_id,
                            "content": output,
                        }));
                        handled = true;
                    }
                }
            }
            if handled {
                continue;
            }
            let call_id = msg
                .extra
                .get("tool_call_id")
                .and_then(Value::as_str)
                .unwrap_or(&msg.id);
            out.push(json!({
                "role": "tool",
                "tool_call_id": call_id,
                "content": msg.text_content(),
            }));
            continue;
        }

        let mut text_parts: Vec<String> = Vec::new();
        let mut rich_parts: Vec<Value> = Vec::new();
        let mut tool_calls: Vec<Value> = Vec::new();
        let mut has_non_text = false;

        for block in &msg.content {
            match block {
                ContentBlock::Text(t) => {
                    text_parts.push(t.text.clone());
                    rich_parts.push(json!({"type": "text", "text": t.text}));
                }
                ContentBlock::Image(img) => {
                    if let Some(ref url) = img.image_url {
                        has_non_text = true;
                        rich_parts.push(json!({
                            "type": "image_url",
                            "image_url": {"url": url},
                        }));
                    }
                }
                ContentBlock::Data(d) => {
                    if let (Some(call_id), Some(name)) = (
                        d.data.get("call_id").and_then(Value::as_str),
                        d.data.get("name").and_then(Value::as_str),
                    ) {
                        let arguments = d
                            .data
                            .get("arguments")
                            .map(|v| match v {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            })
                            .unwrap_or_else(|| "{}".to_string());
                        tool_calls.push(json!({
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": arguments,
                            }
                        }));
                    }
                }
                ContentBlock::Refusal(r) => {
                    text_parts.push(r.refusal.clone());
                    rich_parts.push(json!({"type": "text", "text": r.refusal}));
                }
                _ => {}
            }
        }

        let mut wire = Map::new();
        wire.insert("role".to_string(), Value::String(role.to_string()));
        if has_non_text {
            wire.insert("content".to_string(), Value::Array(rich_parts));
        } else {
            let joined = text_parts.concat();
            if !joined.is_empty() || tool_calls.is_empty() {
                wire.insert("content".to_string(), Value::String(joined));
            }
        }
        if !tool_calls.is_empty() {
            wire.insert("tool_calls".to_string(), Value::Array(tool_calls));
        }
        if let Some(rc) = msg.extra.get("reasoning_content") {
            wire.insert("reasoning_content".to_string(), rc.clone());
        }
        out.push(Value::Object(wire));
    }
    out
}

pub(crate) fn apply_openai_thinking(body: &mut Map<String, Value>, thinking: &ThinkingControl) {
    match thinking.level {
        ThinkingLevel::Inherit => {}
        ThinkingLevel::Off => {
            body.insert("reasoning_effort".to_string(), json!("none"));
        }
        ThinkingLevel::Budget => {
            if let Some(budget) = thinking.budget_tokens {
                body.insert("thinking_budget".to_string(), json!(budget));
            }
        }
        other => {
            if let Some(effort) = other.as_effort_str() {
                body.insert("reasoning_effort".to_string(), json!(effort));
            }
        }
    }
}

pub(crate) fn parse_openai_usage(
    provider_id: &str,
    model: &str,
    usage: &Value,
) -> Option<TokenUsageRecord> {
    let prompt = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(Value::as_u64)?;
    let completion = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let details = usage
        .get("prompt_tokens_details")
        .or_else(|| usage.get("input_tokens_details"));
    let cache_read = usage
        .get("prompt_cache_hit_tokens")
        .and_then(Value::as_u64)
        .or_else(|| {
            details
                .and_then(|d| d.get("cached_tokens"))
                .and_then(Value::as_u64)
        })
        .unwrap_or(0);
    let cache_write = details
        .and_then(|d| d.get("cache_write_tokens"))
        .and_then(Value::as_u64)
        .or_else(|| usage.get("cache_write_tokens").and_then(Value::as_u64))
        .unwrap_or(0);
    Some(usage_record(
        provider_id,
        model,
        prompt,
        completion,
        cache_read,
        cache_write,
    ))
}

// ===========================================================================
// 1. OpenAiChatClient (`/chat/completions`)
// ===========================================================================

/// Native `reqwest` client for OpenAI-compatible `/chat/completions` endpoints.
#[derive(Clone)]
pub struct OpenAiChatClient {
    provider_id: String,
    model_id: String,
    base_url: String,
    api_key: String,
    context_window: u32,
    azure_api_version: Option<String>,
    extra_headers: HashMap<String, String>,
    default_extra_body: Map<String, Value>,
    client: Client,
}

impl OpenAiChatClient {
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
            azure_api_version: None,
            extra_headers: HashMap::new(),
            default_extra_body: Map::new(),
            client,
        })
    }

    pub fn with_azure_api_version(mut self, version: impl Into<String>) -> Self {
        self.azure_api_version = Some(version.into());
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.insert(name.into(), value.into());
        self
    }

    pub fn with_default_extra_body(mut self, extra: Map<String, Value>) -> Self {
        self.default_extra_body = extra;
        self
    }

    fn endpoint_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        let url = if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{base}/chat/completions")
        };
        if let Some(ref ver) = self.azure_api_version {
            if url.contains('?') {
                format!("{url}&api-version={ver}")
            } else {
                format!("{url}?api-version={ver}")
            }
        } else {
            url
        }
    }

    pub(crate) fn build_request_body(&self, req: &ChatRequest, stream: bool) -> Value {
        let model = if req.model.is_empty() {
            &self.model_id
        } else {
            &req.model
        };
        let mut body = self.default_extra_body.clone();
        body.insert("model".to_string(), json!(model));
        body.insert(
            "messages".to_string(),
            Value::Array(messages_to_openai_wire(&req.messages)),
        );
        body.insert("stream".to_string(), json!(stream));
        if stream {
            body.insert("stream_options".to_string(), json!({"include_usage": true}));
        }
        if let Some(t) = req.temperature {
            body.insert("temperature".to_string(), json!(t));
        }
        if let Some(p) = req.top_p {
            body.insert("top_p".to_string(), json!(p));
        }
        if let Some(m) = req.max_tokens {
            body.insert("max_tokens".to_string(), json!(m));
        }
        if let Some(ref stop) = req.stop {
            if !stop.is_empty() {
                body.insert("stop".to_string(), json!(stop));
            }
        }
        if !req.tools.is_empty() {
            let tools: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                    })
                })
                .collect();
            body.insert("tools".to_string(), Value::Array(tools));
        }
        if let Some(ref choice) = req.tool_choice {
            if choice.as_str() != Some("auto") {
                body.insert("tool_choice".to_string(), choice.clone());
            }
        }
        if let Some(ref thinking) = req.thinking {
            apply_openai_thinking(&mut body, thinking);
        }
        for (k, v) in &req.extra_body {
            body.insert(k.clone(), v.clone());
        }
        Value::Object(body)
    }

    fn apply_auth(&self, mut builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if !self.api_key.is_empty() {
            if self.azure_api_version.is_some() || self.provider_id == "azure-openai" {
                builder = builder.header("api-key", &self.api_key);
            } else {
                builder = builder.bearer_auth(&self.api_key);
            }
        }
        for (k, v) in &self.extra_headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        builder
    }
}

#[async_trait]
impl ChatModel for OpenAiChatClient {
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
            .apply_auth(self.client.post(self.endpoint_url()).json(&body))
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
        let choice = payload
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
            .ok_or_else(|| {
                QwenPawError::ModelExecution(format!(
                    "OpenAI response for '{model_name}' missing choices"
                ))
            })?;

        let msg = choice.get("message").unwrap_or(&Value::Null);
        let content = msg
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let thinking = msg
            .get("reasoning_content")
            .or_else(|| msg.get("reasoning"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut tool_calls = Vec::new();
        if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
            for call in calls {
                let id = call
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let func = call.get("function").unwrap_or(&Value::Null);
                let name = func
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let arguments = func
                    .get("arguments")
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_else(|| "{}".to_string());
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }

        let finish_reason = choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(FinishReason::from_wire)
            .unwrap_or(if tool_calls.is_empty() {
                FinishReason::Stop
            } else {
                FinishReason::ToolCalls
            });

        let usage = payload
            .get("usage")
            .and_then(|u| parse_openai_usage(&self.provider_id, &model_name, u));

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
            thinking,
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
            .apply_auth(self.client.post(self.endpoint_url()).json(&body))
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, &model_name))?;

        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(map_http_status_error(status, &err_text, &model_name));
        }

        let provider_id = self.provider_id.clone();
        let bytes_stream = resp.bytes_stream();
        struct State<S> {
            bytes: S,
            parser: SseParser,
            pending: VecDeque<Result<StreamEvent>>,
            provider_id: String,
            model_name: String,
            last_finish: Option<FinishReason>,
            done_emitted: bool,
            eof: bool,
        }

        let init = State {
            bytes: bytes_stream,
            parser: SseParser::new(),
            pending: VecDeque::new(),
            provider_id,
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
                        let reason = st.last_finish.unwrap_or(FinishReason::Stop);
                        return Some((
                            Ok(StreamEvent::Done {
                                finish_reason: reason,
                            }),
                            st,
                        ));
                    }
                    return None;
                }
                match st.bytes.next().await {
                    Some(Ok(chunk)) => {
                        for ev in st.parser.feed(&chunk) {
                            process_openai_sse_event(
                                &ev.data,
                                &mut st.pending,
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
                            process_openai_sse_event(
                                &ev.data,
                                &mut st.pending,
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

fn process_openai_sse_event(
    data: &str,
    pending: &mut VecDeque<Result<StreamEvent>>,
    provider_id: &str,
    model_name: &str,
    last_finish: &mut Option<FinishReason>,
    done_emitted: &mut bool,
) {
    let trimmed = data.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed == "[DONE]" {
        if !*done_emitted {
            *done_emitted = true;
            pending.push_back(Ok(StreamEvent::Done {
                finish_reason: last_finish.unwrap_or(FinishReason::Stop),
            }));
        }
        return;
    }
    let Ok(payload) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    if let Some(err_obj) = payload.get("error") {
        let msg = err_obj
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| err_obj.to_string());
        pending.push_back(Ok(StreamEvent::Error(msg)));
        return;
    }

    if let Some(choices) = payload.get("choices").and_then(Value::as_array) {
        if let Some(choice) = choices.first() {
            if let Some(delta) = choice.get("delta") {
                if let Some(thinking) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(Value::as_str)
                {
                    if !thinking.is_empty() {
                        pending.push_back(Ok(StreamEvent::ThinkingDelta(thinking.to_string())));
                    }
                }
                if let Some(text) = delta.get("content").and_then(Value::as_str) {
                    if !text.is_empty() {
                        pending.push_back(Ok(StreamEvent::TextDelta(text.to_string())));
                    }
                }
                if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for call in calls {
                        let index = call.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        let id = call.get("id").and_then(Value::as_str).map(str::to_string);
                        let func = call.get("function");
                        let name = func
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        let arguments_delta = func
                            .and_then(|f| f.get("arguments"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        pending.push_back(Ok(StreamEvent::ToolCallDelta {
                            index,
                            id,
                            name,
                            arguments_delta,
                        }));
                    }
                }
            }
            if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
                *last_finish = Some(FinishReason::from_wire(reason));
            }
        }
    }

    if let Some(usage) = payload.get("usage") {
        if let Some(rec) = parse_openai_usage(provider_id, model_name, usage) {
            pending.push_back(Ok(StreamEvent::Usage(rec)));
        }
    }
}

// ===========================================================================
// 2. OpenAiResponsesClient (`/responses`)
// ===========================================================================

/// Native `reqwest` client for OpenAI Responses API (`/responses`).
#[derive(Clone)]
pub struct OpenAiResponsesClient {
    provider_id: String,
    model_id: String,
    base_url: String,
    api_key: String,
    context_window: u32,
    client: Client,
}

impl OpenAiResponsesClient {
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

    fn endpoint_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/responses") {
            base.to_string()
        } else {
            format!("{base}/responses")
        }
    }

    fn build_request_body(&self, req: &ChatRequest, stream: bool) -> Value {
        let model = if req.model.is_empty() {
            &self.model_id
        } else {
            &req.model
        };
        let mut input = Vec::new();
        for msg in &req.messages {
            let role = msg.role.unwrap_or(Role::User);
            if role == Role::Tool {
                for block in &msg.content {
                    if let ContentBlock::Data(d) = block {
                        if let Some(call_id) = d.data.get("call_id").and_then(Value::as_str) {
                            let output = d
                                .data
                                .get("output")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .unwrap_or_else(|| d.data.to_string());
                            input.push(json!({
                                "type": "function_call_output",
                                "call_id": call_id,
                                "output": output,
                            }));
                        }
                    }
                }
                continue;
            }
            let role_str = match role {
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::System => "system",
                Role::Tool => "tool",
            };
            let text_type = if role == Role::Assistant {
                "output_text"
            } else {
                "input_text"
            };
            let mut parts = Vec::new();
            let mut fn_calls = Vec::new();
            for block in &msg.content {
                match block {
                    ContentBlock::Text(t) => {
                        parts.push(json!({"type": text_type, "text": t.text}));
                    }
                    ContentBlock::Image(img) => {
                        if let Some(ref url) = img.image_url {
                            parts.push(json!({"type": "input_image", "image_url": url}));
                        }
                    }
                    ContentBlock::Data(d) => {
                        if let (Some(call_id), Some(name)) = (
                            d.data.get("call_id").and_then(Value::as_str),
                            d.data.get("name").and_then(Value::as_str),
                        ) {
                            let arguments = d
                                .data
                                .get("arguments")
                                .and_then(Value::as_str)
                                .unwrap_or("{}");
                            fn_calls.push(json!({
                                "type": "function_call",
                                "call_id": call_id,
                                "name": name,
                                "arguments": arguments,
                            }));
                        }
                    }
                    _ => {}
                }
            }
            if !parts.is_empty() {
                input.push(json!({"role": role_str, "content": parts}));
            }
            input.extend(fn_calls);
        }

        let mut body = Map::new();
        body.insert("model".to_string(), json!(model));
        body.insert("input".to_string(), Value::Array(input));
        body.insert("stream".to_string(), json!(stream));
        if let Some(t) = req.temperature {
            body.insert("temperature".to_string(), json!(t));
        }
        if let Some(p) = req.top_p {
            body.insert("top_p".to_string(), json!(p));
        }
        if let Some(m) = req.max_tokens {
            body.insert("max_output_tokens".to_string(), json!(m));
        }
        if !req.tools.is_empty() {
            let tools: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    })
                })
                .collect();
            body.insert("tools".to_string(), Value::Array(tools));
        }
        if let Some(ref thinking) = req.thinking {
            if let Some(effort) = thinking.level.as_effort_str() {
                body.insert("reasoning".to_string(), json!({"effort": effort}));
            }
        }
        for (k, v) in &req.extra_body {
            body.insert(k.clone(), v.clone());
        }
        Value::Object(body)
    }
}

#[async_trait]
impl ChatModel for OpenAiResponsesClient {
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
        let mut builder = self.client.post(self.endpoint_url()).json(&body);
        if !self.api_key.is_empty() {
            builder = builder.bearer_auth(&self.api_key);
        }
        let resp = builder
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

        if let Some(outputs) = payload.get("output").and_then(Value::as_array) {
            for item in outputs {
                match item.get("type").and_then(Value::as_str) {
                    Some("message") => {
                        if let Some(parts) = item.get("content").and_then(Value::as_array) {
                            for p in parts {
                                if p.get("type").and_then(Value::as_str) == Some("output_text") {
                                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                                        content.push_str(t);
                                    }
                                }
                            }
                        }
                    }
                    Some("reasoning") => {
                        if let Some(summary) = item.get("summary").and_then(Value::as_array) {
                            for s in summary {
                                if let Some(t) = s.get("text").and_then(Value::as_str) {
                                    thinking.push_str(t);
                                }
                            }
                        }
                    }
                    Some("function_call") => {
                        let id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let arguments = item
                            .get("arguments")
                            .and_then(Value::as_str)
                            .unwrap_or("{}")
                            .to_string();
                        tool_calls.push(ToolCall {
                            id,
                            name,
                            arguments,
                        });
                    }
                    _ => {}
                }
            }
        }

        let finish_reason = if payload.get("status").and_then(Value::as_str) == Some("incomplete") {
            FinishReason::Length
        } else if !tool_calls.is_empty() {
            FinishReason::ToolCalls
        } else {
            FinishReason::Stop
        };

        let usage = payload
            .get("usage")
            .and_then(|u| parse_openai_usage(&self.provider_id, &model_name, u));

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
        let mut builder = self.client.post(self.endpoint_url()).json(&body);
        if !self.api_key.is_empty() {
            builder = builder.bearer_auth(&self.api_key);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| map_reqwest_error(e, &model_name))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(map_http_status_error(status, &err_text, &model_name));
        }

        let provider_id = self.provider_id.clone();
        let bytes_stream = resp.bytes_stream();
        struct State<S> {
            bytes: S,
            parser: SseParser,
            pending: VecDeque<Result<StreamEvent>>,
            tool_indices: HashMap<usize, usize>,
            provider_id: String,
            model_name: String,
            done_emitted: bool,
            eof: bool,
        }

        let init = State {
            bytes: bytes_stream,
            parser: SseParser::new(),
            pending: VecDeque::new(),
            tool_indices: HashMap::new(),
            provider_id,
            model_name,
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
                        let reason = if st.tool_indices.is_empty() {
                            FinishReason::Stop
                        } else {
                            FinishReason::ToolCalls
                        };
                        return Some((
                            Ok(StreamEvent::Done {
                                finish_reason: reason,
                            }),
                            st,
                        ));
                    }
                    return None;
                }
                match st.bytes.next().await {
                    Some(Ok(chunk)) => {
                        for ev in st.parser.feed(&chunk) {
                            process_responses_sse_event(
                                &ev.data,
                                &mut st.pending,
                                &mut st.tool_indices,
                                &st.provider_id,
                                &st.model_name,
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
                            process_responses_sse_event(
                                &ev.data,
                                &mut st.pending,
                                &mut st.tool_indices,
                                &st.provider_id,
                                &st.model_name,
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

fn process_responses_sse_event(
    data: &str,
    pending: &mut VecDeque<Result<StreamEvent>>,
    tool_indices: &mut HashMap<usize, usize>,
    provider_id: &str,
    model_name: &str,
    done_emitted: &mut bool,
) {
    let trimmed = data.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return;
    }
    let Ok(payload) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    let kind = payload.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "response.output_text.delta" => {
            if let Some(delta) = payload.get("delta").and_then(Value::as_str) {
                if !delta.is_empty() {
                    pending.push_back(Ok(StreamEvent::TextDelta(delta.to_string())));
                }
            }
        }
        "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
            if let Some(delta) = payload.get("delta").and_then(Value::as_str) {
                if !delta.is_empty() {
                    pending.push_back(Ok(StreamEvent::ThinkingDelta(delta.to_string())));
                }
            }
        }
        "response.output_item.added" => {
            if let Some(item) = payload.get("item") {
                if item.get("type").and_then(Value::as_str) == Some("function_call") {
                    let out_idx = payload
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let mapped = tool_indices.len();
                    tool_indices.insert(out_idx, mapped);
                    pending.push_back(Ok(StreamEvent::ToolCallDelta {
                        index: mapped,
                        id: item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        name: item.get("name").and_then(Value::as_str).map(str::to_string),
                        arguments_delta: String::new(),
                    }));
                }
            }
        }
        "response.function_call_arguments.delta" => {
            let out_idx = payload
                .get("output_index")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            let mapped = *tool_indices.get(&out_idx).unwrap_or(&out_idx);
            let delta = payload
                .get("delta")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            pending.push_back(Ok(StreamEvent::ToolCallDelta {
                index: mapped,
                id: None,
                name: None,
                arguments_delta: delta,
            }));
        }
        "response.completed" => {
            if let Some(resp) = payload.get("response") {
                if let Some(usage) = resp.get("usage") {
                    if let Some(rec) = parse_openai_usage(provider_id, model_name, usage) {
                        pending.push_back(Ok(StreamEvent::Usage(rec)));
                    }
                }
            }
            if !*done_emitted {
                *done_emitted = true;
                pending.push_back(Ok(StreamEvent::Done {
                    finish_reason: if tool_indices.is_empty() {
                        FinishReason::Stop
                    } else {
                        FinishReason::ToolCalls
                    },
                }));
            }
        }
        "response.failed" | "error" => {
            let msg = payload
                .get("error")
                .or_else(|| payload.get("response").and_then(|r| r.get("error")))
                .map(Value::to_string)
                .unwrap_or_else(|| "OpenAI Responses stream error".to_string());
            pending.push_back(Ok(StreamEvent::Error(msg)));
        }
        _ => {}
    }
}
