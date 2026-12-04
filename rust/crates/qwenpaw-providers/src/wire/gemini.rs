//! Google Gemini (`generateContent` / `streamGenerateContent?alt=sse`) adapter.
//!
//! Supports system instructions, function calling, thought parts (`thought: true`),
//! thinking budgets, and token usage metadata.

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
use qwenpaw_types::Result;
use reqwest::Client;
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use uuid::Uuid;

fn gemini_endpoint(base_url: &str, model: &str, stream: bool) -> String {
    let base = base_url.trim_end_matches('/');
    let root = if base.ends_with("/v1beta") || base.ends_with("/v1") {
        base.to_string()
    } else {
        format!("{base}/v1beta")
    };
    let model_path = model.strip_prefix("models/").unwrap_or(model);
    if stream {
        format!("{root}/models/{model_path}:streamGenerateContent?alt=sse")
    } else {
        format!("{root}/models/{model_path}:generateContent")
    }
}

fn convert_messages(messages: &[Message]) -> (Option<Value>, Vec<Value>) {
    let mut system_parts: Vec<Value> = Vec::new();
    let mut contents: Vec<Value> = Vec::new();

    for msg in messages {
        let role = msg.role.unwrap_or(Role::User);
        let mut parts: Vec<Value> = Vec::new();

        if role == Role::Tool {
            for block in &msg.content {
                if let ContentBlock::Data(d) = block {
                    let name = d.data.get("name").and_then(Value::as_str).unwrap_or("tool");
                    let output = d
                        .data
                        .get("output")
                        .cloned()
                        .unwrap_or_else(|| d.data.clone());
                    parts.push(json!({
                        "functionResponse": {
                            "name": name,
                            "response": {"result": output},
                        }
                    }));
                }
            }
            if parts.is_empty() {
                parts.push(json!({
                    "functionResponse": {
                        "name": "tool",
                        "response": {"result": msg.text_content()},
                    }
                }));
            }
            contents.push(json!({"role": "user", "parts": parts}));
            continue;
        }

        for block in &msg.content {
            match block {
                ContentBlock::Text(t) if !t.text.is_empty() => {
                    parts.push(json!({"text": t.text}));
                }
                ContentBlock::Image(img) => {
                    if let Some(ref url) = img.image_url {
                        if let Some(rest) = url.strip_prefix("data:") {
                            if let Some((mime, data)) = rest.split_once(";base64,") {
                                parts.push(json!({
                                    "inlineData": {"mimeType": mime, "data": data}
                                }));
                            }
                        } else {
                            parts.push(json!({
                                "fileData": {"fileUri": url}
                            }));
                        }
                    }
                }
                ContentBlock::Data(d) => {
                    if let Some(name) = d.data.get("name").and_then(Value::as_str) {
                        let args = match d.data.get("arguments") {
                            Some(Value::String(s)) => {
                                serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({}))
                            }
                            Some(other) => other.clone(),
                            None => json!({}),
                        };
                        parts.push(json!({
                            "functionCall": {"name": name, "args": args}
                        }));
                    }
                }
                _ => {}
            }
        }

        if role == Role::System {
            system_parts.extend(parts);
        } else {
            let role_str = match role {
                Role::Assistant => "model",
                _ => "user",
            };
            if !parts.is_empty() {
                contents.push(json!({"role": role_str, "parts": parts}));
            }
        }
    }

    let system_instruction = (!system_parts.is_empty()).then(|| json!({"parts": system_parts}));
    (system_instruction, contents)
}

/// Native `reqwest` client for Google Gemini Generative Language API.
#[derive(Clone)]
pub struct GeminiChatClient {
    provider_id: String,
    model_id: String,
    base_url: String,
    api_key: String,
    context_window: u32,
    client: Client,
}

impl GeminiChatClient {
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

    fn build_request_body(&self, req: &ChatRequest) -> Value {
        let (system_instruction, contents) = convert_messages(&req.messages);
        let mut body = Map::new();
        if let Some(sys) = system_instruction {
            body.insert("systemInstruction".to_string(), sys);
        }
        body.insert("contents".to_string(), Value::Array(contents));

        if !req.tools.is_empty() {
            let decls: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    })
                })
                .collect();
            body.insert(
                "tools".to_string(),
                json!([{"functionDeclarations": decls}]),
            );
        }

        let mut gen_cfg = Map::new();
        if let Some(t) = req.temperature {
            gen_cfg.insert("temperature".to_string(), json!(t));
        }
        if let Some(p) = req.top_p {
            gen_cfg.insert("topP".to_string(), json!(p));
        }
        if let Some(m) = req.max_tokens {
            gen_cfg.insert("maxOutputTokens".to_string(), json!(m));
        }
        if let Some(ref stop) = req.stop {
            if !stop.is_empty() {
                gen_cfg.insert("stopSequences".to_string(), json!(stop));
            }
        }
        if let Some(ref thinking) = req.thinking {
            match thinking.level {
                ThinkingLevel::Inherit => {}
                ThinkingLevel::Off => {
                    gen_cfg.insert("thinkingConfig".to_string(), json!({"thinkingBudget": 0}));
                }
                ThinkingLevel::Budget => {
                    if let Some(b) = thinking.budget_tokens {
                        gen_cfg.insert(
                            "thinkingConfig".to_string(),
                            json!({"thinkingBudget": b, "includeThoughts": true}),
                        );
                    }
                }
                other => {
                    if let Some(effort) = other.as_effort_str() {
                        gen_cfg.insert(
                            "thinkingConfig".to_string(),
                            json!({"thinkingLevel": effort, "includeThoughts": true}),
                        );
                    }
                }
            }
        }
        if !gen_cfg.is_empty() {
            body.insert("generationConfig".to_string(), Value::Object(gen_cfg));
        }
        for (k, v) in &req.extra_body {
            body.insert(k.clone(), v.clone());
        }
        Value::Object(body)
    }

    fn post(&self, url: String, body: &Value) -> reqwest::RequestBuilder {
        let mut builder = self.client.post(url).json(body);
        if !self.api_key.is_empty() {
            builder = builder.header("x-goog-api-key", &self.api_key);
        }
        builder
    }
}

#[async_trait]
impl ChatModel for GeminiChatClient {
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
        let url = gemini_endpoint(&self.base_url, &model_name, false);
        let body = self.build_request_body(&req);
        let resp = self
            .post(url, &body)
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
        let mut finish_reason = FinishReason::Stop;

        if let Some(cand) = payload
            .get("candidates")
            .and_then(Value::as_array)
            .and_then(|c| c.first())
        {
            if let Some(parts) = cand
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
            {
                for part in parts {
                    let is_thought = part
                        .get("thought")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        if is_thought {
                            thinking.push_str(t);
                        } else {
                            content.push_str(t);
                        }
                    }
                    if let Some(fc) = part.get("functionCall") {
                        let name = fc
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                        let id = format!("call_{}", &Uuid::new_v4().simple().to_string()[..12]);
                        tool_calls.push(ToolCall {
                            id,
                            name,
                            arguments: serde_json::to_string(&args)
                                .unwrap_or_else(|_| "{}".to_string()),
                        });
                    }
                }
            }
            if !tool_calls.is_empty() {
                finish_reason = FinishReason::ToolCalls;
            } else if let Some(fr) = cand.get("finishReason").and_then(Value::as_str) {
                finish_reason = FinishReason::from_wire(fr);
            }
        }

        let usage = payload.get("usageMetadata").and_then(|u| {
            let prompt = u.get("promptTokenCount").and_then(Value::as_u64)?;
            let completion = u
                .get("candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cached = u
                .get("cachedContentTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(usage_record(
                &self.provider_id,
                &model_name,
                prompt,
                completion,
                cached,
                0,
            ))
        });

        Ok(ChatResponse {
            id: payload
                .get("responseId")
                .and_then(Value::as_str)
                .map(str::to_string),
            model: model_name,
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
        let url = gemini_endpoint(&self.base_url, &model_name, true);
        let body = self.build_request_body(&req);
        let resp = self
            .post(url, &body)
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
            tool_count: usize,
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
            tool_count: 0,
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
                        let reason = st.last_finish.unwrap_or(if st.tool_count > 0 {
                            FinishReason::ToolCalls
                        } else {
                            FinishReason::Stop
                        });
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
                            process_gemini_sse_event(
                                &ev.data,
                                &mut st.pending,
                                &mut st.tool_count,
                                &st.provider_id,
                                &st.model_name,
                                &mut st.last_finish,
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
                            process_gemini_sse_event(
                                &ev.data,
                                &mut st.pending,
                                &mut st.tool_count,
                                &st.provider_id,
                                &st.model_name,
                                &mut st.last_finish,
                            );
                        }
                    }
                }
            }
        });
        Ok(Box::pin(s))
    }
}

fn process_gemini_sse_event(
    data: &str,
    pending: &mut VecDeque<Result<StreamEvent>>,
    tool_count: &mut usize,
    provider_id: &str,
    model_name: &str,
    last_finish: &mut Option<FinishReason>,
) {
    let Ok(payload) = serde_json::from_str::<Value>(data.trim()) else {
        return;
    };
    if let Some(cand) = payload
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    {
        if let Some(parts) = cand
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(Value::as_array)
        {
            for part in parts {
                let is_thought = part
                    .get("thought")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(t) = part.get("text").and_then(Value::as_str) {
                    if !t.is_empty() {
                        if is_thought {
                            pending.push_back(Ok(StreamEvent::ThinkingDelta(t.to_string())));
                        } else {
                            pending.push_back(Ok(StreamEvent::TextDelta(t.to_string())));
                        }
                    }
                }
                if let Some(fc) = part.get("functionCall") {
                    let index = *tool_count;
                    *tool_count += 1;
                    let name = fc.get("name").and_then(Value::as_str).map(str::to_string);
                    let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                    let id = format!("call_{}", &Uuid::new_v4().simple().to_string()[..12]);
                    pending.push_back(Ok(StreamEvent::ToolCallDelta {
                        index,
                        id: Some(id),
                        name,
                        arguments_delta: serde_json::to_string(&args)
                            .unwrap_or_else(|_| "{}".to_string()),
                    }));
                }
            }
        }
        if let Some(fr) = cand.get("finishReason").and_then(Value::as_str) {
            *last_finish = Some(if *tool_count > 0 {
                FinishReason::ToolCalls
            } else {
                FinishReason::from_wire(fr)
            });
        }
    }
    if let Some(u) = payload.get("usageMetadata") {
        if let Some(prompt) = u.get("promptTokenCount").and_then(Value::as_u64) {
            let completion = u
                .get("candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cached = u
                .get("cachedContentTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            pending.push_back(Ok(StreamEvent::Usage(usage_record(
                provider_id,
                model_name,
                prompt,
                completion,
                cached,
                0,
            ))));
        }
    }
}
