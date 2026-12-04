//! Shared HTTP client construction, incremental SSE framing, and error mapping.

#![forbid(unsafe_code)]

use chrono::Utc;
use qwenpaw_types::errors::convert_model_exception;
use qwenpaw_types::usage::TokenUsageRecord;
use qwenpaw_types::{QwenPawError, Result};
use qwenpaw_utils::http::trust_env_for_url;
use reqwest::Client;
use serde_json::Value;
use std::time::Duration;

/// One decoded Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

/// Incremental Server-Sent Events (SSE) parser supporting arbitrary TCP chunk splits.
#[derive(Debug, Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    current_event: Option<String>,
    data_lines: Vec<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a chunk of raw bytes and return all complete SSE events parsed so far.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(nl_pos) = self.buffer.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = self.buffer.drain(..=nl_pos).collect();
            if line_bytes.last() == Some(&b'\n') {
                line_bytes.pop();
            }
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        events
    }

    /// Flush any remaining buffered line/event when the HTTP body reaches EOF.
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if !self.buffer.is_empty() {
            let mut rest = std::mem::take(&mut self.buffer);
            if rest.last() == Some(&b'\r') {
                rest.pop();
            }
            let line = String::from_utf8_lossy(&rest);
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        if let Some(ev) = self.flush_current() {
            events.push(ev);
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.flush_current();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.current_event = Some(raw_val.to_string());
            }
            "data" => {
                self.data_lines.push(raw_val.to_string());
            }
            _ => {}
        }
        None
    }

    fn flush_current(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            self.current_event = None;
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let event = self.current_event.take();
        Some(SseEvent { event, data })
    }
}

/// Build a rustls `reqwest::Client` honoring loopback proxy bypass (`trust_env_for_url`).
pub fn build_http_client(base_url: &str, timeout_secs: u64) -> Result<Client> {
    let mut builder = Client::builder().timeout(Duration::from_secs(timeout_secs.max(1)));
    let trust_env = trust_env_for_url(base_url).unwrap_or(true);
    if !trust_env {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| QwenPawError::Provider(format!("Failed to build HTTP client: {e}")))
}

/// Extract a concise error message from a JSON or plain-text HTTP error body and
/// map it into the canonical [`QwenPawError`] variant.
pub fn map_http_status_error(status: u16, body: &str, model: &str) -> QwenPawError {
    let extracted = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.get("message").or(Some(e)))
                .or_else(|| v.get("message"))
                .and_then(|m| {
                    m.as_str()
                        .map(str::to_string)
                        .or_else(|| Some(m.to_string()))
                })
        })
        .unwrap_or_else(|| body.trim().to_string());

    let msg = if extracted.is_empty() {
        format!("HTTP {status} from model provider")
    } else {
        extracted
    };

    if status == 404 {
        return QwenPawError::ModelNotFound(format!("Model '{model}' not found. Reason: {msg}"));
    }

    convert_model_exception(Some(status), "APIStatusError", &msg, Some(model))
}

/// Map a transport-level `reqwest::Error` into [`QwenPawError`].
pub fn map_reqwest_error(err: reqwest::Error, model: &str) -> QwenPawError {
    if err.is_timeout() {
        return QwenPawError::ModelTimeout(format!("Model '{model}' timed out. Reason: {err}"));
    }
    let status = err.status().map(|s| s.as_u16());
    convert_model_exception(status, "APIConnectionError", &err.to_string(), Some(model))
}

/// Build a [`TokenUsageRecord`] for the current UTC date.
pub fn usage_record(
    provider_id: &str,
    model: &str,
    prompt_tokens: u64,
    completion_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
) -> TokenUsageRecord {
    let cache_observed = cache_read_tokens > 0 || cache_write_tokens > 0;
    TokenUsageRecord {
        prompt_tokens,
        completion_tokens,
        cache_read_tokens,
        cache_write_tokens,
        cache_eligible_input_tokens: if cache_observed { prompt_tokens } else { 0 },
        cache_observed_calls: u64::from(cache_observed),
        call_count: 1,
        date: Utc::now().format("%Y-%m-%d").to_string(),
        provider_id: provider_id.to_string(),
        model: model.to_string(),
        agent_id: None,
    }
}
